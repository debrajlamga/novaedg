import { readFile } from "node:fs/promises";
import { isIP } from "node:net";
import { domainToASCII } from "node:url";
import ipaddr from "ipaddr.js";
import { z } from "zod";

const maximumHostnameLength = 253;
const maximumLabelLength = 63;
const metadataAddresses = new Set([
  "100.100.100.200",
  "168.63.129.16",
  "fd00:ec2::254",
]);
const localAddressRanges = new Set(["loopback", "private", "uniqueLocal"]);

export class ProxyConfigurationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ProxyConfigurationError";
  }
}

export interface ResolvedOriginAddress {
  readonly address: string;
  readonly family: 4 | 6;
}

export type OriginAddressResolver = (
  hostname: string,
) => Promise<readonly ResolvedOriginAddress[]>;

function isValidDnsHostname(hostname: string): boolean {
  if (
    !hostname ||
    hostname.length > maximumHostnameLength ||
    isIP(hostname) !== 0
  ) {
    return false;
  }
  return hostname.split(".").every(
    (label) =>
      label.length > 0 &&
      label.length <= maximumLabelLength &&
      /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label),
  );
}

export function normalizeProxyHostname(value: string): string {
  if (/[\s/@\\?#:%\u0000-\u001f\u007f]/.test(value)) {
    throw new ProxyConfigurationError("Proxy hostname is invalid");
  }
  const withoutFinalDot = value.trim().replace(/\.$/, "");
  const hostname = domainToASCII(withoutFinalDot).toLowerCase();
  if (!isValidDnsHostname(hostname)) {
    throw new ProxyConfigurationError("Proxy hostname is invalid");
  }
  return hostname;
}

export function normalizeOriginHostname(value: string): string {
  const input = value.trim();
  if (!input || input.includes("%") || input.includes("/") || input.includes("@")) {
    throw new ProxyConfigurationError("Origin hostname is invalid");
  }
  if (isIP(input) !== 0) {
    try {
      return ipaddr.process(input).toString().toLowerCase();
    } catch {
      throw new ProxyConfigurationError("Origin IP address is invalid");
    }
  }
  const hostname = domainToASCII(input.replace(/\.$/, "")).toLowerCase();
  if (!isValidDnsHostname(hostname)) {
    throw new ProxyConfigurationError("Origin hostname is invalid");
  }
  return hostname;
}

function normalizeOriginPath(value: string): string {
  if (
    value === "" ||
    value === "/"
  ) {
    return "";
  }
  if (
    !value.startsWith("/") ||
    value.includes("?") ||
    value.includes("#") ||
    value.includes("\\") ||
    /[\u0000-\u0020\u007f%]/.test(value) ||
    !/^\/[A-Za-z0-9._~/-]*$/.test(value) ||
    value.split("/").some((segment) => segment === "." || segment === "..")
  ) {
    throw new ProxyConfigurationError("Origin base path is invalid");
  }
  return value.replace(/\/+$/, "");
}

function parseIpAddress(address: string): {
  readonly normalized: string;
  readonly range: string;
} | null {
  if (isIP(address) === 0 || address.includes("%")) return null;
  try {
    const parsed = ipaddr.process(address);
    return {
      normalized: parsed.toString().toLowerCase(),
      range: parsed.range(),
    };
  } catch {
    return null;
  }
}

const originRouteSchema = z.object({
  originId: z.uuid().optional(),
  originProtocol: z.enum(["http", "https"]),
  originHostname: z.string().trim().min(1).max(maximumHostnameLength)
    .transform((value) => normalizeOriginHostname(value)),
  originPort: z.number().int().min(1).max(65_535),
  enabled: z.boolean(),
  priority: z.number().int().min(0).max(1_000),
  weight: z.number().int().min(1).max(1_000),
  tlsVerification: z.boolean(),
  connectTimeoutMs: z.number().int().min(100).max(120_000),
  responseTimeoutMs: z.number().int().min(100).max(300_000),
  requestTimeoutMs: z.number().int().min(100).max(120_000),
  originBasePath: z.string().max(512)
    .transform((value) => normalizeOriginPath(value)),
}).strict();

const routingSettingsSchema = z.object({
  loadBalancingPolicy: z.enum([
    "ROUND_ROBIN",
    "WEIGHTED_ROUND_ROBIN",
    "PRIORITY",
  ]),
  healthAwareRouting: z.boolean(),
  allowDegradedOrigins: z.boolean(),
  allowUnknownOrigins: z.boolean(),
  staleHealthPolicy: z.enum(["EXCLUDE", "ALLOW"]),
  healthMaxStalenessMs: z.number().int().min(30_000).max(86_400_000),
  failoverEnabled: z.boolean(),
  maxFailoverAttempts: z.number().int().min(1).max(5),
  failoverTimeoutMs: z.number().int().min(250).max(120_000),
}).strict();

const cacheSettingsSchema = z.object({
  enabled: z.boolean(),
  defaultTtlSeconds: z.number().int().min(1).max(31_536_000),
  maxTtlSeconds: z.number().int().min(1).max(31_536_000),
  bypassPathPrefixes: z.array(
    z.string().min(1).max(512)
      .refine((value) =>
        value.startsWith("/") &&
        !/[?#\\\u0000-\u0020\u007f]/.test(value) &&
        !value.split("/").some((segment) => segment === "." || segment === ".."),
      ),
  ).max(100),
  bypassQueryKeys: z.array(
    z.string().min(1).max(128).regex(/^[A-Za-z0-9._~-]+$/),
  ).max(100),
}).strict().superRefine((settings, context) => {
  if (settings.maxTtlSeconds < settings.defaultTtlSeconds) {
    context.addIssue({
      code: "custom",
      path: ["maxTtlSeconds"],
      message: "Maximum cache TTL must be at least the default TTL",
    });
  }
  for (const [field, values] of [
    ["bypassPathPrefixes", settings.bypassPathPrefixes],
    ["bypassQueryKeys", settings.bypassQueryKeys],
  ] as const) {
    if (new Set(values).size !== values.length) {
      context.addIssue({
        code: "custom",
        path: [field],
        message: "Cache bypass rules must be unique",
      });
    }
  }
});

const legacyRouteSchema = z.object({
  applicationId: z.uuid().optional(),
  organizationId: z.uuid().optional(),
  hostname: z.string().trim().min(1).max(maximumHostnameLength)
    .transform((value) => normalizeProxyHostname(value)),
  originProtocol: z.enum(["http", "https"]),
  originHostname: z.string().trim().min(1).max(maximumHostnameLength)
    .transform((value) => normalizeOriginHostname(value)),
  originPort: z.number().int().min(1).max(65_535),
  enabled: z.boolean(),
  requestTimeoutMs: z.number().int().min(100).max(120_000),
  originBasePath: z.string().max(512)
    .transform((value) => normalizeOriginPath(value))
    .optional()
    .default(""),
  cache: cacheSettingsSchema.optional(),
}).strict();

const multiOriginRouteSchema = z.object({
  applicationId: z.uuid().optional(),
  organizationId: z.uuid().optional(),
  hostname: z.string().trim().min(1).max(maximumHostnameLength)
    .transform((value) => normalizeProxyHostname(value)),
  enabled: z.boolean(),
  routing: routingSettingsSchema,
  origins: z.array(originRouteSchema).min(1).max(50),
  cache: cacheSettingsSchema.optional(),
}).strict().superRefine((route, context) => {
  const originIds = new Set<string>();
  const originKeys = new Set<string>();
  route.origins.forEach((origin, index) => {
    if (origin.originProtocol === "https" && !origin.tlsVerification) {
      context.addIssue({
        code: "custom",
        path: ["origins", index, "tlsVerification"],
        message: "HTTPS origins require TLS verification",
      });
    }
    if (origin.originId && originIds.has(origin.originId)) {
      context.addIssue({
        code: "custom",
        path: ["origins", index, "originId"],
        message: "Origin IDs must be unique within a route",
      });
    }
    if (origin.originId) originIds.add(origin.originId);
    const originKey = `${origin.originProtocol}|${origin.originHostname}|${origin.originPort}`;
    if (originKeys.has(originKey)) {
      context.addIssue({
        code: "custom",
        path: ["origins", index],
        message: "Duplicate origins are not allowed within a route",
      });
    }
    originKeys.add(originKey);
  });
});

const routeSchema = z.union([legacyRouteSchema, multiOriginRouteSchema])
  .superRefine((route, context) => {
    const hasApplicationId = route.applicationId !== undefined;
    const hasOrganizationId = route.organizationId !== undefined;
    if (hasApplicationId !== hasOrganizationId) {
      context.addIssue({
        code: "custom",
        path: ["applicationId"],
        message: "Application and organization IDs must be provided together",
      });
    }
    if (route.cache?.enabled && !hasApplicationId) {
      context.addIssue({
        code: "custom",
        path: ["cache"],
        message: "Enabled caching requires application and organization IDs",
      });
    }
  });

const proxyConfigurationSchema = z.object({
  mode: z.enum(["local-development", "production"]),
  listen: z.object({
    host: z.string().trim().min(1).default("127.0.0.1"),
    port: z.number().int().min(1).max(65_535).default(3080),
  }).strict().default({ host: "127.0.0.1", port: 3080 }),
  allowNonLoopbackBind: z.boolean().default(false),
  allowedLocalOriginAddresses: z.array(
    z.string().trim().min(1).max(45)
      .transform((value) => parseIpAddress(value)?.normalized ?? value),
  ).max(32).default([]),
  maxRequestBodyBytes: z.number().int().min(1).max(16 * 1024 * 1024)
    .default(1 * 1024 * 1024),
  maxHeaderSizeBytes: z.number().int().min(1_024).max(64 * 1_024)
    .default(16 * 1_024),
  maxConcurrentRequests: z.number().int().min(1).max(1_000).default(100),
  gracefulShutdownTimeoutMs: z.number().int().min(100).max(30_000).default(5_000),
  routes: z.array(routeSchema).max(1_000),
}).strict().superRefine((configuration, context) => {
  if (isIP(configuration.listen.host) === 0) {
    context.addIssue({
      code: "custom",
      path: ["listen", "host"],
      message: "Listener host must be an IPv4 or IPv6 address",
    });
  } else {
    const listenerAddress = parseIpAddress(configuration.listen.host);
    if (
      !listenerAddress ||
      (listenerAddress.range !== "loopback" &&
        (configuration.mode !== "local-development" ||
          !configuration.allowNonLoopbackBind))
    ) {
      context.addIssue({
        code: "custom",
        path: ["listen", "host"],
        message: "Non-loopback listeners require explicit local-development mode",
      });
    }
    if (
      configuration.mode === "production" &&
      listenerAddress?.range !== "loopback"
    ) {
      context.addIssue({
        code: "custom",
        path: ["listen", "host"],
        message: "Production proxy listeners must bind to loopback",
      });
    }
  }

  if (
    configuration.mode === "production" &&
    (configuration.allowNonLoopbackBind ||
      configuration.allowedLocalOriginAddresses.length > 0)
  ) {
    context.addIssue({
      code: "custom",
      path: ["mode"],
      message: "Production mode cannot enable local network exceptions",
    });
  }

  const localAddresses = new Set<string>();
  for (const [index, address] of configuration.allowedLocalOriginAddresses.entries()) {
    const parsed = parseIpAddress(address);
    if (
      !parsed ||
      !localAddressRanges.has(parsed.range) ||
      metadataAddresses.has(parsed.normalized) ||
      localAddresses.has(parsed.normalized)
    ) {
      context.addIssue({
        code: "custom",
        path: ["allowedLocalOriginAddresses", index],
        message: "Local origin entries must be unique loopback/private IP addresses",
      });
      continue;
    }
    localAddresses.add(parsed.normalized);
  }

  const seenHostnames = new Set<string>();
  for (const [index, route] of configuration.routes.entries()) {
    if (seenHostnames.has(route.hostname)) {
      context.addIssue({
        code: "custom",
        path: ["routes", index, "hostname"],
        message: "Route hostname conflicts with another normalized hostname",
      });
    }
    seenHostnames.add(route.hostname);

    for (const [originIndex, origin] of getProxyRouteOrigins(route).entries()) {
      const originAddress = parseIpAddress(origin.originHostname);
      if (
        originAddress &&
        !isOriginAddressAllowed(
          originAddress.normalized,
          configuration.mode,
          localAddresses,
        )
      ) {
        context.addIssue({
          code: "custom",
          path: ["routes", index, "origins", originIndex, "originHostname"],
          message: "Origin address is not allowed by the proxy network policy",
        });
      }
      if (isMetadataHostname(origin.originHostname)) {
        context.addIssue({
          code: "custom",
          path: ["routes", index, "origins", originIndex, "originHostname"],
          message: "Metadata hostnames are not allowed as origins",
        });
      }
    }
  }
});

export type ProxyOriginRouteConfiguration = z.infer<typeof originRouteSchema>;
export type ProxyRouteConfiguration = z.infer<typeof routeSchema>;
export type ProxyConfiguration = z.infer<typeof proxyConfigurationSchema>;

export interface ProxyRouteRoutingSettings {
  readonly loadBalancingPolicy: "ROUND_ROBIN" | "WEIGHTED_ROUND_ROBIN" | "PRIORITY";
  readonly healthAwareRouting: boolean;
  readonly allowDegradedOrigins: boolean;
  readonly allowUnknownOrigins: boolean;
  readonly staleHealthPolicy: "EXCLUDE" | "ALLOW";
  readonly healthMaxStalenessMs: number;
  readonly failoverEnabled: boolean;
  readonly maxFailoverAttempts: number;
  readonly failoverTimeoutMs: number;
}

export interface ProxyRouteCacheSettings {
  readonly enabled: boolean;
  readonly defaultTtlSeconds: number;
  readonly maxTtlSeconds: number;
  readonly bypassPathPrefixes: readonly string[];
  readonly bypassQueryKeys: readonly string[];
}

const disabledCacheSettings: ProxyRouteCacheSettings = {
  enabled: false,
  defaultTtlSeconds: 60,
  maxTtlSeconds: 3_600,
  bypassPathPrefixes: [],
  bypassQueryKeys: [],
};

export function getProxyRouteCacheSettings(
  route: ProxyRouteConfiguration,
): ProxyRouteCacheSettings {
  return route.cache ?? disabledCacheSettings;
}

export function getProxyRouteOrigins(
  route: ProxyRouteConfiguration,
): readonly ProxyOriginRouteConfiguration[] {
  if ("origins" in route) return route.origins;
  return [{
    originProtocol: route.originProtocol,
    originHostname: route.originHostname,
    originPort: route.originPort,
    enabled: route.enabled,
    priority: 0,
    weight: 1,
    tlsVerification: true,
    connectTimeoutMs: Math.min(route.requestTimeoutMs, 5_000),
    responseTimeoutMs: route.requestTimeoutMs,
    requestTimeoutMs: route.requestTimeoutMs,
    originBasePath: route.originBasePath,
  }];
}

export function getProxyRouteRoutingSettings(
  route: ProxyRouteConfiguration,
): ProxyRouteRoutingSettings {
  if ("routing" in route) return route.routing;
  return {
    loadBalancingPolicy: "ROUND_ROBIN",
    healthAwareRouting: false,
    allowDegradedOrigins: false,
    allowUnknownOrigins: false,
    staleHealthPolicy: "EXCLUDE",
    healthMaxStalenessMs: 900_000,
    failoverEnabled: false,
    maxFailoverAttempts: 1,
    failoverTimeoutMs: route.requestTimeoutMs,
  };
}

function isMetadataHostname(hostname: string): boolean {
  return new Set([
    "metadata",
    "metadata.google.internal",
    "metadata.google",
    "metadata.azure.internal",
    "instance-data",
  ]).has(hostname);
}

export function isOriginAddressAllowed(
  address: string,
  mode: ProxyConfiguration["mode"],
  allowedLocalAddresses: ReadonlySet<string>,
): boolean {
  const parsed = parseIpAddress(address);
  if (!parsed || metadataAddresses.has(parsed.normalized)) return false;
  if (parsed.range === "unicast") return true;
  return (
    mode === "local-development" &&
    localAddressRanges.has(parsed.range) &&
    allowedLocalAddresses.has(parsed.normalized)
  );
}

export function parseProxyConfiguration(input: unknown): ProxyConfiguration {
  const configuration = parseConfiguration(input);
  if (configuration.routes.length === 0) {
    throw new ProxyConfigurationError(
      "Proxy configuration must contain at least one route",
    );
  }
  return configuration;
}

export function parseProxyRuntimeConfiguration(
  input: unknown,
): ProxyConfiguration {
  return parseConfiguration(input);
}

function parseConfiguration(input: unknown): ProxyConfiguration {
  let result: ReturnType<typeof proxyConfigurationSchema.safeParse>;
  try {
    result = proxyConfigurationSchema.safeParse(input);
  } catch (error) {
    if (error instanceof ProxyConfigurationError) throw error;
    throw new ProxyConfigurationError("Proxy configuration could not be parsed");
  }
  if (!result.success) {
    const paths = [...new Set(
      result.error.issues.map((issue) =>
        issue.path.length > 0 ? issue.path.join(".") : "configuration",
      ),
    )];
    throw new ProxyConfigurationError(
      `Proxy configuration is invalid: ${paths.join(", ")}`,
    );
  }
  return result.data;
}

export async function loadProxyConfiguration(
  environment: NodeJS.ProcessEnv = process.env,
): Promise<ProxyConfiguration> {
  const configPath = environment.PROXY_CONFIG_PATH;
  if (!configPath?.trim()) {
    throw new ProxyConfigurationError("PROXY_CONFIG_PATH is required");
  }

  let contents: string;
  try {
    contents = await readFile(configPath, "utf8");
  } catch {
    throw new ProxyConfigurationError("Proxy configuration file could not be read");
  }

  let input: unknown;
  try {
    input = JSON.parse(contents);
  } catch {
    throw new ProxyConfigurationError("Proxy configuration file is not valid JSON");
  }

  const configuration = parseProxyConfiguration(input);
  if (
    environment.NODE_ENV === "production" &&
    configuration.mode !== "production"
  ) {
    throw new ProxyConfigurationError(
      "Production NODE_ENV requires production proxy mode",
    );
  }
  return configuration;
}

export async function validateResolvedOriginAddresses(
  configuration: ProxyConfiguration,
  route: ProxyRouteConfiguration,
  resolver: OriginAddressResolver,
  selectedOrigin: ProxyOriginRouteConfiguration = getProxyRouteOrigins(route)[0]!,
): Promise<readonly ResolvedOriginAddress[]> {
  const allowedLocalAddresses = new Set(
    configuration.allowedLocalOriginAddresses,
  );
  let addresses: readonly ResolvedOriginAddress[];
  const family = isIP(selectedOrigin.originHostname);
  try {
    addresses = family === 4 || family === 6
      ? [{ address: selectedOrigin.originHostname, family }]
      : await resolver(selectedOrigin.originHostname);
  } catch {
    throw new ProxyConfigurationError("Origin hostname resolution failed");
  }

  if (addresses.length === 0 || addresses.length > 16) {
    throw new ProxyConfigurationError("Origin hostname resolved to an invalid address set");
  }

  const unique = new Map<string, ResolvedOriginAddress>();
  for (const answer of addresses) {
    const actualFamily = isIP(answer.address);
    const normalized = parseIpAddress(answer.address);
    const normalizedFamily = normalized ? isIP(normalized.normalized) : 0;
    if (
      !normalized ||
      (actualFamily !== 4 && actualFamily !== 6) ||
      (normalizedFamily !== 4 && normalizedFamily !== 6) ||
      answer.family !== actualFamily ||
      !isOriginAddressAllowed(
        normalized.normalized,
        configuration.mode,
        allowedLocalAddresses,
      )
    ) {
      throw new ProxyConfigurationError(
        "Origin hostname resolved to a disallowed address",
      );
    }
    unique.set(`${normalized.normalized}/${normalizedFamily}`, {
      address: normalized.normalized,
      family: normalizedFamily,
    });
  }
  return [...unique.values()];
}

export const systemOriginAddressResolver: OriginAddressResolver = async (
  hostname,
) => {
  const { lookup } = await import("node:dns/promises");
  const addresses = await lookup(hostname, { all: true, verbatim: true });
  return addresses.map((entry) => {
    const family = isIP(entry.address);
    if (family !== 4 && family !== 6) {
      throw new ProxyConfigurationError("Origin hostname resolved to an invalid address");
    }
    return { address: entry.address, family };
  });
};
