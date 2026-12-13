import { readFile } from "node:fs/promises";
import { isIP } from "node:net";
import { domainToASCII } from "node:url";
import ipaddr from "ipaddr.js";
import { z } from "zod";
import { normalizeFirewallNetwork } from "./firewall-ip.js";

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
  browserTtlSeconds: z.number().int().min(0).max(31_536_000).nullable().optional(),
  queryStringMode: z.enum(["INCLUDE_SORTED", "IGNORE_ALL"]).optional(),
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

const wafRuleRuntimeSchema = z.object({
  id: z.string().min(1).max(80).regex(/^[A-Za-z0-9._-]+$/),
  version: z.number().int().positive().max(2_147_483_647),
  category: z.enum([
    "SQLI", "XSS", "PATH_TRAVERSAL", "COMMAND_INJECTION", "LFI", "RFI",
    "MALICIOUS_HEADER", "PROTOCOL_ANOMALY", "SUSPICIOUS_METHOD",
    "MALFORMED_ENCODING",
  ]),
  action: z.enum(["BLOCK", "ALLOW", "LOG"]),
  priority: z.number().int().min(0).max(100_000),
  literals: z.array(z.string().min(1).max(512)).min(1).max(32),
}).strict();

const wafSettingsSchema = z.object({
  enabled: z.boolean(),
  maxInspectionBodyBytes: z.number().int().min(1_024).max(262_144),
  rules: z.array(wafRuleRuntimeSchema).max(1_000),
}).strict();

const rateLimitRuleRuntimeSchema = z.object({
  id: z.string().min(1).max(80).uuid(),
  organizationId: z.uuid(),
  proxyApplicationId: z.uuid(),
  hostname: z.string().min(1).max(maximumHostnameLength).nullable(),
  endpointPattern: z.string().max(512).nullable(),
  methods: z.array(z.string().regex(/^[A-Z]{3,16}$/)).max(16),
  scopeTypes: z.array(z.enum(["SOURCE_IP", "USER", "API_KEY", "ORGANIZATION", "APPLICATION", "HOSTNAME", "ENDPOINT"])).min(1).max(7),
  algorithm: z.enum(["SLIDING_WINDOW", "TOKEN_BUCKET"]),
  action: z.enum(["BLOCK", "LOG"]),
  priority: z.number().int().min(0).max(100_000),
  version: z.number().int().positive(),
  requestLimit: z.number().int().min(1).max(10_000).nullable(),
  windowMs: z.number().int().min(1_000).max(86_400_000).nullable(),
  bucketCapacity: z.number().int().min(1).max(10_000).nullable(),
  refillPerSecond: z.number().min(0.0001).max(100_000).nullable(),
}).strict().superRefine((rule, context) => {
  if (rule.algorithm === "SLIDING_WINDOW" && (rule.requestLimit === null || rule.windowMs === null)) {
    context.addIssue({ code: "custom", path: ["requestLimit"], message: "Sliding-window settings are required" });
  }
  if (rule.algorithm === "TOKEN_BUCKET" && (rule.bucketCapacity === null || rule.refillPerSecond === null)) {
    context.addIssue({ code: "custom", path: ["bucketCapacity"], message: "Token-bucket settings are required" });
  }
  if (rule.scopeTypes.some((scope) => scope === "USER" || scope === "API_KEY")) {
    context.addIssue({ code: "custom", path: ["scopeTypes"], message: "Proxy policies cannot resolve user or API-key identities" });
  }
  if (rule.scopeTypes.includes("ENDPOINT") && !rule.endpointPattern) {
    context.addIssue({ code: "custom", path: ["endpointPattern"], message: "Endpoint scope requires an exact path pattern" });
  }
});
const rateLimitSettingsSchema = z.array(rateLimitRuleRuntimeSchema).max(500);

const ddosProtectionRuntimeSchema = z.object({
  id: z.uuid(),
  organizationId: z.uuid(),
  proxyApplicationId: z.uuid(),
  hostname: z.string().min(1).max(maximumHostnameLength),
  enabled: z.boolean(),
  emergencyMode: z.boolean(),
  sensitivity: z.enum(["LOW", "STANDARD", "HIGH"]),
  windowMs: z.number().int().min(10_000).max(60_000)
    .refine((value) => value % 10_000 === 0),
  requestThreshold: z.number().int().min(10).max(50_000),
  expensiveRequestThreshold: z.number().int().min(10).max(10_000),
  expensiveEndpointPrefixes: z.array(
    z.string().min(1).max(512)
      .refine((value) => value.startsWith("/") && !/[?#\r\n]/.test(value)),
  ).max(20),
  baselineMultiplier: z.number().min(1).max(20),
  baselineLearningWindows: z.number().int().min(1).max(12).optional(),
  baselineMinimumRequests: z.number().int().min(10).max(50_000).optional(),
  methodDeviationPercent: z.number().int().min(10).max(100).optional(),
  sourceConcentrationPercent: z.number().int().min(50).max(100).optional(),
  sourceConcentrationDeviationPercent: z.number().int().min(10).max(100).optional(),
  sourceConcentrationMinimumRequests: z.number().int().min(20).max(50_000).optional(),
  slowRequestTimeoutMs: z.number().int().min(1_000).max(120_000).optional(),
  suspiciousUserAgentPatterns: z.array(
    z.string().trim().min(1).max(64).regex(/^[a-z0-9][a-z0-9._ -]*$/i),
  ).max(20).optional(),
  suspiciousHeaderNames: z.array(
    z.string().trim().min(1).max(128).regex(/^[!#$%&'*+-.^_`|~0-9a-z]+$/i),
  ).max(20).optional(),
  mitigationAction: z.enum(["LOG", "THROTTLE", "BLOCK"]),
  mitigationDurationSeconds: z.number().int().min(1).max(300),
  maxInflightOriginRequests: z.number().int().min(1).max(10_000),
  version: z.number().int().positive(),
}).strict();

const botRuleRuntimeSchema = z.object({
  id: z.string().min(1).max(80).regex(/^[A-Za-z0-9._-]+$/),
  priority: z.number().int().min(0).max(100_000),
  classification: z.enum([
    "VERIFIED_BOT",
    "LIKELY_BOT",
    "SUSPICIOUS_AUTOMATION",
    "HUMAN_LIKE",
    "UNKNOWN",
  ]),
  crawler: z.enum(["googlebot", "bingbot", "duckduckbot"]).optional(),
  action: z.enum(["ALLOW", "LOG", "RATE_LIMIT", "BLOCK"]),
  rateLimitPolicyId: z.uuid().optional(),
}).strict().superRefine((rule, context) => {
  if ((rule.action === "RATE_LIMIT") !== (rule.rateLimitPolicyId !== undefined)) {
    context.addIssue({
      code: "custom",
      path: ["rateLimitPolicyId"],
      message: "RATE_LIMIT rules require exactly one linked rate-limit policy",
    });
  }
  if (rule.classification === "HUMAN_LIKE" && !["ALLOW", "LOG"].includes(rule.action)) {
    context.addIssue({
      code: "custom",
      path: ["action"],
      message: "Human-like classifications may only be allowed or logged",
    });
  }
  if (rule.crawler && rule.classification !== "VERIFIED_BOT") {
    context.addIssue({
      code: "custom",
      path: ["crawler"],
      message: "Crawler matching requires VERIFIED_BOT classification",
    });
  }
});

const botManagementRuntimeSchema = z.object({
  id: z.uuid(),
  organizationId: z.uuid(),
  proxyApplicationId: z.uuid(),
  hostname: z.string().min(1).max(maximumHostnameLength).nullable(),
  enabled: z.boolean(),
  defaultAction: z.enum(["ALLOW", "LOG"]),
  rules: z.array(botRuleRuntimeSchema).max(100),
  frequencyLimit: z.number().int().min(10).max(10_000),
  burstIntervalMs: z.number().int().min(10).max(10_000).default(100),
  mitigationSeconds: z.number().int().min(1).max(300),
  version: z.number().int().positive(),
}).strict().superRefine((policy, context) => {
  const ids = new Set<string>();
  for (const [index, rule] of policy.rules.entries()) {
    if (ids.has(rule.id)) {
      context.addIssue({
        code: "custom",
        path: ["rules", index, "id"],
        message: "Bot rule IDs must be unique",
      });
    }
    ids.add(rule.id);
  }
});

const firewallNetworkSchema = z.string().trim().min(1).max(64)
  .transform((value, context) => {
    try {
      return normalizeFirewallNetwork(value).value;
    } catch {
      context.addIssue({
        code: "custom",
        message: "Firewall network must be a valid IPv4/IPv6 address or CIDR",
      });
      return z.NEVER;
    }
  });

const firewallRuleRuntimeSchema = z.object({
  id: z.uuid(),
  policyId: z.uuid(),
  policyHostname: z.string().min(1).max(maximumHostnameLength).nullable(),
  policyVersion: z.number().int().positive(),
  priority: z.number().int().min(0).max(100_000),
  network: firewallNetworkSchema,
  action: z.enum(["ALLOW", "BLOCK", "LOG"]),
  startsAt: z.iso.datetime().nullable(),
  expiresAt: z.iso.datetime().nullable(),
}).strict();

const firewallSettingsSchema = z.object({
  enabled: z.boolean(),
  organizationId: z.uuid(),
  proxyApplicationId: z.uuid(),
  hostname: z.string().min(1).max(maximumHostnameLength),
  defaultAction: z.enum(["ALLOW", "BLOCK", "LOG"]),
  defaultPolicyId: z.uuid(),
  defaultPolicyVersion: z.number().int().positive(),
  rules: z.array(firewallRuleRuntimeSchema).max(200),
}).strict().superRefine((settings, context) => {
  const seenRules = new Set<string>();
  const seenNetworks = new Set<string>();
  for (const [index, rule] of settings.rules.entries()) {
    if (seenRules.has(rule.id)) {
      context.addIssue({
        code: "custom",
        path: ["rules", index, "id"],
        message: "Firewall rule IDs must be unique within a route",
      });
    }
    seenRules.add(rule.id);
    if (rule.policyHostname !== null && rule.policyHostname !== settings.hostname) {
      context.addIssue({
        code: "custom",
        path: ["rules", index, "policyHostname"],
        message: "Firewall policy hostname does not match the route",
      });
    }
    const networkKey = `${rule.policyId}:${rule.network}`;
    if (seenNetworks.has(networkKey)) {
      context.addIssue({
        code: "custom",
        path: ["rules", index, "network"],
        message: "A firewall policy cannot configure the same network more than once",
      });
    }
    seenNetworks.add(networkKey);
    if (
      rule.startsAt !== null &&
      rule.expiresAt !== null &&
      Date.parse(rule.startsAt) >= Date.parse(rule.expiresAt)
    ) {
      context.addIssue({
        code: "custom",
        path: ["rules", index, "expiresAt"],
        message: "Firewall rule expiry must be later than its start time",
      });
    }
  }
});

const apiSchemaOperationSchema = z.object({
  method: z.enum(["GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS"]),
  path: z.string().min(1).max(2048),
  parameters: z.array(z.object({
    name: z.string().min(1).max(100),
    in: z.enum(["path","query","header","cookie"]),
    required: z.boolean(),
    schema: z.record(z.string(), z.unknown()).optional(),
  }).strict()).max(200).default([]),
  requestContentTypes: z.array(z.string().min(1).max(128)).max(20).default([]),
  requestBodyRequired: z.boolean().default(false),
  requestBodySchema: z.record(z.string(), z.unknown()).nullable().default(null),
  responses: z.record(z.string(), z.unknown()).optional(),
}).strict();

const apiSecuritySettingsSchema = z.object({
  enabled: z.boolean(),
  organizationId: z.uuid(),
  proxyApplicationId: z.uuid(),
  hostname: z.string().min(1).max(maximumHostnameLength),
  mode: z.enum(["MONITOR","ENFORCE"]),
  maxRequestBodyBytes: z.number().int().min(1024).max(262144),
  invalidRequestThreshold: z.number().int().min(1).max(100000),
  invalidRequestWindowMs: z.number().int().min(1000).max(3600000),
  endpointRequestThreshold: z.number().int().min(1).max(100000),
  endpointWindowMs: z.number().int().min(1000).max(3600000),
  authFailureThreshold: z.number().int().min(1).max(100000),
  authFailureWindowMs: z.number().int().min(1000).max(3600000),
  expensivePathPrefixes: z.array(z.string().min(1).max(512)).max(100).default([]),
  policyId: z.uuid(),
  policyVersion: z.number().int().positive(),
  operations: z.array(apiSchemaOperationSchema).max(1000).default([]),
}).strict();

const originShieldPolicyRuntimeSchema = z.object({
  regionId: z.uuid(),
  deduplicateOriginRequests: z.boolean(),
  fillConcurrency: z.number().int().min(1).max(1_000),
}).strict();

const originShieldRuntimeSchema = z.object({
  organizationId: z.uuid(),
  applicationId: z.uuid(),
  hostname: z.string().trim().min(1).max(maximumHostnameLength)
    .transform((value) => normalizeProxyHostname(value)),
  policies: z.array(originShieldPolicyRuntimeSchema).min(1).max(32)
    .refine(
      (policies) => new Set(policies.map((policy) => policy.regionId)).size === policies.length,
      "Origin shield policy regions must be unique",
    ),
}).strict();

function validateRateLimitRouteIdentity(
  route: {
    readonly applicationId?: string | undefined;
    readonly organizationId?: string | undefined;
    readonly hostname: string;
    readonly rateLimits?: readonly z.infer<typeof rateLimitRuleRuntimeSchema>[] | undefined;
    readonly ddosProtection?: z.infer<typeof ddosProtectionRuntimeSchema> | undefined;
    readonly botManagement?: z.infer<typeof botManagementRuntimeSchema> | undefined;
    readonly firewall?: z.infer<typeof firewallSettingsSchema> | undefined;
    readonly apiSecurity?: z.infer<typeof apiSecuritySettingsSchema> | undefined;
    readonly shield?: z.infer<typeof originShieldRuntimeSchema> | undefined;
  },
  context: z.RefinementCtx,
): void {
  const seen = new Set<string>();
  if (
    route.shield &&
    (
      !route.applicationId ||
      !route.organizationId ||
      route.shield.applicationId !== route.applicationId ||
      route.shield.organizationId !== route.organizationId ||
      route.shield.hostname !== route.hostname
    )
  ) {
    context.addIssue({
      code: "custom",
      path: ["shield"],
      message: "Origin shield policy tenant, application, or hostname does not match the route",
    });
  }
  if (
    route.apiSecurity &&
    (
      !route.applicationId ||
      !route.organizationId ||
      route.apiSecurity.proxyApplicationId !== route.applicationId ||
      route.apiSecurity.organizationId !== route.organizationId ||
      route.apiSecurity.hostname !== route.hostname
    )
  ) {
    context.addIssue({
      code: "custom",
      path: ["apiSecurity"],
      message: "API security policy scope does not match the route",
    });
  }
  for (const [index, policy] of (route.rateLimits ?? []).entries()) {
    if (
      !route.applicationId ||
      !route.organizationId ||
      policy.proxyApplicationId !== route.applicationId ||
      policy.organizationId !== route.organizationId ||
      (policy.hostname !== null && policy.hostname !== route.hostname)
    ) {
      context.addIssue({
        code: "custom",
        path: ["rateLimits", index],
        message: "Rate-limit policy tenant, application, or hostname does not match the route",
      });
    }
    if (seen.has(policy.id)) {
      context.addIssue({
        code: "custom",
        path: ["rateLimits", index, "id"],
        message: "Rate-limit policy IDs must be unique within a route",
      });
    }
    seen.add(policy.id);
  }
  const ddos = route.ddosProtection;
  if (
    ddos &&
    (!route.applicationId ||
      !route.organizationId ||
      ddos.proxyApplicationId !== route.applicationId ||
      ddos.organizationId !== route.organizationId ||
      ddos.hostname !== route.hostname)
  ) {
    context.addIssue({
      code: "custom",
      path: ["ddosProtection"],
      message: "DDoS policy tenant, application, or hostname does not match the route",
    });
  }
  const botPolicy = route.botManagement;
  if (
    botPolicy &&
    (!route.applicationId ||
      !route.organizationId ||
      botPolicy.proxyApplicationId !== route.applicationId ||
      botPolicy.organizationId !== route.organizationId ||
      (botPolicy.hostname !== null && botPolicy.hostname !== route.hostname))
  ) {
    context.addIssue({
      code: "custom",
      path: ["botManagement"],
      message: "Bot policy tenant, application, or hostname does not match the route",
    });
  }
  const firewall = route.firewall;
  if (
    firewall &&
    (!route.applicationId ||
      !route.organizationId ||
      firewall.proxyApplicationId !== route.applicationId ||
      firewall.organizationId !== route.organizationId ||
      firewall.hostname !== route.hostname)
  ) {
    context.addIssue({
      code: "custom",
      path: ["firewall"],
      message: "Firewall policy tenant, application, or hostname does not match the route",
    });
  }
  for (const [index, rule] of (firewall?.rules ?? []).entries()) {
    if (
      !route.applicationId ||
      !route.organizationId ||
      (rule.policyHostname !== null && rule.policyHostname !== route.hostname)
    ) {
      context.addIssue({
        code: "custom",
        path: ["firewall", "rules", index],
        message: "Firewall rule scope does not match the route",
      });
    }
  }
  for (const [index, rule] of (botPolicy?.rules ?? []).entries()) {
    if (!rule.rateLimitPolicyId) continue;
    const linkedPolicy = (route.rateLimits ?? []).find(
      (policy) => policy.id === rule.rateLimitPolicyId,
    );
    if (
      !linkedPolicy ||
      linkedPolicy.action !== "BLOCK" ||
      linkedPolicy.scopeTypes.length !== 1 ||
      linkedPolicy.scopeTypes[0] !== "SOURCE_IP" ||
      linkedPolicy.hostname !== null && linkedPolicy.hostname !== route.hostname ||
      linkedPolicy.endpointPattern !== null ||
      linkedPolicy.methods.length !== 0
    ) {
      context.addIssue({
        code: "custom",
        path: ["botManagement", "rules", index, "rateLimitPolicyId"],
        message: "Bot RATE_LIMIT rules require an application-wide blocking source-IP policy",
      });
    }
  }
}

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
  waf: wafSettingsSchema.optional(),
  rateLimits: rateLimitSettingsSchema.optional(),
  ddosProtection: ddosProtectionRuntimeSchema.optional(),
  botManagement: botManagementRuntimeSchema.optional(),
  firewall: firewallSettingsSchema.optional(),
  apiSecurity: apiSecuritySettingsSchema.optional(),
  shield: originShieldRuntimeSchema.optional(),
  apiSchemaOperations: z.array(apiSchemaOperationSchema).max(1000).optional(),
}).strict().superRefine(validateRateLimitRouteIdentity);

const multiOriginRouteSchema = z.object({
  applicationId: z.uuid().optional(),
  organizationId: z.uuid().optional(),
  hostname: z.string().trim().min(1).max(maximumHostnameLength)
    .transform((value) => normalizeProxyHostname(value)),
  enabled: z.boolean(),
  routing: routingSettingsSchema,
  origins: z.array(originRouteSchema).min(1).max(50),
  cache: cacheSettingsSchema.optional(),
  waf: wafSettingsSchema.optional(),
  rateLimits: rateLimitSettingsSchema.optional(),
  ddosProtection: ddosProtectionRuntimeSchema.optional(),
  botManagement: botManagementRuntimeSchema.optional(),
  firewall: firewallSettingsSchema.optional(),
  apiSecurity: apiSecuritySettingsSchema.optional(),
  shield: originShieldRuntimeSchema.optional(),
  apiSchemaOperations: z.array(apiSchemaOperationSchema).max(1000).optional(),
}).strict().superRefine((route, context) => {
  validateRateLimitRouteIdentity(route, context);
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

const tlsCertificateMetadataSchema = z.object({
  certificateId: z.uuid(),
  organizationId: z.uuid(),
  primaryHostname: z.string().trim().min(1).max(maximumHostnameLength)
    .transform((value) => normalizeProxyHostname(value)),
  hostnames: z.array(
    z.string().trim().min(1).max(maximumHostnameLength)
      .transform((value) => normalizeProxyHostname(value)),
  ).min(1).max(100)
    .refine((values) => new Set(values).size === values.length, "Certificate hostnames must be unique"),
  fingerprintSha256: z.string().regex(/^[a-f0-9]{64}$/),
  notBefore: z.iso.datetime(),
  notAfter: z.iso.datetime(),
  keyVersion: z.number().int().positive().default(1),
}).strict();

export type ProxyTlsCertificateMetadata = z.infer<typeof tlsCertificateMetadataSchema>;

const proxyConfigurationSchema = z.object({
  mode: z.enum(["local-development", "production"]),
  tlsCertificates: z.array(tlsCertificateMetadataSchema).max(1_000).default([]),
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

  const seenCertificateIds = new Set<string>();
  const seenCertificateHostnames = new Set<string>();
  for (const [index, certificate] of configuration.tlsCertificates.entries()) {
    if (seenCertificateIds.has(certificate.certificateId)) {
      context.addIssue({
        code: "custom",
        path: ["tlsCertificates", index, "certificateId"],
        message: "Duplicate TLS certificate ID in proxy configuration",
      });
    }
    seenCertificateIds.add(certificate.certificateId);
    if (!certificate.hostnames.includes(certificate.primaryHostname)) {
      context.addIssue({
        code: "custom",
        path: ["tlsCertificates", index, "primaryHostname"],
        message: "Primary hostname must be included in certificate hostnames",
      });
    }
    for (const hostname of certificate.hostnames) {
      if (seenCertificateHostnames.has(hostname)) {
        context.addIssue({
          code: "custom",
          path: ["tlsCertificates", index, "hostnames"],
          message: "Duplicate TLS certificate hostname in proxy configuration",
        });
      }
      seenCertificateHostnames.add(hostname);
    }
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
export type ProxyRouteOriginShield = z.infer<typeof originShieldRuntimeSchema>;
export type ProxyRouteOriginShieldPolicy = z.infer<typeof originShieldPolicyRuntimeSchema>;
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
  readonly browserTtlSeconds?: number | null | undefined;
  readonly queryStringMode?: "INCLUDE_SORTED" | "IGNORE_ALL" | undefined;
  readonly bypassPathPrefixes: readonly string[];
  readonly bypassQueryKeys: readonly string[];
}

const disabledCacheSettings: ProxyRouteCacheSettings = {
  enabled: false,
  defaultTtlSeconds: 60,
  maxTtlSeconds: 3_600,
  browserTtlSeconds: null,
  queryStringMode: "INCLUDE_SORTED",
  bypassPathPrefixes: [],
  bypassQueryKeys: [],
};

export function getProxyRouteCacheSettings(
  route: ProxyRouteConfiguration,
): ProxyRouteCacheSettings {
  return route.cache ?? disabledCacheSettings;
}

export type ProxyRouteWafSettings = z.infer<typeof wafSettingsSchema>;
export type ProxyRouteRateLimit = z.infer<typeof rateLimitRuleRuntimeSchema>;
export type ProxyRouteDdosProtection = z.infer<typeof ddosProtectionRuntimeSchema>;
export type ProxyRouteBotManagement = z.infer<typeof botManagementRuntimeSchema>;
export type ProxyRouteFirewall = z.infer<typeof firewallSettingsSchema>;
export type ProxyRouteApiSecurity = z.infer<typeof apiSecuritySettingsSchema>;

export function getProxyRouteRateLimits(
  route: ProxyRouteConfiguration,
): readonly ProxyRouteRateLimit[] {
  return route.rateLimits ?? [];
}

export function getProxyRouteDdosProtection(
  route: ProxyRouteConfiguration,
): ProxyRouteDdosProtection | undefined {
  return route.ddosProtection;
}

export function getProxyRouteBotManagement(
  route: ProxyRouteConfiguration,
): ProxyRouteBotManagement | undefined {
  return route.botManagement;
}

export function getProxyRouteFirewall(
  route: ProxyRouteConfiguration,
): ProxyRouteFirewall | undefined {
  return route.firewall;
}

export function getProxyRouteApiSecurity(
  route: ProxyRouteConfiguration,
): ProxyRouteApiSecurity | undefined {
  return route.apiSecurity;
}

export function getProxyRouteWafSettings(
  route: ProxyRouteConfiguration,
): ProxyRouteWafSettings {
  return route.waf ?? {
    enabled: false,
    maxInspectionBodyBytes: 65_536,
    rules: [],
  };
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

async function validateResolvedTargetAddresses(
  configuration: ProxyConfiguration,
  resolver: OriginAddressResolver,
  targetHostname: string,
): Promise<readonly ResolvedOriginAddress[]> {
  const allowedLocalAddresses = new Set(
    configuration.allowedLocalOriginAddresses,
  );
  let addresses: readonly ResolvedOriginAddress[];
  const family = isIP(targetHostname);
  try {
    addresses = family === 4 || family === 6
      ? [{ address: targetHostname, family }]
      : await resolver(targetHostname);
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

export async function validateResolvedOriginAddresses(
  configuration: ProxyConfiguration,
  route: ProxyRouteConfiguration,
  resolver: OriginAddressResolver,
  selectedOrigin: ProxyOriginRouteConfiguration = getProxyRouteOrigins(route)[0]!,
): Promise<readonly ResolvedOriginAddress[]> {
  return validateResolvedTargetAddresses(
    configuration,
    resolver,
    selectedOrigin.originHostname,
  );
}

/**
 * Shield endpoints are operator-configured deployment addresses, validated
 * with the same address policy as origins (production forbids loopback and
 * private ranges unless explicitly allowlisted for local development).
 */
export async function validateResolvedShieldAddresses(
  configuration: ProxyConfiguration,
  resolver: OriginAddressResolver,
  shieldHostname: string,
): Promise<readonly ResolvedOriginAddress[]> {
  return validateResolvedTargetAddresses(configuration, resolver, shieldHostname);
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
