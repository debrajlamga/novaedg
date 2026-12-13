import { createHash, randomUUID } from "node:crypto";
import {
  chmod,
  lstat,
  mkdir,
  open,
  readFile,
  rename,
  rm,
} from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { canonicalJson, configurationHash } from "./canonical-json.js";
import {
  getProxyRouteCacheSettings,
  getProxyRouteOrigins,
  normalizeProxyHostname,
  parseProxyConfiguration,
  parseProxyRuntimeConfiguration,
  type ProxyConfiguration,
} from "./proxy-config.js";
import {
  proxyOriginRoutingKey,
  type RuntimeOriginHealth,
} from "./proxy-routing.js";

export interface ProxyRuntimeApplication {
  readonly applicationId: string;
  readonly organizationId: string;
  readonly versionId: string;
  readonly version: number;
  readonly hash: string;
}

export interface ProxyRuntimeApplicationSnapshot extends ProxyRuntimeApplication {
  readonly configuration: ProxyConfiguration;
  readonly routingState?: ProxyRuntimeApplicationRoutingState;
}

export interface ProxyRuntimeApplicationRoutingState {
  readonly eligibleHostnames: readonly string[];
  readonly origins: readonly RuntimeOriginHealth[];
}

export interface ProxyRuntimeManifest {
  readonly schemaVersion: 1;
  readonly generation: number;
  readonly hash: string;
  readonly applications: readonly ProxyRuntimeApplicationSnapshot[];
  readonly configuration: ProxyConfiguration;
}

export interface ProxyRuntimeTlsCertificate {
  readonly certificateId: string;
  readonly organizationId: string;
  readonly primaryHostname: string;
  readonly fingerprintSha256: string;
  readonly status: "ACTIVE";
}

export interface ProxyRuntimeAcknowledgement {
  readonly schemaVersion: 1;
  readonly observedGeneration: number | null;
  readonly observedHash: string | null;
  readonly activeGeneration: number;
  readonly activeHash: string | null;
  readonly applications: readonly ProxyRuntimeApplication[];
  readonly tlsCertificates?: readonly ProxyRuntimeTlsCertificate[] | undefined;
  readonly cacheMetrics?: readonly ProxyRuntimeCacheMetrics[] | undefined;
  readonly errorCode: string | null;
  readonly updatedAt: string;
}

export interface ProxyRuntimeCacheMetrics {
  readonly organizationId: string;
  readonly applicationId: string;
  readonly settings: {
    readonly enabled: boolean;
    readonly defaultTtlSeconds: number;
    readonly maxTtlSeconds: number;
    readonly browserTtlSeconds?: number | null | undefined;
    readonly queryStringMode?: "INCLUDE_SORTED" | "IGNORE_ALL" | undefined;
    readonly bypassPathPrefixes: readonly string[];
    readonly bypassQueryKeys: readonly string[];
  };
  readonly metrics: {
    readonly maximumBytes: number;
    readonly maximumObjectBytes: number;
    readonly entries: number;
    readonly bytes: number;
    readonly hits: number;
    readonly misses: number;
    readonly bypasses: number;
    readonly expired: number;
    readonly revalidated?: number | undefined;
    readonly stored: number;
    readonly evictions: number;
    readonly storageErrors: number;
  } | null;
}

export type ProxyCachePurgeCommand =
  | {
    readonly id: string;
    readonly organizationId: string;
    readonly applicationId: string;
    readonly scope: "URL";
    readonly hostname: string;
    readonly requestTarget: string;
  }
  | {
    readonly id: string;
    readonly organizationId: string;
    readonly applicationId: string;
    readonly scope: "PREFIX";
    readonly hostname: string;
    readonly pathPrefix: string;
  }
  | {
    readonly id: string;
    readonly organizationId: string;
    readonly applicationId: string;
    readonly scope: "HOSTNAME";
    readonly hostname: string;
  }
  | {
    readonly id: string;
    readonly organizationId: string;
    readonly applicationId: string;
    readonly scope: "APPLICATION";
  };

export interface ProxyCachePurgeAcknowledgement {
  readonly id: string;
  readonly entriesRemoved: number;
  readonly bytesRemoved: number;
  readonly errorCode: "cache_storage_unavailable" | "cache_purge_failed" | null;
}

export interface ProxyCachePurgeBatch {
  readonly schemaVersion: 1;
  readonly requests: readonly ProxyCachePurgeCommand[];
}

export interface ProxyCachePurgeAcknowledgementBatch {
  readonly schemaVersion: 1;
  readonly results: readonly ProxyCachePurgeAcknowledgement[];
  readonly updatedAt: string;
}

const applicationMetadataSchema = z.object({
  applicationId: z.string().uuid(),
  organizationId: z.string().uuid(),
  versionId: z.string().uuid(),
  version: z.number().int().positive(),
  hash: z.string().regex(/^[a-f0-9]{64}$/),
}).strict();

const acknowledgementSchema = z.object({
  schemaVersion: z.literal(1),
  observedGeneration: z.number().int().positive().nullable(),
  observedHash: z.string().regex(/^[a-f0-9]{64}$/).nullable(),
  activeGeneration: z.number().int().nonnegative(),
  activeHash: z.string().regex(/^[a-f0-9]{64}$/).nullable(),
  applications: z.array(applicationMetadataSchema).max(1_000),
  tlsCertificates: z.array(z.object({
    certificateId: z.string().uuid(),
    organizationId: z.string().uuid(),
    primaryHostname: z.string().min(1).max(253),
    fingerprintSha256: z.string().regex(/^[a-f0-9]{64}$/),
    status: z.literal("ACTIVE"),
  }).strict()).max(1_000).optional(),
  cacheMetrics: z.array(z.object({
    organizationId: z.string().uuid(),
    applicationId: z.string().uuid(),
    settings: z.object({
      enabled: z.boolean(),
      defaultTtlSeconds: z.number().int().min(1).max(31_536_000),
      maxTtlSeconds: z.number().int().min(1).max(31_536_000),
      browserTtlSeconds: z.number().int().min(0).max(31_536_000).nullable().optional(),
      queryStringMode: z.enum(["INCLUDE_SORTED", "IGNORE_ALL"]).optional(),
      bypassPathPrefixes: z.array(z.string().max(512)).max(100),
      bypassQueryKeys: z.array(z.string().max(128)).max(100),
    }).strict(),
    metrics: z.object({
      maximumBytes: z.number().int().positive(),
      maximumObjectBytes: z.number().int().positive(),
      entries: z.number().int().nonnegative(),
      bytes: z.number().int().nonnegative(),
      hits: z.number().int().nonnegative(),
      misses: z.number().int().nonnegative(),
      bypasses: z.number().int().nonnegative(),
      expired: z.number().int().nonnegative(),
      revalidated: z.number().int().nonnegative().optional(),
      stored: z.number().int().nonnegative(),
      evictions: z.number().int().nonnegative(),
      storageErrors: z.number().int().nonnegative(),
    }).strict().nullable(),
  }).strict()).max(1_000).optional(),
  errorCode: z.string().regex(/^[a-z0-9_]{1,80}$/).nullable(),
  updatedAt: z.string().datetime(),
}).strict();

const cachePurgeCommandSchema = z.discriminatedUnion("scope", [
  z.object({
    id: z.string().uuid(),
    organizationId: z.string().uuid(),
    applicationId: z.string().uuid(),
    scope: z.literal("URL"),
    hostname: z.string().min(1).max(253)
      .transform((value) => normalizeProxyHostname(value)),
    requestTarget: z.string().startsWith("/").max(2_048)
      .refine((value) =>
        !value.startsWith("//") &&
        !value.includes("#") &&
        !value.includes("\\") &&
        !/[\u0000-\u001f\u007f]/.test(value),
      ),
  }).strict(),
  z.object({
    id: z.string().uuid(),
    organizationId: z.string().uuid(),
    applicationId: z.string().uuid(),
    scope: z.literal("PREFIX"),
    hostname: z.string().min(1).max(253)
      .transform((value) => normalizeProxyHostname(value)),
    pathPrefix: z.string().startsWith("/").max(2_048)
      .refine((value) =>
        !value.startsWith("//") &&
        !value.includes("?") &&
        !value.includes("#") &&
        !value.includes("\\") &&
        !/[\u0000-\u0020\u007f]/.test(value),
      ),
  }).strict(),
  z.object({
    id: z.string().uuid(),
    organizationId: z.string().uuid(),
    applicationId: z.string().uuid(),
    scope: z.literal("HOSTNAME"),
    hostname: z.string().min(1).max(253)
      .transform((value) => normalizeProxyHostname(value)),
  }).strict(),
  z.object({
    id: z.string().uuid(),
    organizationId: z.string().uuid(),
    applicationId: z.string().uuid(),
    scope: z.literal("APPLICATION"),
  }).strict(),
]);

const cachePurgeBatchSchema = z.object({
  schemaVersion: z.literal(1),
  requests: z.array(cachePurgeCommandSchema).max(100),
}).strict();

const cachePurgeAcknowledgementBatchSchema = z.object({
  schemaVersion: z.literal(1),
  results: z.array(z.object({
    id: z.string().uuid(),
    entriesRemoved: z.number().int().nonnegative(),
    bytesRemoved: z.number().int().nonnegative(),
    errorCode: z.enum([
      "cache_storage_unavailable",
      "cache_purge_failed",
    ]).nullable(),
  }).strict()).max(100),
  updatedAt: z.string().datetime(),
}).strict();

const maximumSyncFileBytes = 16 * 1024 * 1024;
const allowedSyncFiles = new Set([
  "manifest.json",
  "acknowledgement.json",
  "cache-purges.json",
  "cache-purge-acknowledgements.json",
]);

export function proxyRuntimeManifestHash(
  applications: readonly ProxyRuntimeApplicationSnapshot[],
  configuration: ProxyConfiguration,
): string {
  const content = {
    applications: applications.map((application) => ({
      applicationId: application.applicationId,
      organizationId: application.organizationId,
      versionId: application.versionId,
      version: application.version,
      hash: application.hash,
      ...(application.routingState === undefined
        ? {}
        : { routingState: application.routingState }),
      configuration: application.configuration,
    })),
    configuration,
  };
  return createHash("sha256")
    .update(canonicalJson(content), "utf8")
    .digest("hex");
}

function parseRoutingState(
  input: unknown,
  configuration: ProxyConfiguration,
): ProxyRuntimeApplicationRoutingState {
  const defaultState = {
    eligibleHostnames: configuration.routes
      .filter((route) => route.enabled)
      .map((route) => route.hostname),
    origins: [],
  };
  const schema = z.object({
    eligibleHostnames: z.array(z.string().min(1).max(253)).max(1_000),
    origins: z.array(z.object({
      originKey: z.string().min(1).max(1_024),
      enabled: z.boolean(),
      removed: z.boolean(),
      monitoringEnabled: z.boolean(),
      healthStatus: z.enum(["UNKNOWN", "HEALTHY", "DEGRADED", "UNHEALTHY", "DISABLED"]),
      lastCheckAt: z.string().datetime().nullable(),
    }).strict()).max(50),
  }).strict();
  const parsed = schema.safeParse(input === undefined ? defaultState : input);
  if (!parsed.success) {
    throw new Error("Runtime application routing state is invalid");
  }
  const routeHostnames = new Set(configuration.routes.map((route) => route.hostname));
  const eligibleHostnames = new Set<string>();
  for (const hostname of parsed.data.eligibleHostnames) {
    const normalized = normalizeProxyHostname(hostname);
    if (!routeHostnames.has(normalized) || eligibleHostnames.has(normalized)) {
      throw new Error("Runtime application routing hostname is invalid");
    }
    eligibleHostnames.add(normalized);
  }
  const configuredOriginKeys = new Set(
    configuration.routes.flatMap((route) =>
      getProxyRouteOrigins(route).map(proxyOriginRoutingKey),
    ),
  );
  const originKeys = new Set<string>();
  for (const origin of parsed.data.origins) {
    if (
      !configuredOriginKeys.has(origin.originKey) ||
      originKeys.has(origin.originKey)
    ) {
      throw new Error("Runtime application routing origin is invalid");
    }
    originKeys.add(origin.originKey);
  }
  return parsed.data;
}

export function createProxyRuntimeManifest(
  generation: number,
  applications: readonly ProxyRuntimeApplicationSnapshot[],
  configuration: ProxyConfiguration,
): ProxyRuntimeManifest {
  if (!Number.isSafeInteger(generation) || generation < 1) {
    throw new Error("Runtime manifest generation is invalid");
  }
  const snapshots = [...applications]
    .map((application) => {
      const appConfiguration = parseProxyConfiguration(application.configuration);
      return {
        ...application,
        configuration: appConfiguration,
        routingState: parseRoutingState(
          application.routingState,
          appConfiguration,
        ),
      };
    })
    .sort((left, right) =>
      left.applicationId.localeCompare(right.applicationId),
    );
  const validatedConfiguration = parseProxyRuntimeConfiguration(configuration);
  for (const application of snapshots) {
    if (configurationHash(application.configuration) !== application.hash) {
      throw new Error("Application snapshot hash does not match");
    }
  }
  const hash = proxyRuntimeManifestHash(snapshots, validatedConfiguration);
  return parseProxyRuntimeManifest({
    schemaVersion: 1,
    generation,
    hash,
    applications: snapshots,
    configuration: validatedConfiguration,
  });
}

export function parseProxyRuntimeManifest(input: unknown): ProxyRuntimeManifest {
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    throw new Error("Runtime manifest is invalid");
  }
  const value = input as Record<string, unknown>;
  if (
    value.schemaVersion !== 1 ||
    !Number.isSafeInteger(value.generation) ||
    (value.generation as number) < 1 ||
    typeof value.hash !== "string" ||
    !/^[a-f0-9]{64}$/.test(value.hash) ||
    !Array.isArray(value.applications) ||
    value.applications.length > 1_000
  ) {
    throw new Error("Runtime manifest is invalid");
  }

  const applications: ProxyRuntimeApplicationSnapshot[] = [];
  const applicationIds = new Set<string>();
  for (const rawApplication of value.applications) {
    if (rawApplication === null || typeof rawApplication !== "object") {
      throw new Error("Runtime manifest application is invalid");
    }
    const candidate = rawApplication as Record<string, unknown>;
    const metadata = applicationMetadataSchema.safeParse({
      applicationId: candidate.applicationId,
      organizationId: candidate.organizationId,
      versionId: candidate.versionId,
      version: candidate.version,
      hash: candidate.hash,
    });
    if (!metadata.success || applicationIds.has(metadata.data.applicationId)) {
      throw new Error("Runtime manifest application is invalid");
    }
    applicationIds.add(metadata.data.applicationId);
    const appConfiguration = parseProxyConfiguration(candidate.configuration);
    if (configurationHash(appConfiguration) !== metadata.data.hash) {
      throw new Error("Application snapshot hash does not match");
    }
    for (const route of appConfiguration.routes) {
      if (
        (route.applicationId !== undefined &&
          route.applicationId !== metadata.data.applicationId) ||
        (route.organizationId !== undefined &&
          route.organizationId !== metadata.data.organizationId)
      ) {
        throw new Error("Runtime route tenant metadata does not match its application");
      }
    }
    const cacheSettings = appConfiguration.routes[0]
      ? getProxyRouteCacheSettings(appConfiguration.routes[0])
      : null;
    if (
      cacheSettings &&
      appConfiguration.routes.some((route) =>
        canonicalJson(getProxyRouteCacheSettings(route)) !==
        canonicalJson(cacheSettings),
      )
    ) {
      throw new Error("Runtime application cache settings are inconsistent");
    }
    applications.push({
      ...metadata.data,
      configuration: appConfiguration,
      ...(candidate.routingState === undefined
        ? {}
        : {
          routingState: parseRoutingState(
            candidate.routingState,
            appConfiguration,
          ),
        }),
    });
  }

  const configuration = parseProxyRuntimeConfiguration(value.configuration);
  const orderedApplications = [...applications].sort((left, right) =>
    left.applicationId.localeCompare(right.applicationId),
  );
  const routes = orderedApplications
    .flatMap((application) => application.configuration.routes)
    .sort((left, right) => left.hostname.localeCompare(right.hostname));
  const seenHostnames = new Set<string>();
  for (const route of routes) {
    if (seenHostnames.has(route.hostname)) {
      throw new Error("Runtime manifest contains duplicate hostnames");
    }
    seenHostnames.add(route.hostname);
  }
  if (
    canonicalJson(routes) !== canonicalJson(configuration.routes) ||
    orderedApplications.some((application) =>
      canonicalJson({ ...application.configuration, routes: [], tlsCertificates: [] }) !==
      canonicalJson({ ...configuration, routes: [], tlsCertificates: [] }),
    )
  ) {
    throw new Error("Runtime manifest configuration does not match its applications");
  }
  const routeOrganizationsByHostname = new Map<string, string>();
  for (const application of orderedApplications) {
    for (const route of application.configuration.routes) {
      routeOrganizationsByHostname.set(
        route.hostname,
        route.organizationId ?? application.organizationId,
      );
    }
  }
  for (const certificate of configuration.tlsCertificates) {
    for (const hostname of certificate.hostnames) {
      const routeOrgId = routeOrganizationsByHostname.get(hostname);
      if (routeOrgId !== certificate.organizationId) {
        throw new Error("Runtime TLS certificate does not belong to an active tenant route");
      }
    }
  }
  const computedHash = proxyRuntimeManifestHash(
    orderedApplications,
    configuration,
  );
  if (computedHash !== value.hash) {
    throw new Error("Runtime manifest hash does not match");
  }
  return {
    schemaVersion: 1,
    generation: value.generation as number,
    hash: value.hash,
    applications: orderedApplications,
    configuration,
  };
}

export function parseProxyRuntimeAcknowledgement(
  input: unknown,
): ProxyRuntimeAcknowledgement {
  const parsed = acknowledgementSchema.safeParse(input);
  if (!parsed.success) {
    throw new Error("Runtime acknowledgement is invalid");
  }
  if (
    (parsed.data.observedGeneration === null) !==
      (parsed.data.observedHash === null) ||
    (parsed.data.activeGeneration === 0) !==
      (parsed.data.activeHash === null)
  ) {
    throw new Error("Runtime acknowledgement state is inconsistent");
  }
  const ids = new Set<string>();
  for (const application of parsed.data.applications) {
    if (ids.has(application.applicationId)) {
      throw new Error("Runtime acknowledgement contains duplicate applications");
    }
    ids.add(application.applicationId);
  }
  const cacheMetrics = parsed.data.cacheMetrics ?? [];
  const metricsByApplication = new Set<string>();
  const applicationsById = new Map(
    parsed.data.applications.map((application) => [
      application.applicationId,
      application.organizationId,
    ]),
  );
  for (const metrics of cacheMetrics) {
    const key = `${metrics.organizationId}\0${metrics.applicationId}`;
    if (
      metricsByApplication.has(key) ||
      applicationsById.get(metrics.applicationId) !== metrics.organizationId
    ) {
      throw new Error("Runtime acknowledgement cache metrics are invalid");
    }
    metricsByApplication.add(key);
  }
  return parsed.data;
}

export function parseProxyCachePurgeBatch(input: unknown): ProxyCachePurgeBatch {
  const parsed = cachePurgeBatchSchema.safeParse(input);
  if (!parsed.success) throw new Error("Proxy cache purge batch is invalid");
  return parsed.data;
}

export function parseProxyCachePurgeAcknowledgementBatch(
  input: unknown,
): ProxyCachePurgeAcknowledgementBatch {
  const parsed = cachePurgeAcknowledgementBatchSchema.safeParse(input);
  if (!parsed.success) {
    throw new Error("Proxy cache purge acknowledgement batch is invalid");
  }
  return parsed.data;
}

export function syncFilePath(directory: string, fileName: string): string {
  if (!allowedSyncFiles.has(fileName)) {
    throw new Error("Proxy synchronization file name is invalid");
  }
  return join(directory, fileName);
}

async function ensurePrivateDirectory(directory: string): Promise<void> {
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const directoryStats = await lstat(directory);
  if (!directoryStats.isDirectory() || directoryStats.isSymbolicLink()) {
    throw new Error("Proxy synchronization path must be a directory");
  }
  await chmod(directory, 0o700);
}

function isMissingFileError(error: unknown): boolean {
  return error !== null && typeof error === "object" && "code" in error &&
    error.code === "ENOENT";
}

export async function writeProxySyncFile(
  directory: string,
  fileName:
    | "manifest.json"
    | "acknowledgement.json"
    | "cache-purges.json"
    | "cache-purge-acknowledgements.json",
  value: unknown,
): Promise<void> {
  await ensurePrivateDirectory(directory);
  const target = syncFilePath(directory, fileName);
  const temporary = join(directory, `.${fileName}.${randomUUID()}.tmp`);
  const handle = await open(temporary, "wx", 0o600);
  try {
    await handle.writeFile(JSON.stringify(value), "utf8");
    await handle.sync();
  } catch (error) {
    await handle.close();
    await rm(temporary, { force: true });
    throw error;
  }
  await handle.close();
  await rename(temporary, target);
}

export async function readProxySyncFile(
  directory: string,
  fileName:
    | "manifest.json"
    | "acknowledgement.json"
    | "cache-purges.json"
    | "cache-purge-acknowledgements.json",
): Promise<unknown | null> {
  const path = syncFilePath(directory, fileName);
  let fileStats;
  try {
    fileStats = await lstat(path);
  } catch (error) {
    if (isMissingFileError(error)) return null;
    throw error;
  }
  if (
    !fileStats.isFile() ||
    fileStats.isSymbolicLink() ||
    fileStats.size > maximumSyncFileBytes
  ) {
    throw new Error("Proxy synchronization file is invalid");
  }
  let contents: string;
  try {
    contents = await readFile(path, "utf8");
  } catch (error) {
    if (isMissingFileError(error)) return null;
    throw error;
  }
  try {
    return JSON.parse(contents) as unknown;
  } catch {
    throw new Error("Proxy synchronization file is not valid JSON");
  }
}
