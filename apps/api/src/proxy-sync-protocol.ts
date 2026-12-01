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

export interface ProxyRuntimeAcknowledgement {
  readonly schemaVersion: 1;
  readonly observedGeneration: number | null;
  readonly observedHash: string | null;
  readonly activeGeneration: number;
  readonly activeHash: string | null;
  readonly applications: readonly ProxyRuntimeApplication[];
  readonly errorCode: string | null;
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
  errorCode: z.string().regex(/^[a-z0-9_]{1,80}$/).nullable(),
  updatedAt: z.string().datetime(),
}).strict();

const maximumSyncFileBytes = 16 * 1024 * 1024;
const allowedSyncFiles = new Set(["manifest.json", "acknowledgement.json"]);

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
      canonicalJson({ ...application.configuration, routes: [] }) !==
      canonicalJson({ ...configuration, routes: [] }),
    )
  ) {
    throw new Error("Runtime manifest configuration does not match its applications");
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
  fileName: "manifest.json" | "acknowledgement.json",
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
  fileName: "manifest.json" | "acknowledgement.json",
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
