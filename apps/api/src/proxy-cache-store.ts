import { createHash, randomUUID } from "node:crypto";
import { constants } from "node:fs";
import {
  lstat,
  mkdir,
  open,
  readdir,
  rename,
  unlink,
  utimes,
  type FileHandle,
} from "node:fs/promises";
import { isAbsolute, join, resolve } from "node:path";
import type { IncomingHttpHeaders } from "node:http";
import { Transform } from "node:stream";
import { z } from "zod";

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const varyHeaderAllowlist = new Set([
  "accept",
  "accept-encoding",
  "accept-language",
  "origin",
]);
const maximumMetadataBytes = 32 * 1024;
const maximumEntries = 50_000;

export class ProxyCacheIntegrityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ProxyCacheIntegrityError";
  }
}

export const proxyCacheMetadataSchema = z.object({
  schemaVersion: z.literal(1),
  organizationId: z.string().regex(uuidPattern),
  applicationId: z.string().regex(uuidPattern),
  hostname: z.string().min(1).max(253),
  requestTarget: z.string().startsWith("/").max(2_048),
  baseHash: z.string().regex(/^[a-f0-9]{64}$/),
  entryHash: z.string().regex(/^[a-f0-9]{64}$/),
  statusCode: z.literal(200),
  headers: z.record(
    z.string(),
    z.union([z.string(), z.array(z.string())]),
  ),
  varyNames: z.array(z.string().regex(/^[a-z0-9-]+$/)).max(4),
  varyRequestHeaders: z.record(z.string(), z.string().max(16 * 1024)),
  bodyLength: z.number().int().min(0).max(64 * 1024 * 1024),
  storedAt: z.number().int().nonnegative(),
  expiresAt: z.number().int().positive(),
}).strict();

export interface ProxyCacheScope {
  readonly organizationId: string;
  readonly applicationId: string;
  readonly hostname: string;
}

export interface ProxyCacheEntryMetadata {
  readonly organizationId: string;
  readonly applicationId: string;
  readonly hostname: string;
  readonly requestTarget: string;
  readonly statusCode: 200;
  readonly headers: Readonly<Record<string, string | readonly string[]>>;
  readonly bodyLength: number;
  readonly storedAt: number;
  readonly expiresAt: number;
}

export interface ProxyCacheStoredMetadata extends ProxyCacheEntryMetadata {
  readonly schemaVersion: 1;
  readonly baseHash: string;
  readonly entryHash: string;
  readonly varyNames: readonly string[];
  readonly varyRequestHeaders: Readonly<Record<string, string>>;
}

interface StoredEntry {
  readonly id: string;
  readonly directory: string;
  readonly metadataPath: string;
  readonly bodyPath: string;
  readonly metadata: ProxyCacheStoredMetadata;
  readonly storageBytes: number;
  lastAccessAt: number;
}

export interface ProxyCacheLookup {
  readonly kind: "hit" | "miss" | "expired";
  readonly entry?: ProxyCacheEntryMetadata;
  readonly bodyPath?: string;
  readonly generation?: string;
}

export interface ProxyCacheFillLease {
  readonly organizationId: string;
  readonly applicationId: string;
  readonly fillKey: string;
  readonly ownerToken: string;
  readonly fencingToken: string;
  readonly generation: string;
}

export type ProxyCacheFillCoordination =
  | { readonly kind: "owner"; readonly lease: ProxyCacheFillLease }
  | { readonly kind: "hit"; readonly lookup: ProxyCacheLookup }
  | { readonly kind: "bypass" };

export interface ProxyCacheWriteInput {
  readonly scope: ProxyCacheScope;
  readonly requestTarget: string;
  readonly requestHeaders: IncomingHttpHeaders;
  readonly responseHeaders: Readonly<Record<string, string | readonly string[]>>;
  readonly varyNames: readonly string[];
  readonly expiresAt: number;
  readonly expectedBytes: number;
  readonly generation?: string;
  readonly fillLease?: ProxyCacheFillLease;
  readonly onStorageError?: (error: unknown) => void;
}

export interface ProxyCacheMetrics {
  readonly maximumBytes: number;
  readonly maximumObjectBytes: number;
  readonly entries: number;
  readonly bytes: number;
  readonly hits: number;
  readonly misses: number;
  readonly bypasses: number;
  readonly expired: number;
  readonly stored: number;
  readonly evictions: number;
  readonly storageErrors: number;
}

export interface ProxyCacheStorageBackend {
  readonly maximumBytes: number;
  readonly maximumObjectBytes: number;
  initialize(): Promise<void>;
  lookup(
    scope: ProxyCacheScope,
    requestTarget: string,
    requestHeaders: IncomingHttpHeaders,
    maximumTtlSeconds: number,
  ): Promise<ProxyCacheLookup>;
  openBody(entry: ProxyCacheLookup): Promise<{
    readonly handle: FileHandle;
    readonly body: ReturnType<FileHandle["createReadStream"]>;
  }>;
  recordBypass(scope: ProxyCacheScope): void;
  recordHit(scope: ProxyCacheScope): void;
  recordStorageError(scope: ProxyCacheScope): void;
  invalidate(bodyPath: string): Promise<void>;
  revalidateEntry?(
    bodyPath: string,
    headers: Readonly<Record<string, string | readonly string[]>>,
    expiresAt: number,
  ): Promise<boolean>;
  metrics(
    scope: Pick<ProxyCacheScope, "organizationId" | "applicationId">,
  ): ProxyCacheMetrics;
  createWriter(input: ProxyCacheWriteInput): Promise<Transform | null>;
  purge(
    scope: Pick<ProxyCacheScope, "organizationId" | "applicationId">,
    target: ProxyCachePurgeTarget,
  ): Promise<ProxyCachePurgeResult>;
  cleanupExpired(maximumEntriesToCheck?: number): Promise<void>;
  close?(): Promise<void> | void;
  coordinateFill?(
    scope: ProxyCacheScope,
    requestTarget: string,
    requestHeaders: IncomingHttpHeaders,
    maximumTtlSeconds: number,
  ): Promise<ProxyCacheFillCoordination>;
  renewFillLease?(lease: ProxyCacheFillLease): Promise<boolean>;
  releaseFillLease?(lease: ProxyCacheFillLease): Promise<void>;
}

export interface ProxyCacheStorageOptions {
  readonly directory: string;
  readonly maximumBytes?: number;
  readonly maximumObjectBytes?: number;
}

export type ProxyCachePurgeTarget =
  | { readonly scope: "URL"; readonly hostname: string; readonly requestTarget: string }
  | { readonly scope: "PREFIX"; readonly hostname: string; readonly pathPrefix: string }
  | { readonly scope: "HOSTNAME"; readonly hostname: string }
  | { readonly scope: "ZONE"; readonly zone: string }
  | { readonly scope: "APPLICATION" };

export interface ProxyCachePurgeResult {
  readonly entriesRemoved: number;
  readonly bytesRemoved: number;
}

interface ApplicationCounters {
  hits: number;
  misses: number;
  bypasses: number;
  expired: number;
  stored: number;
  evictions: number;
  storageErrors: number;
}

function applicationKey(scope: Pick<ProxyCacheScope, "organizationId" | "applicationId">): string {
  return `${scope.organizationId}\0${scope.applicationId}`;
}

export function normalizeCacheRequestTarget(value: string): string {
  if (
    !value.startsWith("/") ||
    value.startsWith("//") ||
    value.includes("#") ||
    value.includes("\\") ||
    /[\u0000-\u0020\u007f]/.test(value)
  ) {
    throw new Error("Invalid cache request target");
  }
  const parts = value.split("?");
  const rawPath = parts[0] ?? "/";
  const rawQuery = parts.length > 1 ? parts.slice(1).join("?") : undefined;
  const segments: string[] = [];
  for (const segment of rawPath.split("/")) {
    if (segment === "" || segment === ".") continue;
    if (/%2e(?:%2e)?/i.test(segment) ||
      /%2f/i.test(segment) ||
      /%5c/i.test(segment)) {
      throw new Error("Unsafe cache path encoding");
    }
    if (segment === "..") {
      segments.pop();
      continue;
    }
    segments.push(segment);
  }
  let path = `/${segments.join("/")}`;
  if (rawPath.endsWith("/") && path !== "/") path += "/";
  const query = rawQuery === undefined
    ? ""
    : `?${rawQuery.split("&").filter((part) => part.length > 0).sort((left, right) =>
      left.localeCompare(right),
    ).join("&")}`;
  return `${path}${query}`;
}

function makeBaseHash(scope: ProxyCacheScope, requestTarget: string): string {
  const normalizedRequestTarget = normalizeCacheRequestTarget(requestTarget);
  return createHash("sha256")
    .update(scope.organizationId)
    .update("\0")
    .update(scope.applicationId)
    .update("\0")
    .update(scope.hostname)
    .update("\0")
    .update(normalizedRequestTarget)
    .digest("hex");
}

function headerValue(headers: IncomingHttpHeaders, name: string): string {
  const value = headers[name];
  if (Array.isArray(value)) return value.join(", ");
  return value ?? "";
}

function makeEntryHash(
  baseHash: string,
  varyNames: readonly string[],
  varyRequestHeaders: Readonly<Record<string, string>>,
): string {
  const hash = createHash("sha256").update(baseHash);
  for (const name of varyNames) {
    hash.update("\0").update(name).update("\0").update(varyRequestHeaders[name] ?? "");
  }
  return hash.digest("hex");
}

export function makeProxyCacheBaseHash(
  scope: ProxyCacheScope,
  requestTarget: string,
): string {
  return makeBaseHash(scope, requestTarget);
}

export function makeProxyCacheEntryHash(
  baseHash: string,
  varyNames: readonly string[],
  varyRequestHeaders: Readonly<Record<string, string>>,
): string {
  return makeEntryHash(baseHash, varyNames, varyRequestHeaders);
}

export function proxyCacheHeaderValue(
  headers: IncomingHttpHeaders,
  name: string,
): string {
  return headerValue(headers, name);
}

export function makeProxyCacheFillKey(
  scope: ProxyCacheScope,
  requestTarget: string,
  requestHeaders: IncomingHttpHeaders,
): string {
  const hash = createHash("sha256").update(makeBaseHash(scope, requestTarget));
  for (const name of [...varyHeaderAllowlist].sort()) {
    hash.update("\0").update(name).update("\0").update(headerValue(requestHeaders, name));
  }
  return hash.digest("hex");
}

function isUuid(value: string): boolean {
  return uuidPattern.test(value);
}

function noSuchFile(error: unknown): boolean {
  return error !== null && typeof error === "object" &&
    "code" in error && error.code === "ENOENT";
}

async function removeIfExists(path: string): Promise<boolean> {
  try {
    await unlink(path);
    return true;
  } catch (error) {
    if (noSuchFile(error)) return false;
    throw error;
  }
}

async function ensurePrivateDirectory(path: string): Promise<void> {
  await mkdir(path, { mode: 0o700 }).catch((error: unknown) => {
    if (error !== null && typeof error === "object" &&
      "code" in error && error.code === "EEXIST") return;
    throw error;
  });
  const information = await lstat(path);
  if (
    information.isSymbolicLink() ||
    !information.isDirectory() ||
    (information.mode & 0o077) !== 0
  ) {
    throw new Error("Proxy cache directory must be a private directory");
  }
}

export class ProxyCacheStorage implements ProxyCacheStorageBackend {
  readonly directory: string;
  readonly maximumBytes: number;
  readonly maximumObjectBytes: number;

  private readonly entries = new Map<string, StoredEntry>();
  private readonly entriesByBase = new Map<string, Set<string>>();
  private readonly counters = new Map<string, ApplicationCounters>();
  private readonly bytesByApplication = new Map<string, number>();
  private readonly applicationEpoch = new Map<string, number>();
  private readonly hostnameEpoch = new Map<string, number>();
  private readonly urlEpoch = new Map<string, number>();
  private cleanupCursor = 0;
  private reservedBytes = 0;
  private usedBytes = 0;
  private mutationQueue: Promise<void> = Promise.resolve();
  private initialization: Promise<void> | null = null;

  constructor(options: ProxyCacheStorageOptions) {
    if (!isAbsolute(options.directory)) {
      throw new Error("Proxy cache directory must be an absolute path");
    }
    this.directory = resolve(options.directory);
    this.maximumBytes = options.maximumBytes ?? 512 * 1024 * 1024;
    this.maximumObjectBytes = options.maximumObjectBytes ?? 8 * 1024 * 1024;
    if (
      !Number.isSafeInteger(this.maximumBytes) ||
      this.maximumBytes < 16 * 1024 * 1024 ||
      !Number.isSafeInteger(this.maximumObjectBytes) ||
      this.maximumObjectBytes < 1_024 ||
      this.maximumObjectBytes > this.maximumBytes ||
      this.maximumBytes > 100 * 1024 * 1024 * 1024
    ) {
      throw new Error("Proxy cache capacity limits are invalid");
    }
  }

  async initialize(): Promise<void> {
    if (this.initialization) return this.initialization;
    this.initialization = this.loadEntries().catch((error: unknown) => {
      this.initialization = null;
      throw error;
    });
    return this.initialization;
  }

  private async loadEntries(): Promise<void> {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    const rootInformation = await lstat(this.directory);
    if (
      rootInformation.isSymbolicLink() ||
      !rootInformation.isDirectory() ||
      (rootInformation.mode & 0o077) !== 0
    ) {
      throw new Error("Proxy cache directory must be a private directory");
    }
    const organizations = await readdir(this.directory, { withFileTypes: true });
    for (const organization of organizations) {
      if (!organization.isDirectory() || !isUuid(organization.name)) continue;
      const organizationPath = join(this.directory, organization.name);
      await ensurePrivateDirectory(organizationPath);
      const applications = await readdir(organizationPath, { withFileTypes: true });
      for (const application of applications) {
        if (!application.isDirectory() || !isUuid(application.name)) continue;
        const applicationPath = join(organizationPath, application.name);
        await ensurePrivateDirectory(applicationPath);
        const files = await readdir(applicationPath, { withFileTypes: true });
        if (files.length > maximumEntries * 4) {
          throw new Error("Proxy cache directory contains too many files");
        }
        const knownHashes = new Set<string>();
        for (const file of files) {
          if (!file.isFile() || !/^[a-f0-9]{64}\.meta$/.test(file.name)) continue;
          const metadataPath = join(applicationPath, file.name);
          const entryHash = file.name.slice(0, 64);
          try {
            const metadataInformation = await lstat(metadataPath);
            const metadata = await this.readMetadata(metadataPath);
            if (
              metadata.organizationId !== organization.name ||
              metadata.applicationId !== application.name ||
              metadata.entryHash !== entryHash ||
              metadata.baseHash !== makeBaseHash(
                metadata,
                metadata.requestTarget,
              ) ||
              metadata.entryHash !== makeEntryHash(
                metadata.baseHash,
                metadata.varyNames,
                metadata.varyRequestHeaders,
              )
            ) {
              throw new Error("Proxy cache metadata integrity check failed");
            }
            const bodyPath = join(applicationPath, `${entryHash}.body`);
            const bodyInformation = await lstat(bodyPath);
            if (
              bodyInformation.isSymbolicLink() ||
              !bodyInformation.isFile() ||
              bodyInformation.size !== metadata.bodyLength ||
              metadata.expiresAt <= Date.now()
            ) {
              await removeIfExists(metadataPath);
              await removeIfExists(bodyPath);
              continue;
            }
            this.addEntry({
              id: `${applicationKey(metadata)}\0${entryHash}`,
              directory: applicationPath,
              metadataPath,
              bodyPath,
              metadata,
              storageBytes: bodyInformation.size + metadataInformation.size,
              lastAccessAt: bodyInformation.mtimeMs,
            });
            knownHashes.add(entryHash);
          } catch (error) {
            if (!noSuchFile(error)) {
              await removeIfExists(metadataPath);
              await removeIfExists(join(applicationPath, `${entryHash}.body`));
            }
          }
        }
        for (const file of files) {
          const fullPath = join(applicationPath, file.name);
          if (file.name.endsWith(".tmp")) {
            await removeIfExists(fullPath);
          } else if (/^[a-f0-9]{64}\.body$/.test(file.name)) {
            const entryHash = file.name.slice(0, 64);
            if (!knownHashes.has(entryHash)) await removeIfExists(fullPath);
          }
        }
      }
    }
    await this.evictUntilWithinLimits();
  }

  private async readMetadata(path: string): Promise<ProxyCacheStoredMetadata> {
    const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
      const information = await handle.stat();
      if (!information.isFile() || information.size > maximumMetadataBytes) {
        throw new Error("Proxy cache metadata file is invalid");
      }
        const value: unknown = JSON.parse(await handle.readFile("utf8"));
        return proxyCacheMetadataSchema.parse(value);
    } finally {
      await handle.close();
    }
  }

  private addEntry(entry: StoredEntry): void {
    this.entries.set(entry.id, entry);
    this.usedBytes += entry.metadata.bodyLength + maximumMetadataBytes;
    const appKey = applicationKey(entry.metadata);
    this.bytesByApplication.set(
      appKey,
      (this.bytesByApplication.get(appKey) ?? 0) + entry.storageBytes,
    );
    const group = this.entriesByBase.get(entry.metadata.baseHash) ?? new Set<string>();
    group.add(entry.id);
    this.entriesByBase.set(entry.metadata.baseHash, group);
  }

  private countersFor(scope: ProxyCacheScope): ApplicationCounters {
    const key = applicationKey(scope);
    let counters = this.counters.get(key);
    if (!counters) {
      counters = {
        hits: 0,
        misses: 0,
        bypasses: 0,
        expired: 0,
        stored: 0,
        evictions: 0,
        storageErrors: 0,
      };
      this.counters.set(key, counters);
    }
    return counters;
  }

  private async withMutation<T>(operation: () => Promise<T>): Promise<T> {
    const result = this.mutationQueue.then(operation, operation);
    this.mutationQueue = result.then(() => undefined, () => undefined);
    return result;
  }

  async lookup(
    scope: ProxyCacheScope,
    requestTarget: string,
    requestHeaders: IncomingHttpHeaders,
    maximumTtlSeconds: number,
  ): Promise<ProxyCacheLookup> {
    await this.initialize();
    const counters = this.countersFor(scope);
    requestTarget = normalizeCacheRequestTarget(requestTarget);
    const generation = this.currentGeneration(scope, requestTarget);
    const baseHash = makeBaseHash(scope, requestTarget);
    const candidates = this.entriesByBase.get(baseHash);
    if (!candidates) {
      counters.misses += 1;
      return { kind: "miss", generation };
    }
    let expired = false;
    for (const id of [...candidates]) {
      const entry = this.entries.get(id);
      if (!entry) continue;
      const matches = entry.metadata.varyNames.every(
        (name) =>
          entry.metadata.varyRequestHeaders[name] ===
          headerValue(requestHeaders, name),
      );
      if (!matches) continue;
      const maximumAllowedExpiry =
        entry.metadata.storedAt + maximumTtlSeconds * 1_000;
      if (
        entry.metadata.expiresAt <= Date.now() ||
        maximumAllowedExpiry <= Date.now()
      ) {
        expired = true;
        counters.expired += 1;
        const hasValidator =
          entry.metadata.headers.etag !== undefined ||
          entry.metadata.headers["last-modified"] !== undefined;
        if (hasValidator) {
          return {
            kind: "expired",
            entry: entry.metadata,
            bodyPath: entry.bodyPath,
            generation,
          };
        }
        await this.withMutation(() =>
          this.deleteEntry(entry, false),
        ).catch(() => {
          counters.storageErrors += 1;
        });
        continue;
      }
      entry.lastAccessAt = Date.now();
      await utimes(entry.metadataPath, new Date(), new Date()).catch(() => {
        counters.storageErrors += 1;
      });
      return {
        kind: "hit",
        entry: entry.metadata,
        bodyPath: entry.bodyPath,
        generation,
      };
    }
    counters.misses += 1;
    return { kind: expired ? "expired" : "miss", generation };
  }

  async openBody(entry: ProxyCacheLookup): Promise<{
    readonly handle: FileHandle;
    readonly body: ReturnType<FileHandle["createReadStream"]>;
  }> {
    if (!entry.bodyPath || !entry.entry) throw new Error("Cache entry is unavailable");
    const handle = await open(
      entry.bodyPath,
      constants.O_RDONLY | constants.O_NOFOLLOW,
    );
    const information = await handle.stat();
    if (!information.isFile() || information.size !== entry.entry.bodyLength) {
      await handle.close();
      throw new ProxyCacheIntegrityError("Proxy cache body failed integrity validation");
    }
    return {
      handle,
      body: handle.createReadStream({ autoClose: true }),
    };
  }

  recordBypass(scope: ProxyCacheScope): void {
    this.countersFor(scope).bypasses += 1;
  }

  recordHit(scope: ProxyCacheScope): void {
    this.countersFor(scope).hits += 1;
  }

  recordStorageError(scope: ProxyCacheScope): void {
    this.countersFor(scope).storageErrors += 1;
  }

  async invalidate(bodyPath: string): Promise<void> {
    await this.initialize();
    const entry = [...this.entries.values()].find(
      (candidate) => candidate.bodyPath === bodyPath,
    );
    if (!entry) return;
    await this.withMutation(() => this.deleteEntry(entry, false));
  }

  async revalidateEntry(
    bodyPath: string,
    headers: Readonly<Record<string, string | readonly string[]>>,
    expiresAt: number,
  ): Promise<boolean> {
    await this.initialize();
    return this.withMutation(async () => {
      const entry = [...this.entries.values()].find(
        (candidate) => candidate.bodyPath === bodyPath,
      );
      if (!entry) return false;
      const now = Date.now();
      const updatedMetadata: ProxyCacheStoredMetadata = {
        ...entry.metadata,
        headers,
        storedAt: now,
        expiresAt,
      };
      const serialized = JSON.stringify(updatedMetadata);
      if (Buffer.byteLength(serialized, "utf8") > maximumMetadataBytes) {
        return false;
      }
      const temporaryPath = `${entry.metadataPath}.${randomUUID()}.tmp`;
      const handle = await open(
        temporaryPath,
        constants.O_CREAT |
          constants.O_EXCL |
          constants.O_WRONLY |
          constants.O_NOFOLLOW,
        0o600,
      );
      try {
        await handle.writeFile(serialized, "utf8");
        await handle.sync();
      } finally {
        await handle.close();
      }
      await rename(temporaryPath, entry.metadataPath);
      const updatedEntry: StoredEntry = {
        ...entry,
        metadata: updatedMetadata,
        lastAccessAt: now,
      };
      this.entries.set(entry.id, updatedEntry);
      return true;
    });
  }

  metrics(scope: Pick<ProxyCacheScope, "organizationId" | "applicationId">): ProxyCacheMetrics {
    const key = applicationKey(scope);
    let entries = 0;
    for (const entry of this.entries.values()) {
      if (applicationKey(entry.metadata) !== key) continue;
      entries += 1;
    }
    const counters = this.counters.get(key);
    return {
      maximumBytes: this.maximumBytes,
      maximumObjectBytes: this.maximumObjectBytes,
      entries,
      bytes: this.bytesByApplication.get(key) ?? 0,
      hits: counters?.hits ?? 0,
      misses: counters?.misses ?? 0,
      bypasses: counters?.bypasses ?? 0,
      expired: counters?.expired ?? 0,
      stored: counters?.stored ?? 0,
      evictions: counters?.evictions ?? 0,
      storageErrors: counters?.storageErrors ?? 0,
    };
  }

  async createWriter(input: ProxyCacheWriteInput): Promise<Transform | null> {
    await this.initialize();
    const { scope } = input;
    let normalizedRequestTarget: string;
    try {
      normalizedRequestTarget = normalizeCacheRequestTarget(input.requestTarget);
    } catch {
      return null;
    }
    if (
      input.expectedBytes < 0 ||
      input.expectedBytes > this.maximumObjectBytes ||
      input.expectedBytes + maximumMetadataBytes > this.maximumBytes ||
      input.varyNames.some((name) => !varyHeaderAllowlist.has(name))
    ) return null;
    const varyRequestHeaders = Object.fromEntries(
      input.varyNames.map((name) => [name, headerValue(input.requestHeaders, name)]),
    );
    const baseHash = makeBaseHash(scope, normalizedRequestTarget);
    const entryHash = makeEntryHash(baseHash, input.varyNames, varyRequestHeaders);
    const directory = join(this.directory, scope.organizationId, scope.applicationId);
    await ensurePrivateDirectory(join(this.directory, scope.organizationId));
    await ensurePrivateDirectory(directory);

    return this.withMutation(async () => {
      await this.evictToFit(input.expectedBytes + maximumMetadataBytes);
      if (
        this.usedBytes + this.reservedBytes +
          input.expectedBytes + maximumMetadataBytes > this.maximumBytes ||
        this.entries.size >= maximumEntries
      ) return null;
      const temporaryPath = join(directory, `${randomUUID()}.tmp`);
      let handle: FileHandle;
      try {
        handle = await open(
          temporaryPath,
          constants.O_CREAT |
            constants.O_EXCL |
            constants.O_WRONLY |
            constants.O_NOFOLLOW,
          0o600,
        );
      } catch (error) {
        this.countersFor(scope).storageErrors += 1;
        throw error;
      }
      const storedAt = Date.now();
      const metadata: ProxyCacheStoredMetadata = {
        schemaVersion: 1,
        organizationId: scope.organizationId,
        applicationId: scope.applicationId,
        hostname: scope.hostname,
        requestTarget: normalizedRequestTarget,
        baseHash,
        entryHash,
        statusCode: 200,
        headers: input.responseHeaders,
        varyNames: input.varyNames,
        varyRequestHeaders,
        bodyLength: input.expectedBytes,
        storedAt,
        expiresAt: input.expiresAt,
      };
      const writerContext: CacheWriterContext = {
        storage: this,
        scope,
        directory,
        temporaryPath,
        metadata,
        handle,
        expectedBytes: input.expectedBytes,
        reservationBytes: input.expectedBytes + maximumMetadataBytes,
        generation: input.generation ??
          this.currentGeneration(scope, normalizedRequestTarget),
        ...(input.onStorageError === undefined
          ? {}
          : { onStorageError: input.onStorageError }),
        released: false,
        committed: false,
        position: 0,
      };
      this.reservedBytes += writerContext.reservationBytes;
      return new CacheCaptureWriter(writerContext);
    });
  }

  async purge(
    scope: Pick<ProxyCacheScope, "organizationId" | "applicationId">,
    target: ProxyCachePurgeTarget,
  ): Promise<ProxyCachePurgeResult> {
    await this.initialize();
    return this.withMutation(async () => {
      const appKey = applicationKey(scope);
      this.applicationEpoch.set(appKey, (this.applicationEpoch.get(appKey) ?? 0) + 1);
      const zoneMatches = (hostname: string, zone: string): boolean =>
        hostname === zone || hostname.endsWith(`.${zone}`);
      const affectedHostnames = target.scope === "APPLICATION" || target.scope === "ZONE"
        ? []
        : [target.hostname];
      for (const hostname of affectedHostnames) {
        const scopedHostKey = `${appKey}\0${hostname}`;
        this.hostnameEpoch.set(scopedHostKey, (this.hostnameEpoch.get(scopedHostKey) ?? 0) + 1);
        if (target.scope === "URL" && hostname === target.hostname) {
          const normalizedRequestTarget = normalizeCacheRequestTarget(target.requestTarget);
          const scopedUrlKey = `${scopedHostKey}\0${normalizedRequestTarget}`;
          this.urlEpoch.set(scopedUrlKey, (this.urlEpoch.get(scopedUrlKey) ?? 0) + 1);
        }
      }
      const normalizedPrefix = target.scope === "PREFIX"
        ? normalizeCacheRequestTarget(target.pathPrefix)
        : null;
      if (normalizedPrefix?.includes("?")) {
        throw new Error("Cache purge prefix must not contain a query");
      }
      const normalizedUrl = target.scope === "URL"
        ? normalizeCacheRequestTarget(target.requestTarget)
        : null;
      const selected = [...this.entries.values()].filter((entry) =>
        applicationKey(entry.metadata) === appKey &&
        (target.scope === "APPLICATION" ||
          (target.scope === "ZONE"
            ? zoneMatches(entry.metadata.hostname, target.zone)
            : entry.metadata.hostname === target.hostname)) &&
        (target.scope !== "URL" || entry.metadata.requestTarget === normalizedUrl) &&
        (target.scope !== "PREFIX" || (() => {
          const path = entry.metadata.requestTarget.split("?", 1)[0] ?? "/";
          return normalizedPrefix === "/" ||
            path === normalizedPrefix ||
            path.startsWith(`${normalizedPrefix}/`);
        })()),
      );
      let entriesRemoved = 0;
      let bytesRemoved = 0;
      for (const entry of selected) {
        const size = entry.storageBytes;
        await this.deleteEntry(entry, false);
        entriesRemoved += 1;
        bytesRemoved += size;
      }
      return { entriesRemoved, bytesRemoved };
    });
  }

  async cleanupExpired(maximumEntriesToCheck = 1_000): Promise<void> {
    await this.initialize();
    await this.withMutation(async () => {
      const now = Date.now();
      const entries = [...this.entries.values()];
      if (entries.length === 0) {
        this.cleanupCursor = 0;
        return;
      }
      const start = this.cleanupCursor % entries.length;
      const checked = Math.min(maximumEntriesToCheck, entries.length);
      for (let offset = 0; offset < checked; offset += 1) {
        const entry = entries[(start + offset) % entries.length]!;
        if (entry.metadata.expiresAt <= now) {
          try {
            await this.deleteEntry(entry, false);
            this.countersFor(entry.metadata).expired += 1;
          } catch {
            this.countersFor(entry.metadata).storageErrors += 1;
          }
        }
      }
      this.cleanupCursor = (start + checked) % entries.length;
    });
  }

  private currentGeneration(scope: ProxyCacheScope, requestTarget: string): string {
    const appKey = applicationKey(scope);
    const hostKey = `${appKey}\0${scope.hostname}`;
    const urlKey = `${hostKey}\0${normalizeCacheRequestTarget(requestTarget)}`;
    return [
      this.applicationEpoch.get(appKey) ?? 0,
      this.hostnameEpoch.get(hostKey) ?? 0,
      this.urlEpoch.get(urlKey) ?? 0,
    ].join(":");
  }

  async completeWriter(context: CacheWriterContext): Promise<void> {
    if (context.released) return;
    try {
      await context.handle.sync();
    } finally {
      await context.handle.close().catch(() => undefined);
      context.released = true;
    }
    try {
      await this.withMutation(async () => {
        this.reservedBytes -= context.reservationBytes;
      if (
        context.generation !== this.currentGeneration(
          context.scope,
          context.metadata.requestTarget,
        )
      ) {
        await removeIfExists(context.temporaryPath);
        return;
      }
      const existingId = `${applicationKey(context.metadata)}\0${context.metadata.entryHash}`;
      const existing = this.entries.get(existingId);
      if (existing && existing.metadata.expiresAt > Date.now()) {
        await removeIfExists(context.temporaryPath);
        return;
      }
      if (existing) await this.deleteEntry(existing, false);

      const bodyPath = join(context.directory, `${context.metadata.entryHash}.body`);
      const metadataPath = join(context.directory, `${context.metadata.entryHash}.meta`);
      const metadataTemporaryPath = join(context.directory, `${randomUUID()}.meta.tmp`);
      let bodyInstalled = false;
      let metadataLength = 0;
      try {
        await rename(context.temporaryPath, bodyPath);
        bodyInstalled = true;
        const metadataHandle = await open(
          metadataTemporaryPath,
          constants.O_CREAT |
            constants.O_EXCL |
            constants.O_WRONLY |
            constants.O_NOFOLLOW,
          0o600,
        );
        try {
          const serializedMetadata = JSON.stringify(context.metadata);
          metadataLength = Buffer.byteLength(serializedMetadata);
          if (metadataLength > maximumMetadataBytes) {
            throw new Error("Proxy cache metadata exceeds its size limit");
          }
          await metadataHandle.writeFile(serializedMetadata);
          await metadataHandle.sync();
        } finally {
          await metadataHandle.close();
        }
        await rename(metadataTemporaryPath, metadataPath);
        const entry: StoredEntry = {
          id: existingId,
          directory: context.directory,
          metadataPath,
          bodyPath,
          metadata: context.metadata,
          storageBytes: context.metadata.bodyLength + metadataLength,
          lastAccessAt: Date.now(),
        };
        this.addEntry(entry);
        context.committed = true;
        this.countersFor(context.scope).stored += 1;
      } catch (error) {
        if (bodyInstalled) await removeIfExists(bodyPath).catch(() => false);
        await removeIfExists(metadataTemporaryPath).catch(() => false);
        this.countersFor(context.scope).storageErrors += 1;
        throw error;
      }
      });
    } catch (error) {
      await removeIfExists(context.temporaryPath).catch(() => false);
      this.countersFor(context.scope).storageErrors += 1;
      throw error;
    }
  }

  async abortWriter(context: CacheWriterContext): Promise<void> {
    if (context.released) return;
    context.released = true;
    let cleanupError: unknown;
    try {
      await context.handle.close();
    } catch (error) {
      cleanupError = error;
    }
    try {
      await removeIfExists(context.temporaryPath);
    } catch (error) {
      cleanupError ??= error;
    }
    await this.withMutation(async () => {
      this.reservedBytes = Math.max(
        0,
        this.reservedBytes - context.reservationBytes,
      );
    });
    if (cleanupError) {
      this.countersFor(context.scope).storageErrors += 1;
      throw cleanupError;
    }
  }

  private async evictToFit(incomingBytes: number): Promise<void> {
    while (
      this.usedBytes + this.reservedBytes + incomingBytes > this.maximumBytes ||
      this.entries.size >= maximumEntries
    ) {
      const oldest = [...this.entries.values()].sort(
        (left, right) => left.lastAccessAt - right.lastAccessAt,
      )[0];
      if (!oldest) return;
      await this.deleteEntry(oldest, true);
    }
  }

  private async evictUntilWithinLimits(): Promise<void> {
    await this.withMutation(async () => {
      while (this.usedBytes > this.maximumBytes || this.entries.size > maximumEntries) {
        const oldest = [...this.entries.values()].sort(
          (left, right) => left.lastAccessAt - right.lastAccessAt,
        )[0];
        if (!oldest) break;
        await this.deleteEntry(oldest, true);
      }
    });
  }

  private async deleteEntry(entry: StoredEntry, eviction: boolean): Promise<void> {
    if (!this.entries.has(entry.id)) return;
    this.entries.delete(entry.id);
    const group = this.entriesByBase.get(entry.metadata.baseHash);
    group?.delete(entry.id);
    if (group?.size === 0) this.entriesByBase.delete(entry.metadata.baseHash);
    let bodyRemoved = false;
    try {
      await removeIfExists(entry.metadataPath);
      await removeIfExists(entry.bodyPath);
      bodyRemoved = true;
    } catch (error) {
      this.countersFor(entry.metadata).storageErrors += 1;
      throw error;
    } finally {
      if (bodyRemoved) {
        this.usedBytes = Math.max(
          0,
          this.usedBytes - entry.metadata.bodyLength - maximumMetadataBytes,
        );
        const appKey = applicationKey(entry.metadata);
        this.bytesByApplication.set(
          appKey,
          Math.max(0, (this.bytesByApplication.get(appKey) ?? 0) - entry.storageBytes),
        );
      }
    }
    if (eviction) this.countersFor(entry.metadata).evictions += 1;
  }
}

interface CacheWriterContext {
  readonly storage: ProxyCacheStorage;
  readonly scope: ProxyCacheScope;
  readonly directory: string;
  readonly temporaryPath: string;
  readonly metadata: ProxyCacheStoredMetadata;
  readonly handle: FileHandle;
  readonly expectedBytes: number;
  readonly reservationBytes: number;
  readonly generation: string;
  readonly onStorageError?: (error: unknown) => void;
  released: boolean;
  committed: boolean;
  position: number;
}

class CacheCaptureWriter extends Transform {
  private cacheCaptureEnabled = true;
  private finalChunk: Buffer | null = null;

  constructor(private readonly context: CacheWriterContext) {
    super();
  }

  override _transform(
    chunk: Buffer,
    _encoding: BufferEncoding,
    callback: (error?: Error | null, data?: Buffer) => void,
  ): void {
    if (!this.cacheCaptureEnabled) {
      callback(null, chunk);
      return;
    }
    if (this.context.position + chunk.length > this.context.expectedBytes) {
      this.cacheCaptureEnabled = false;
      const finalChunk = this.finalChunk;
      this.finalChunk = null;
      void this.context.storage.abortWriter(this.context).then(
        () => {
          if (finalChunk) this.push(finalChunk);
          callback(null, chunk);
        },
        (error: unknown) => {
          this.context.onStorageError?.(error);
          if (finalChunk) this.push(finalChunk);
          callback(null, chunk);
        },
      );
      return;
    }
    void this.writeChunk(chunk).then(
      () => {
        if (this.context.position === this.context.expectedBytes) {
          this.finalChunk = chunk;
          callback();
        } else {
          callback(null, chunk);
        }
      },
      (error: unknown) => {
        this.cacheCaptureEnabled = false;
        this.context.storage.recordStorageError(this.context.scope);
        this.context.onStorageError?.(error);
        void this.context.storage.abortWriter(this.context).then(
          () => callback(null, chunk),
          (cleanupError: unknown) => {
            this.context.onStorageError?.(cleanupError);
            callback(null, chunk);
          },
        );
      },
    );
  }

  override _flush(
    callback: (error?: Error | null, data?: Buffer) => void,
  ): void {
    const finalChunk = this.finalChunk;
    this.finalChunk = null;
    if (
      !this.cacheCaptureEnabled ||
      this.context.position !== this.context.expectedBytes
    ) {
      void this.context.storage.abortWriter(this.context).then(
        () => callback(null, finalChunk ?? undefined),
        (error: unknown) => {
          this.context.onStorageError?.(error);
          callback(null, finalChunk ?? undefined);
        },
      );
      return;
    }
    void this.context.storage.completeWriter(this.context).then(
      () => callback(null, finalChunk ?? undefined),
      (error: unknown) => {
        this.context.onStorageError?.(error);
        callback(null, finalChunk ?? undefined);
      },
    );
  }

  override _destroy(error: Error | null, callback: (error?: Error | null) => void): void {
    if (this.context.committed || this.context.released) {
      callback(error);
      return;
    }
    void this.context.storage.abortWriter(this.context).then(
      () => callback(error),
      (cleanupError: unknown) =>
        callback(error ?? (cleanupError instanceof Error ? cleanupError : new Error("Cache cleanup failed"))),
    );
  }

  private async writeChunk(chunk: Buffer): Promise<void> {
    let written = 0;
    while (written < chunk.length) {
      const result = await this.context.handle.write(
        chunk,
        written,
        chunk.length - written,
        this.context.position + written,
      );
      if (result.bytesWritten <= 0) throw new Error("Cache body write made no progress");
      written += result.bytesWritten;
    }
    this.context.position += chunk.length;
  }
}

const cacheEnvironmentSchema = z.object({
  PROXY_CACHE_DIR: z.string().trim().min(1).refine(isAbsolute),
  PROXY_CACHE_MAX_BYTES: z.coerce.number().int()
    .min(16 * 1024 * 1024)
    .max(100 * 1024 * 1024 * 1024)
    .default(512 * 1024 * 1024),
  PROXY_CACHE_MAX_OBJECT_BYTES: z.coerce.number().int()
    .min(1_024)
    .max(64 * 1024 * 1024)
    .default(8 * 1024 * 1024),
}).superRefine((environment, context) => {
  if (environment.PROXY_CACHE_MAX_OBJECT_BYTES > environment.PROXY_CACHE_MAX_BYTES) {
    context.addIssue({
      code: "custom",
      path: ["PROXY_CACHE_MAX_OBJECT_BYTES"],
      message: "Object limit cannot exceed total cache capacity",
    });
  }
});

export function proxyCacheStorageOptionsFromEnvironment(
  environment: NodeJS.ProcessEnv,
): ProxyCacheStorageOptions | null {
  if (!environment.PROXY_CACHE_DIR?.trim()) return null;
  const parsed = cacheEnvironmentSchema.safeParse(environment);
  if (!parsed.success) {
    const fields = [...new Set(parsed.error.issues.map((issue) => issue.path.join(".")))];
    throw new Error(`Invalid proxy cache configuration: ${fields.join(", ")}`);
  }
  return {
    directory: parsed.data.PROXY_CACHE_DIR,
    maximumBytes: parsed.data.PROXY_CACHE_MAX_BYTES,
    maximumObjectBytes: parsed.data.PROXY_CACHE_MAX_OBJECT_BYTES,
  };
}
