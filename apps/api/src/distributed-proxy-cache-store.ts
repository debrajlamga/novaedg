import {
  DeleteObjectCommand,
  GetObjectCommand,
  PutObjectCommand,
  S3Client,
} from "@aws-sdk/client-s3";
import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { constants, createReadStream, createWriteStream } from "node:fs";
import { lstat, mkdir, open, mkdtemp, rm } from "node:fs/promises";
import { isIP } from "node:net";
import { dirname, join, resolve } from "node:path";
import { PassThrough, Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import type { IncomingHttpHeaders } from "node:http";
import { z } from "zod";
import type { PrismaClient } from "./generated/prisma/client.js";
import {
  makeProxyCacheBaseHash,
  makeProxyCacheEntryHash,
  makeProxyCacheFillKey,
  normalizeCacheRequestTarget,
  proxyCacheHeaderValue,
  proxyCacheMetadataSchema,
  ProxyCacheIntegrityError,
  type ProxyCacheFillCoordination,
  type ProxyCacheFillLease,
  type ProxyCacheLookup,
  type ProxyCacheMetrics,
  type ProxyCachePurgeResult,
  type ProxyCachePurgeTarget,
  type ProxyCacheScope,
  type ProxyCacheStorageBackend,
  type ProxyCacheStoredMetadata,
  type ProxyCacheWriteInput,
} from "./proxy-cache-store.js";

const maximumEntries = 50_000;
const maximumWaiters = 64;
const leaseDurationMs = 15_000;
// Waiters must be willing to wait at least one full lease term: the owner
// renews its lease while filling, and a waiter bound shorter than the
// lease silently degrades coalescing into duplicate origin fetches for
// any fill slower than the bound. The lease expiry itself (checked every
// 75 ms in the wait loop) is the recovery path if the owner dies.
const maximumWaitMs = leaseDurationMs;
const maximumCleanupBatch = 100;
const objectStoreOperationTimeoutMs = 60_000;
const sharedStorageEnvironmentSchema = z.object({
  PROXY_CACHE_BACKEND: z.literal("shared"),
  PROXY_CACHE_DIR: z.string().trim().min(1),
  PROXY_CACHE_S3_ENDPOINT: z.string().trim().min(1),
  PROXY_CACHE_S3_BUCKET: z.string().regex(/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/),
  PROXY_CACHE_S3_REGION: z.string().trim().min(1).max(64),
  PROXY_CACHE_S3_ACCESS_KEY_ID: z.string().trim().min(1).max(256),
  PROXY_CACHE_S3_SECRET_ACCESS_KEY: z.string().min(1).max(512),
  PROXY_CACHE_MAX_BYTES: z.coerce.number().int().min(16 * 1024 * 1024)
    .max(100 * 1024 * 1024 * 1024).default(512 * 1024 * 1024),
  PROXY_CACHE_MAX_OBJECT_BYTES: z.coerce.number().int().min(1_024)
    .max(64 * 1024 * 1024).default(8 * 1024 * 1024),
  PROXY_CACHE_MAX_CONCURRENT_FILLS: z.coerce.number().int().min(1)
    .max(1_024).default(128),
}).superRefine((value, context) => {
  if (value.PROXY_CACHE_MAX_OBJECT_BYTES > value.PROXY_CACHE_MAX_BYTES) {
    context.addIssue({
      code: "custom",
      path: ["PROXY_CACHE_MAX_OBJECT_BYTES"],
      message: "Object limit cannot exceed total cache capacity",
    });
  }
});

export interface DistributedProxyCacheStorageOptions {
  readonly directory: string;
  readonly maximumBytes: number;
  readonly maximumObjectBytes: number;
  readonly maximumConcurrentFills: number;
  readonly endpoint: string;
  readonly bucket: string;
  readonly region: string;
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly allowInsecureLoopbackForTests?: boolean;
  readonly regionId?: string;
  readonly prisma: PrismaClient;
}

interface StoredObject {
  readonly id: string;
  readonly organizationId: string;
  readonly proxyApplicationId: string;
  readonly hostname: string;
  readonly requestTarget: string;
  readonly baseHash: string;
  readonly entryHash: string;
  readonly objectKey: string;
  readonly metadataJson: unknown;
  readonly bodySha256: string;
  readonly bodyLength: number;
  readonly generation: bigint;
  readonly expiresAt: Date;
  readonly createdAt: Date;
}

interface CacheWriterContext {
  readonly scope: ProxyCacheScope;
  readonly temporaryPath: string;
  readonly metadata: ProxyCacheStoredMetadata;
  readonly handle: Awaited<ReturnType<typeof open>>;
  readonly expectedBytes: number;
  readonly hash: ReturnType<typeof createHash>;
  readonly lease: ProxyCacheFillLease;
  readonly onStorageError?: (error: unknown) => void;
  position: number;
  released: boolean;
  committed: boolean;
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

interface StorageUsage {
  readonly entries: number;
  readonly bytes: number;
  readonly observedAt: number;
}

function applicationKey(scope: Pick<ProxyCacheScope, "organizationId" | "applicationId">): string {
  return `${scope.organizationId}\0${scope.applicationId}`;
}

function sameSecret(left: string, right: string): boolean {
  const leftDigest = createHash("sha256").update(left).digest();
  const rightDigest = createHash("sha256").update(right).digest();
  return timingSafeEqual(leftDigest, rightDigest);
}

function validateEndpoint(endpoint: string, allowInsecureLoopback: boolean): URL {
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    throw new Error("Shared cache object-store endpoint is invalid");
  }
  const loopback = ["localhost", "127.0.0.1", "::1", "[::1]"].includes(
    url.hostname.toLowerCase(),
  );
  if (
    (url.protocol !== "https:" &&
      !(allowInsecureLoopback && url.protocol === "http:" && loopback)) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    !["", "/"].includes(url.pathname)
  ) {
    throw new Error("Shared cache object-store endpoint must use verified HTTPS");
  }
  return url;
}

function safeMetadata(row: StoredObject): ProxyCacheStoredMetadata {
  const parsed = proxyCacheMetadataSchema.safeParse(row.metadataJson);
  if (
    !parsed.success ||
    parsed.data.organizationId !== row.organizationId ||
    parsed.data.applicationId !== row.proxyApplicationId ||
    parsed.data.hostname !== row.hostname ||
    parsed.data.requestTarget !== row.requestTarget ||
    parsed.data.baseHash !== row.baseHash ||
    parsed.data.entryHash !== row.entryHash ||
    parsed.data.bodyLength !== row.bodyLength ||
    parsed.data.expiresAt !== row.expiresAt.getTime() ||
    !/^[a-f0-9]{64}$/i.test(row.bodySha256.trim()) ||
    !row.objectKey.startsWith(
      `v1/${row.organizationId}/${row.proxyApplicationId}/${row.baseHash}/${row.entryHash}/`,
    ) ||
    row.entryHash !== makeProxyCacheEntryHash(
      row.baseHash,
      parsed.data.varyNames,
      parsed.data.varyRequestHeaders,
    )
  ) {
    throw new Error("Shared cache metadata integrity validation failed");
  }
  return parsed.data;
}

function delay(milliseconds: number): Promise<void> {
  return new Promise((resolveDelay) => setTimeout(resolveDelay, milliseconds));
}

export class DistributedProxyCacheStorage implements ProxyCacheStorageBackend {
  readonly directory: string;
  readonly maximumBytes: number;
  readonly maximumObjectBytes: number;

  private readonly maximumConcurrentFills: number;
  private readonly regionId: string | undefined;
  private readonly prisma: PrismaClient;
  private readonly s3: S3Client;
  private readonly bucket: string;
  private readonly counters = new Map<string, ApplicationCounters>();
  private readonly usage = new Map<string, StorageUsage>();
  private initialization: Promise<void> | null = null;

  constructor(options: DistributedProxyCacheStorageOptions) {
    if (
      !options.directory.startsWith("/") ||
      !Number.isSafeInteger(options.maximumBytes) ||
      options.maximumBytes < 16 * 1024 * 1024 ||
      !Number.isSafeInteger(options.maximumObjectBytes) ||
      options.maximumObjectBytes < 1_024 ||
      options.maximumObjectBytes > options.maximumBytes ||
      !Number.isSafeInteger(options.maximumConcurrentFills) ||
      options.maximumConcurrentFills < 1 ||
      options.maximumConcurrentFills > 1_024
    ) {
      throw new Error("Shared proxy cache limits are invalid");
    }
    this.directory = resolve(options.directory);
    this.maximumBytes = options.maximumBytes;
    this.maximumObjectBytes = options.maximumObjectBytes;
    this.maximumConcurrentFills = options.maximumConcurrentFills;
    this.regionId = options.regionId;
    this.prisma = options.prisma;
    this.bucket = options.bucket;
    const endpoint = validateEndpoint(
      options.endpoint,
      options.allowInsecureLoopbackForTests === true,
    );
    this.s3 = new S3Client({
      endpoint: endpoint.toString(),
      region: options.region,
      forcePathStyle: true,
      credentials: {
        accessKeyId: options.accessKeyId,
        secretAccessKey: options.secretAccessKey,
      },
      // S3-compatible stores do not all decode aws-chunked request framing.
      // The adapter enforces its own SHA-256 integrity, so request checksums are
      // only sent when an operation requires them.
      requestChecksumCalculation: "WHEN_REQUIRED",
      responseChecksumValidation: "WHEN_REQUIRED",
      maxAttempts: 2,
    });
  }

  async initialize(): Promise<void> {
    if (this.initialization) return this.initialization;
    this.initialization = (async () => {
      await mkdir(this.directory, { recursive: true, mode: 0o700 });
      const directoryInfo = await lstat(this.directory);
      if (
        directoryInfo.isSymbolicLink() ||
        !directoryInfo.isDirectory() ||
        (directoryInfo.mode & 0o077) !== 0
      ) {
        throw new Error("Shared proxy cache temporary directory must be private");
      }
    })().catch((error: unknown) => {
      this.initialization = null;
      throw error;
    });
    return this.initialization;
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

  private async refreshUsage(
    scope: Pick<ProxyCacheScope, "organizationId" | "applicationId">,
  ): Promise<void> {
    const key = applicationKey(scope);
    const observed = this.usage.get(key);
    if (observed && Date.now() - observed.observedAt < 30_000) return;
    const aggregate = await this.prisma.proxyCacheObject.aggregate({
      where: {
        organizationId: scope.organizationId,
        proxyApplicationId: scope.applicationId,
      },
      _count: { _all: true },
      _sum: { bodyLength: true },
    });
    this.usage.set(key, {
      entries: aggregate._count._all,
      bytes: aggregate._sum.bodyLength ?? 0,
      observedAt: Date.now(),
    });
  }

  async lookup(
    scope: ProxyCacheScope,
    requestTarget: string,
    requestHeaders: IncomingHttpHeaders,
    maximumTtlSeconds: number,
  ): Promise<ProxyCacheLookup> {
    await this.initialize();
    const counters = this.countersFor(scope);
    const normalizedTarget = normalizeCacheRequestTarget(requestTarget);
    const baseHash = makeProxyCacheBaseHash(scope, normalizedTarget);
    const rows = await this.prisma.proxyCacheObject.findMany({
      where: {
        organizationId: scope.organizationId,
        proxyApplicationId: scope.applicationId,
        baseHash,
        expiresAt: { gt: new Date() },
      },
      orderBy: { createdAt: "desc" },
      take: 8,
    });
    const expired = rows.length === 0
      ? await this.prisma.proxyCacheObject.count({
        where: {
          organizationId: scope.organizationId,
          proxyApplicationId: scope.applicationId,
          baseHash,
          expiresAt: { lte: new Date() },
        },
      }) > 0
      : false;
    for (const rawRow of rows) {
      const row = rawRow as StoredObject;
      let metadata: ProxyCacheStoredMetadata;
      try {
        metadata = safeMetadata(row);
      } catch {
        counters.storageErrors += 1;
        if (row.objectKey.startsWith(
          `v1/${scope.organizationId}/${scope.applicationId}/${row.baseHash}/${row.entryHash}/`,
        )) {
          await this.invalidate(row.objectKey).catch(() => undefined);
        }
        continue;
      }
      const matches = metadata.varyNames.every((name) =>
        metadata.varyRequestHeaders[name] === proxyCacheHeaderValue(requestHeaders, name),
      );
      if (!matches) continue;
      const maximumAllowedExpiry =
        metadata.storedAt + maximumTtlSeconds * 1_000;
      if (maximumAllowedExpiry <= Date.now()) {
        counters.expired += 1;
        continue;
      }
      await this.refreshUsage(scope);
      return {
        kind: "hit",
        entry: metadata,
        bodyPath: row.objectKey,
        generation: String(row.generation),
      };
    }
    if (expired) counters.expired += 1;
    counters.misses += 1;
    await this.refreshUsage(scope);
    return {
      kind: expired ? "expired" : "miss",
      generation: await this.currentGeneration(scope),
    };
  }

  async openBody(entry: ProxyCacheLookup): Promise<{
    readonly handle: Awaited<ReturnType<typeof open>>;
    readonly body: ReturnType<Awaited<ReturnType<typeof open>>["createReadStream"]>;
  }> {
    if (!entry.bodyPath || !entry.entry) throw new Error("Shared cache object is unavailable");
    await this.initialize();
    const row = await this.prisma.proxyCacheObject.findFirst({
      where: {
        objectKey: entry.bodyPath,
        organizationId: entry.entry.organizationId,
        proxyApplicationId: entry.entry.applicationId,
        hostname: entry.entry.hostname,
        requestTarget: entry.entry.requestTarget,
      },
    });
    if (!row) {
      throw new ProxyCacheIntegrityError("Shared cache object metadata is unavailable");
    }
    let metadata: ProxyCacheStoredMetadata;
    try {
      metadata = safeMetadata(row as StoredObject);
    } catch {
      throw new ProxyCacheIntegrityError("Shared cache object metadata failed integrity validation");
    }
    if (
      row.bodyLength !== entry.entry.bodyLength ||
      (entry.generation !== undefined && String(row.generation) !== entry.generation) ||
      metadata.organizationId !== entry.entry.organizationId ||
      metadata.applicationId !== entry.entry.applicationId ||
      metadata.hostname !== entry.entry.hostname ||
      metadata.requestTarget !== entry.entry.requestTarget
    ) {
      throw new ProxyCacheIntegrityError("Shared cache object metadata does not match the lookup");
    }
    const temporaryDirectory = await mkdtemp(join(this.directory, "read-"));
    const temporaryPath = join(temporaryDirectory, "body");
    const objectStoreTimeout = AbortSignal.timeout(objectStoreOperationTimeoutMs);
    try {
      const object = await this.s3.send(new GetObjectCommand({
        Bucket: this.bucket,
        Key: entry.bodyPath,
      }), { abortSignal: objectStoreTimeout });
      const bodyStream = object.Body;
      if (!bodyStream || !(bodyStream instanceof Readable)) {
        throw new ProxyCacheIntegrityError("Shared cache object body is not a readable stream");
      }
      const abortBody = (): void => {
        bodyStream.destroy(new Error("Shared cache object download timed out"));
      };
      objectStoreTimeout.addEventListener("abort", abortBody, { once: true });
      if (
        object.ContentLength !== undefined &&
        object.ContentLength !== row.bodyLength
      ) {
        objectStoreTimeout.removeEventListener("abort", abortBody);
        throw new ProxyCacheIntegrityError("Shared cache object length does not match metadata");
      }
      const digest = createHash("sha256");
      let totalBytes = 0;
      const verifier = new Transform({
        transform(chunk: Buffer, _encoding, callback) {
          totalBytes += chunk.length;
          if (totalBytes > row.bodyLength) {
            callback(new ProxyCacheIntegrityError("Shared cache object exceeded its declared length"));
            return;
          }
          digest.update(chunk);
          callback(null, chunk);
        },
      });
      await pipeline(
        bodyStream,
        verifier,
        createWriteStream(temporaryPath, { flags: "wx", mode: 0o600 }),
      ).finally(() => objectStoreTimeout.removeEventListener("abort", abortBody));
      const bodyDigest = digest.digest("hex");
      if (
        totalBytes !== row.bodyLength ||
        !sameSecret(bodyDigest, row.bodySha256.trim())
      ) {
        throw new ProxyCacheIntegrityError("Shared cache object failed integrity validation");
      }
      const handle = await open(temporaryPath, constants.O_RDONLY | constants.O_NOFOLLOW);
      const body = handle.createReadStream({ autoClose: true });
      body.once("close", () => {
        void rm(temporaryDirectory, { recursive: true, force: true });
      });
      return { handle, body };
    } catch (error) {
      await rm(temporaryDirectory, { recursive: true, force: true });
      throw error;
    }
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

  async invalidate(objectKey: string): Promise<void> {
    const row = await this.prisma.proxyCacheObject.findFirst({
      where: { objectKey },
    });
    if (!row) return;
    await this.prisma.$transaction(async (transaction) => {
      await transaction.proxyCacheObjectCleanup.createMany({
        data: [{ objectKey: row.objectKey }],
        skipDuplicates: true,
      });
      await transaction.proxyCacheObject.deleteMany({ where: { id: row.id } });
    });
    await this.drainCleanup();
  }

  metrics(
    scope: Pick<ProxyCacheScope, "organizationId" | "applicationId">,
  ): ProxyCacheMetrics {
    const key = applicationKey(scope);
    const counters = this.counters.get(key);
    const usage = this.usage.get(key);
    return {
      maximumBytes: this.maximumBytes,
      maximumObjectBytes: this.maximumObjectBytes,
      entries: usage?.entries ?? 0,
      bytes: usage?.bytes ?? 0,
      hits: counters?.hits ?? 0,
      misses: counters?.misses ?? 0,
      bypasses: counters?.bypasses ?? 0,
      expired: counters?.expired ?? 0,
      stored: counters?.stored ?? 0,
      evictions: counters?.evictions ?? 0,
      storageErrors: counters?.storageErrors ?? 0,
    };
  }

  async coordinateFill(
    scope: ProxyCacheScope,
    requestTarget: string,
    requestHeaders: IncomingHttpHeaders,
    maximumTtlSeconds: number,
  ): Promise<ProxyCacheFillCoordination> {
    const fillKey = makeProxyCacheFillKey(scope, requestTarget, requestHeaders);
    const immediateLease = await this.tryAcquireLease(scope, fillKey);
    if (immediateLease) {
      try {
        const lookup = await this.lookup(
          scope,
          requestTarget,
          requestHeaders,
          maximumTtlSeconds,
        );
        if (lookup.kind === "hit") {
          await this.releaseFillLease(immediateLease);
          return { kind: "hit", lookup };
        }
      } catch (error) {
        await this.releaseFillLease(immediateLease).catch(() => undefined);
        throw error;
      }
      return { kind: "owner", lease: immediateLease };
    }
    const waiter = await this.prisma.$transaction(async (transaction) => {
      const [clock] = await transaction.$queryRaw<Array<{ now: Date }>>`
        SELECT CURRENT_TIMESTAMP AS now
      `;
      if (!clock) throw new Error("Database clock is unavailable for cache coordination");
      return transaction.proxyCacheFillLease.updateMany({
        where: {
          organizationId: scope.organizationId,
          proxyApplicationId: scope.applicationId,
          fillKey,
          leaseUntil: { gt: clock.now },
          waiterCount: { lt: maximumWaiters },
        },
        data: { waiterCount: { increment: 1 } },
      });
    });
    if (waiter.count !== 1) return { kind: "bypass" };
    const startedAt = Date.now();
    try {
      while (Date.now() - startedAt < maximumWaitMs) {
        await delay(75);
        const lookup = await this.lookup(
          scope,
          requestTarget,
          requestHeaders,
          maximumTtlSeconds,
        );
        if (lookup.kind === "hit") return { kind: "hit", lookup };
        const lease = await this.tryAcquireLease(scope, fillKey);
        if (lease) {
          // The previous owner publishes before releasing its lease, but
          // this waiter may have looked up just before that publish and
          // acquired the freed lease in the gap. Re-check now that we hold
          // the lease: anything the previous owner committed is visible.
          const rechecked = await this.lookup(
            scope,
            requestTarget,
            requestHeaders,
            maximumTtlSeconds,
          );
          if (rechecked.kind === "hit") {
            await this.releaseFillLease(lease);
            return { kind: "hit", lookup: rechecked };
          }
          return { kind: "owner", lease };
        }
      }
      return { kind: "bypass" };
    } finally {
      await this.prisma.proxyCacheFillLease.updateMany({
        where: {
          organizationId: scope.organizationId,
          proxyApplicationId: scope.applicationId,
          fillKey,
          waiterCount: { gt: 0 },
        },
        data: { waiterCount: { decrement: 1 } },
      });
    }
  }

  private async tierLimits(organizationId: string): Promise<{
    readonly maximumBytes: number;
    readonly maximumObjectBytes: number;
    readonly fillConcurrency: number;
  }> {
    const tiers = await this.prisma.cdnCacheTier.findMany({
      where: {
        organizationId,
        status: "ACTIVE",
        ...(this.regionId ? { OR: [{ regionId: this.regionId }, { regionId: null }] } : {}),
      },
      orderBy: [{ priority: "asc" }, { id: "asc" }],
      take: 100,
      select: {
        regionId: true,
        maximumBytes: true,
        maximumObjectBytes: true,
        fillConcurrency: true,
      },
    });
    const selected = tiers.find((tier) => tier.regionId === this.regionId) ??
      tiers.find((tier) => tier.regionId === null);
    return {
      maximumBytes: selected
        ? Math.min(this.maximumBytes, Number(selected.maximumBytes))
        : this.maximumBytes,
      maximumObjectBytes: selected
        ? Math.min(this.maximumObjectBytes, Number(selected.maximumObjectBytes))
        : this.maximumObjectBytes,
      fillConcurrency: selected
        ? Math.min(this.maximumConcurrentFills, selected.fillConcurrency)
        : this.maximumConcurrentFills,
    };
  }

  private async tryAcquireLease(
    scope: ProxyCacheScope,
    fillKey: string,
  ): Promise<ProxyCacheFillLease | null> {
    const tier = await this.tierLimits(scope.organizationId);
    return this.prisma.$transaction(async (transaction) => {
      const lockKey = `${scope.organizationId}:${scope.applicationId}`;
      await transaction.$queryRaw`
        SELECT pg_advisory_xact_lock(hashtextextended(${lockKey}, 0))::text AS locked
      `;
      const generation = await transaction.proxyCacheGeneration.upsert({
        where: {
          organizationId_proxyApplicationId: {
            organizationId: scope.organizationId,
            proxyApplicationId: scope.applicationId,
          },
        },
        create: {
          organizationId: scope.organizationId,
          proxyApplicationId: scope.applicationId,
          generation: 0n,
        },
        update: {},
        select: { generation: true },
      });
      const [clock] = await transaction.$queryRaw<Array<{ now: Date }>>`
        SELECT CURRENT_TIMESTAMP AS now
      `;
      if (!clock) throw new Error("Database clock is unavailable for cache coordination");
      await transaction.proxyCacheFillLease.updateMany({
        where: {
          organizationId: scope.organizationId,
          proxyApplicationId: scope.applicationId,
          generation: { lt: generation.generation },
          ownerToken: { not: null },
        },
        data: { ownerToken: null, leaseUntil: new Date() },
      });
      const unique = {
        organizationId_proxyApplicationId_fillKey: {
          organizationId: scope.organizationId,
          proxyApplicationId: scope.applicationId,
          fillKey,
        },
      };
      const existing = await transaction.proxyCacheFillLease.findUnique({
        where: unique,
      });
      const now = clock.now;
      if (existing && existing.leaseUntil > now && existing.ownerToken) {
        return null;
      }
      const activeCount = await transaction.proxyCacheFillLease.count({
        where: {
          organizationId: scope.organizationId,
          proxyApplicationId: scope.applicationId,
          ownerToken: { not: null },
          leaseUntil: { gt: now },
        },
      });
      if (activeCount >= tier.fillConcurrency) return null;
      const ownerToken = randomUUID();
      const leaseUntil = new Date(now.getTime() + leaseDurationMs);
      const fencingToken = (existing?.fencingToken ?? 0n) + 1n;
      const lease = await transaction.proxyCacheFillLease.upsert({
        where: unique,
        create: {
          organizationId: scope.organizationId,
          proxyApplicationId: scope.applicationId,
          fillKey,
          ownerToken,
          fencingToken,
          generation: generation.generation,
          leaseUntil,
        },
        update: {
          ownerToken,
          fencingToken,
          generation: generation.generation,
          leaseUntil,
        },
        select: { fencingToken: true, generation: true },
      });
      return {
        organizationId: scope.organizationId,
        applicationId: scope.applicationId,
        fillKey,
        ownerToken,
        fencingToken: String(lease.fencingToken),
        generation: String(lease.generation),
      };
    });
  }

  async renewFillLease(lease: ProxyCacheFillLease): Promise<boolean> {
    const renewed = await this.prisma.$transaction(async (transaction) => {
      const [clock] = await transaction.$queryRaw<Array<{ now: Date }>>`
        SELECT CURRENT_TIMESTAMP AS now
      `;
      if (!clock) throw new Error("Database clock is unavailable for cache coordination");
      return transaction.proxyCacheFillLease.updateMany({
        where: {
          organizationId: lease.organizationId,
          proxyApplicationId: lease.applicationId,
          fillKey: lease.fillKey,
          ownerToken: lease.ownerToken,
          fencingToken: BigInt(lease.fencingToken),
          generation: BigInt(lease.generation),
          leaseUntil: { gt: clock.now },
        },
        data: { leaseUntil: new Date(clock.now.getTime() + leaseDurationMs) },
      });
    });
    return renewed.count === 1;
  }

  async releaseFillLease(lease: ProxyCacheFillLease): Promise<void> {
    await this.prisma.proxyCacheFillLease.updateMany({
      where: {
        organizationId: lease.organizationId,
        proxyApplicationId: lease.applicationId,
        fillKey: lease.fillKey,
        ownerToken: lease.ownerToken,
        fencingToken: BigInt(lease.fencingToken),
      },
      data: {
        ownerToken: null,
        leaseUntil: new Date(),
      },
    });
  }

  async createWriter(input: ProxyCacheWriteInput): Promise<Transform | null> {
    await this.initialize();
    if (
      !input.fillLease ||
      input.expectedBytes < 0 ||
      input.expectedBytes > this.maximumObjectBytes ||
      input.expectedBytes + 32 * 1024 > this.maximumBytes ||
      input.varyNames.some((name) =>
        !["accept", "accept-encoding", "accept-language", "origin"].includes(name),
      )
    ) return null;
    const tier = await this.tierLimits(input.scope.organizationId);
    if (input.expectedBytes > tier.maximumObjectBytes) return null;
    const normalizedRequestTarget = normalizeCacheRequestTarget(input.requestTarget);
    const varyRequestHeaders = Object.fromEntries(
      input.varyNames.map((name) => [
        name,
        proxyCacheHeaderValue(input.requestHeaders, name),
      ]),
    );
    const baseHash = makeProxyCacheBaseHash(input.scope, normalizedRequestTarget);
    const entryHash = makeProxyCacheEntryHash(
      baseHash,
      input.varyNames,
      varyRequestHeaders,
    );
    const temporaryDirectory = await mkdtemp(join(this.directory, "write-"));
    const temporaryPath = join(temporaryDirectory, "body");
    let handle: Awaited<ReturnType<typeof open>>;
    try {
      handle = await open(
        temporaryPath,
        constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW,
        0o600,
      );
    } catch (error) {
      await rm(temporaryDirectory, { recursive: true, force: true });
      throw error;
    }
    const metadata: ProxyCacheStoredMetadata = {
      schemaVersion: 1,
      organizationId: input.scope.organizationId,
      applicationId: input.scope.applicationId,
      hostname: input.scope.hostname,
      requestTarget: normalizedRequestTarget,
      baseHash,
      entryHash,
      statusCode: 200,
      headers: input.responseHeaders,
      varyNames: input.varyNames,
      varyRequestHeaders,
      bodyLength: input.expectedBytes,
      storedAt: Date.now(),
      expiresAt: input.expiresAt,
    };
    const context: CacheWriterContext = {
      scope: input.scope,
      temporaryPath,
      metadata,
      handle,
      expectedBytes: input.expectedBytes,
      hash: createHash("sha256"),
      lease: input.fillLease,
      ...(input.onStorageError ? { onStorageError: input.onStorageError } : {}),
      position: 0,
      released: false,
      committed: false,
    };
    return new DistributedCacheCaptureWriter(this, context);
  }

  async completeWriter(context: CacheWriterContext): Promise<void> {
    if (context.released) return;
    try {
      await context.handle.sync();
    } finally {
      // Close even when sync fails (the canonical ENOSPC path): leaking
      // one descriptor per failed completion exhausts FDs under disk-full.
      await context.handle.close().catch(() => undefined);
      context.released = true;
    }
    const bodySha256 = context.hash.digest("hex");
    const objectKey =
      `v1/${context.scope.organizationId}/${context.scope.applicationId}/` +
      `${context.metadata.baseHash}/${context.metadata.entryHash}/` +
      `${context.lease.fencingToken}-${randomUUID()}`;
    try {
      const pass = new PassThrough();
      const verifier = new Transform({
        transform(chunk: Buffer, _encoding, callback) {
          callback(null, chunk);
        },
      });
      const uploadPromise = this.s3.send(new PutObjectCommand({
        Bucket: this.bucket,
        Key: objectKey,
        Body: pass,
        ContentLength: context.expectedBytes,
        ServerSideEncryption: "AES256",
        Metadata: { sha256: bodySha256 },
      }), { abortSignal: AbortSignal.timeout(objectStoreOperationTimeoutMs) });
      try {
        await Promise.all([
          pipeline(createReadStream(context.temporaryPath), verifier, pass),
          uploadPromise,
        ]);
      } catch (error) {
        pass.destroy(error instanceof Error ? error : new Error("Shared cache upload failed"));
        throw error;
      }
      const published = await this.publishMetadata(
        context,
        objectKey,
        bodySha256,
      );
      if (published) {
        context.committed = true;
        this.countersFor(context.scope).stored += 1;
        this.usage.delete(applicationKey(context.scope));
      } else {
        await this.enqueueCleanup(objectKey);
      }
    } catch (error) {
      this.countersFor(context.scope).storageErrors += 1;
      const current = await this.prisma.proxyCacheObject.findFirst({
        where: { objectKey },
        select: { id: true },
      }).catch(() => null);
      if (!current) {
        await this.enqueueCleanup(objectKey).catch(() => undefined);
      }
      throw error;
    } finally {
      await rm(dirname(context.temporaryPath), {
        recursive: true,
        force: true,
      });
      await this.releaseFillLease(context.lease).catch(() => undefined);
    }
  }

  private async publishMetadata(
    context: CacheWriterContext,
    objectKey: string,
    bodySha256: string,
  ): Promise<boolean> {
    const tier = await this.tierLimits(context.scope.organizationId);
    return this.prisma.$transaction(async (transaction) => {
      const capacityLockKey = `capacity:${context.scope.organizationId}`;
      await transaction.$queryRaw`
        SELECT pg_advisory_xact_lock(hashtextextended(${capacityLockKey}, 0))::text AS locked
      `;
      const lockKey =
        `${context.scope.organizationId}:${context.scope.applicationId}`;
      await transaction.$queryRaw`
        SELECT pg_advisory_xact_lock(hashtextextended(${lockKey}, 0))::text AS locked
      `;
      const lease = await transaction.proxyCacheFillLease.findUnique({
        where: {
          organizationId_proxyApplicationId_fillKey: {
            organizationId: context.lease.organizationId,
            proxyApplicationId: context.lease.applicationId,
            fillKey: context.lease.fillKey,
          },
        },
      });
      const generation = await transaction.proxyCacheGeneration.findUnique({
        where: {
          organizationId_proxyApplicationId: {
            organizationId: context.scope.organizationId,
            proxyApplicationId: context.scope.applicationId,
          },
        },
      });
      if (
        !lease ||
        lease.ownerToken !== context.lease.ownerToken ||
        lease.fencingToken !== BigInt(context.lease.fencingToken) ||
        lease.generation !== BigInt(context.lease.generation) ||
        lease.leaseUntil <= new Date() ||
        generation?.generation !== BigInt(context.lease.generation)
      ) {
        return false;
      }

      const existing = await transaction.proxyCacheObject.findUnique({
        where: {
          organizationId_proxyApplicationId_entryHash: {
            organizationId: context.scope.organizationId,
            proxyApplicationId: context.scope.applicationId,
            entryHash: context.metadata.entryHash,
          },
        },
      });
      const maxBytes = BigInt(tier.maximumBytes);
      const total = await transaction.proxyCacheObject.aggregate({
        where: { organizationId: context.scope.organizationId },
        _count: { _all: true },
        _sum: { bodyLength: true },
      });
      let currentBytes =
        BigInt(total._sum.bodyLength ?? 0) - BigInt(existing?.bodyLength ?? 0);
      let currentEntries = total._count._all - (existing ? 1 : 0);
      while (
        currentBytes + BigInt(context.expectedBytes) > maxBytes ||
        currentEntries >= maximumEntries
      ) {
        const oldest = await transaction.proxyCacheObject.findFirst({
          where: {
            organizationId: context.scope.organizationId,
            ...(existing ? { id: { not: existing.id } } : {}),
          },
          orderBy: [{ createdAt: "asc" }, { id: "asc" }],
          select: { id: true, objectKey: true, bodyLength: true },
        });
        if (!oldest) return false;
        await transaction.proxyCacheObjectCleanup.createMany({
          data: [{ objectKey: oldest.objectKey }],
          skipDuplicates: true,
        });
        await transaction.proxyCacheObject.delete({ where: { id: oldest.id } });
        currentBytes -= BigInt(oldest.bodyLength);
        currentEntries -= 1;
      }
      if (existing) {
        await transaction.proxyCacheObjectCleanup.createMany({
          data: [{ objectKey: existing.objectKey }],
          skipDuplicates: true,
        });
      }
      await transaction.proxyCacheObject.upsert({
        where: {
          organizationId_proxyApplicationId_entryHash: {
            organizationId: context.scope.organizationId,
            proxyApplicationId: context.scope.applicationId,
            entryHash: context.metadata.entryHash,
          },
        },
        create: {
          organizationId: context.scope.organizationId,
          proxyApplicationId: context.scope.applicationId,
          hostname: context.metadata.hostname,
          requestTarget: context.metadata.requestTarget,
          baseHash: context.metadata.baseHash,
          entryHash: context.metadata.entryHash,
          objectKey,
          metadataJson: context.metadata as object,
          bodySha256,
          bodyLength: context.expectedBytes,
          generation: BigInt(context.lease.generation),
          fencingToken: BigInt(context.lease.fencingToken),
          expiresAt: new Date(context.metadata.expiresAt),
        },
        update: {
          hostname: context.metadata.hostname,
          requestTarget: context.metadata.requestTarget,
          baseHash: context.metadata.baseHash,
          objectKey,
          metadataJson: context.metadata as object,
          bodySha256,
          bodyLength: context.expectedBytes,
          generation: BigInt(context.lease.generation),
          fencingToken: BigInt(context.lease.fencingToken),
          expiresAt: new Date(context.metadata.expiresAt),
        },
      });
      await transaction.proxyCacheFillLease.updateMany({
        where: {
          id: lease.id,
          ownerToken: context.lease.ownerToken,
          fencingToken: BigInt(context.lease.fencingToken),
        },
        data: { ownerToken: null, leaseUntil: new Date() },
      });
      return true;
    });
  }

  async abortWriter(context: CacheWriterContext): Promise<void> {
    if (context.released) return;
    context.released = true;
    try {
      await context.handle.close();
    } finally {
      await rm(dirname(context.temporaryPath), {
        recursive: true,
        force: true,
      });
      await this.releaseFillLease(context.lease);
    }
  }

  private async enqueueCleanup(objectKey: string): Promise<void> {
    await this.prisma.proxyCacheObjectCleanup.createMany({
      data: [{ objectKey }],
      skipDuplicates: true,
    });
    await this.drainCleanup();
  }

  private async drainCleanup(): Promise<void> {
    const cleanup = await this.prisma.proxyCacheObjectCleanup.findMany({
      where: { nextAttemptAt: { lte: new Date() } },
      orderBy: [{ nextAttemptAt: "asc" }, { createdAt: "asc" }],
      take: maximumCleanupBatch,
    });
    for (const item of cleanup) {
      try {
        await this.s3.send(new DeleteObjectCommand({
          Bucket: this.bucket,
          Key: item.objectKey,
        }), { abortSignal: AbortSignal.timeout(objectStoreOperationTimeoutMs) });
        await this.prisma.proxyCacheObjectCleanup.deleteMany({
          where: { id: item.id },
        });
      } catch {
        await this.prisma.proxyCacheObjectCleanup.updateMany({
          where: { id: item.id },
          data: {
            attemptCount: { increment: 1 },
            lastErrorCode: "object_delete_failed",
            nextAttemptAt: new Date(Date.now() + 30_000),
          },
        });
      }
    }
  }

  async purge(
    scope: Pick<ProxyCacheScope, "organizationId" | "applicationId">,
    target: ProxyCachePurgeTarget,
  ): Promise<ProxyCachePurgeResult> {
    const removed = await this.prisma.$transaction(async (transaction) => {
      const lockKey = `${scope.organizationId}:${scope.applicationId}`;
      await transaction.$queryRaw`
        SELECT pg_advisory_xact_lock(hashtextextended(${lockKey}, 0))::text AS locked
      `;
      const generation = await transaction.proxyCacheGeneration.upsert({
        where: {
          organizationId_proxyApplicationId: {
            organizationId: scope.organizationId,
            proxyApplicationId: scope.applicationId,
          },
        },
        create: {
          organizationId: scope.organizationId,
          proxyApplicationId: scope.applicationId,
          generation: 1n,
        },
        update: { generation: { increment: 1n } },
        select: { generation: true },
      });
      await transaction.proxyCacheFillLease.updateMany({
        where: {
          organizationId: scope.organizationId,
          proxyApplicationId: scope.applicationId,
          generation: { lt: generation.generation },
          ownerToken: { not: null },
        },
        data: { ownerToken: null, leaseUntil: new Date() },
      });
      const candidates = await transaction.proxyCacheObject.findMany({
        where: {
          organizationId: scope.organizationId,
          proxyApplicationId: scope.applicationId,
          ...(target.scope === "HOSTNAME"
            ? { hostname: target.hostname }
            : target.scope === "ZONE"
              ? {
                OR: [
                  { hostname: target.zone },
                  { hostname: { endsWith: `.${target.zone}` } },
                ],
              }
              : target.scope === "URL"
                ? { hostname: target.hostname }
                : {}),
          ...(target.scope === "APPLICATION" ? {} : {}),
        },
        orderBy: [{ createdAt: "asc" }, { id: "asc" }],
        take: maximumEntries + 1,
      });
      if (candidates.length > maximumEntries) {
        throw new Error("Shared cache purge exceeds the bounded object limit");
      }
      const selected = candidates.filter((row) => {
        if (target.scope === "APPLICATION") return true;
        if (target.scope === "URL") {
          return row.requestTarget === normalizeCacheRequestTarget(target.requestTarget);
        }
        if (target.scope === "PREFIX") {
          if (row.hostname !== target.hostname) return false;
          const normalizedPrefix = normalizeCacheRequestTarget(target.pathPrefix);
          if (normalizedPrefix.includes("?")) {
            throw new Error("Cache purge prefix must not contain a query");
          }
          const prefix = normalizedPrefix.split("?", 1)[0]!;
          const path = row.requestTarget.split("?", 1)[0]!;
          return prefix === "/" || path === prefix || path.startsWith(`${prefix}/`);
        }
        if (target.scope === "HOSTNAME") return row.hostname === target.hostname;
        return row.hostname === target.zone ||
          row.hostname.endsWith(`.${target.zone}`);
      });
      if (selected.length > 0) {
        await transaction.proxyCacheObjectCleanup.createMany({
          data: selected.map((row) => ({ objectKey: row.objectKey })),
          skipDuplicates: true,
        });
        await transaction.proxyCacheObject.deleteMany({
          where: { id: { in: selected.map((row) => row.id) } },
        });
      }
      return {
        entriesRemoved: selected.length,
        bytesRemoved: selected.reduce((total, row) => total + row.bodyLength, 0),
        generation: generation.generation,
      };
    });
    this.usage.delete(applicationKey(scope));
    await this.drainCleanup();
    return {
      entriesRemoved: removed.entriesRemoved,
      bytesRemoved: removed.bytesRemoved,
    };
  }

  async cleanupExpired(maximumEntriesToCheck = maximumCleanupBatch): Promise<void> {
    if (
      !Number.isInteger(maximumEntriesToCheck) ||
      maximumEntriesToCheck < 1 ||
      maximumEntriesToCheck > 1_000
    ) {
      throw new Error("Shared cache cleanup batch is outside its bounds");
    }
    const expired = await this.prisma.proxyCacheObject.findMany({
      where: { expiresAt: { lte: new Date() } },
      orderBy: [{ expiresAt: "asc" }, { id: "asc" }],
      take: maximumEntriesToCheck,
      select: { id: true, objectKey: true },
    });
    if (expired.length > 0) {
      await this.prisma.$transaction(async (transaction) => {
        await transaction.proxyCacheObjectCleanup.createMany({
          data: expired.map((row) => ({ objectKey: row.objectKey })),
          skipDuplicates: true,
        });
        await transaction.proxyCacheObject.deleteMany({
          where: { id: { in: expired.map((row) => row.id) } },
        });
      });
    }
    const staleLeases = await this.prisma.proxyCacheFillLease.findMany({
      where: {
        leaseUntil: { lt: new Date(Date.now() - 15 * 60_000) },
        waiterCount: 0,
      },
      orderBy: [{ leaseUntil: "asc" }, { id: "asc" }],
      take: maximumCleanupBatch,
      select: { id: true },
    });
    if (staleLeases.length > 0) {
      await this.prisma.proxyCacheFillLease.deleteMany({
        where: {
          id: { in: staleLeases.map((lease) => lease.id) },
          leaseUntil: { lt: new Date(Date.now() - 15 * 60_000) },
          waiterCount: 0,
        },
      });
    }
    await this.drainCleanup();
  }

  private async currentGeneration(scope: ProxyCacheScope): Promise<string> {
    const row = await this.prisma.proxyCacheGeneration.upsert({
      where: {
        organizationId_proxyApplicationId: {
          organizationId: scope.organizationId,
          proxyApplicationId: scope.applicationId,
        },
      },
      create: {
        organizationId: scope.organizationId,
        proxyApplicationId: scope.applicationId,
        generation: 0n,
      },
      update: {},
      select: { generation: true },
    });
    return String(row.generation);
  }

  async close(): Promise<void> {
    this.s3.destroy();
  }
}

class DistributedCacheCaptureWriter extends Transform {
  private capture = true;

  constructor(
    private readonly storage: DistributedProxyCacheStorage,
    private readonly context: CacheWriterContext,
  ) {
    super();
  }

  override _transform(
    chunk: Buffer,
    _encoding: BufferEncoding,
    callback: (error?: Error | null, data?: Buffer) => void,
  ): void {
    if (!this.capture) {
      callback(null, chunk);
      return;
    }
    if (this.context.position + chunk.length > this.context.expectedBytes) {
      this.capture = false;
      void this.storage.abortWriter(this.context).then(
        () => callback(null, chunk),
        (error: unknown) => {
          this.context.onStorageError?.(error);
          callback(null, chunk);
        },
      );
      return;
    }
    void this.writeChunk(chunk).then(
      () => callback(null, chunk),
      (error: unknown) => {
        this.capture = false;
        this.storage.recordStorageError(this.context.scope);
        this.context.onStorageError?.(error);
        void this.storage.abortWriter(this.context).then(
          () => callback(null, chunk),
          (cleanupError: unknown) => {
            this.context.onStorageError?.(cleanupError);
            callback(null, chunk);
          },
        );
      },
    );
  }

  override _flush(callback: (error?: Error | null) => void): void {
    if (!this.capture || this.context.position !== this.context.expectedBytes) {
      void this.storage.abortWriter(this.context).then(
        () => callback(),
        (error: unknown) => {
          this.context.onStorageError?.(error);
          callback();
        },
      );
      return;
    }
    void this.storage.completeWriter(this.context).then(
      () => callback(),
      (error: unknown) => {
        this.storage.recordStorageError(this.context.scope);
        this.context.onStorageError?.(error);
        callback();
      },
    );
  }

  override _destroy(error: Error | null, callback: (error?: Error | null) => void): void {
    if (this.context.committed || this.context.released) {
      callback(error);
      return;
    }
    void this.storage.abortWriter(this.context).then(
      () => callback(error),
      (cleanupError: unknown) => callback(
        error ?? (cleanupError instanceof Error ? cleanupError : new Error("Shared cache cleanup failed")),
      ),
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
      if (result.bytesWritten <= 0) throw new Error("Shared cache body write made no progress");
      written += result.bytesWritten;
    }
    this.context.hash.update(chunk);
    this.context.position += chunk.length;
  }
}

export function distributedProxyCacheOptionsFromEnvironment(
  environment: NodeJS.ProcessEnv,
  prisma: PrismaClient,
  regionId?: string,
): DistributedProxyCacheStorageOptions | null {
  // Shared/S3 backend
  if (environment.PROXY_CACHE_BACKEND?.trim() === "shared") {
    const parsed = sharedStorageEnvironmentSchema.safeParse(environment);
    if (!parsed.success) {
      const fields = [...new Set(parsed.error.issues.map((issue) => issue.path.join(".")))];
      throw new Error(`Invalid shared proxy cache configuration: ${fields.join(", ")}`);
    }
    const endpoint = validateEndpoint(
      parsed.data.PROXY_CACHE_S3_ENDPOINT,
      environment.NODE_ENV === "test",
    );
    const allowInsecureLoopbackForTests =
      environment.NODE_ENV === "test" &&
      isIP(endpoint.hostname.replace(/^\[|\]$/u, "")) !== 0 ||
      environment.NODE_ENV === "test" &&
      ["localhost", "localhost.localdomain"].includes(endpoint.hostname.toLowerCase());
    if (!endpoint.hostname) throw new Error("Shared cache object-store host is missing");
    return {
      directory: parsed.data.PROXY_CACHE_DIR,
      maximumBytes: parsed.data.PROXY_CACHE_MAX_BYTES,
      maximumObjectBytes: parsed.data.PROXY_CACHE_MAX_OBJECT_BYTES,
      maximumConcurrentFills: parsed.data.PROXY_CACHE_MAX_CONCURRENT_FILLS,
      endpoint: endpoint.toString(),
      bucket: parsed.data.PROXY_CACHE_S3_BUCKET,
      region: parsed.data.PROXY_CACHE_S3_REGION,
      accessKeyId: parsed.data.PROXY_CACHE_S3_ACCESS_KEY_ID,
      secretAccessKey: parsed.data.PROXY_CACHE_S3_SECRET_ACCESS_KEY,
      allowInsecureLoopbackForTests,
      ...(regionId ? { regionId } : {}),
      prisma,
    };
  }

  return null;
}
