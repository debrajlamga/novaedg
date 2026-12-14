import { createHash, randomBytes, randomUUID } from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import { mkdir, rm } from "node:fs/promises";
import { join } from "node:path";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import type { Prisma, PrismaClient } from "./generated/prisma/client.js";
import {
  NativeObjectStore,
  ObjectStoreError,
  objectIdFor,
  type ObjectMetadata,
} from "./native-object-store.js";
import { enqueueReplicationTasks } from "./storage-replication.js";

/**
 * Customer object-storage service (Phase 5).
 *
 * Backed exclusively by the existing {@link NativeObjectStore} running on
 * NOVAEDGE-operated local storage. No third-party storage provider is used.
 *
 * Identity mapping into the native store:
 * - organizationId  -> tenant organization UUID
 * - applicationId   -> bucket UUID (tenant-isolated namespace)
 * - entryHash       -> SHA-256(bucketId + "\0" + key + "\0" + generation)
 * - objectId        -> objectIdFor(organizationId, applicationId, entryHash)
 *
 * Every generation is a distinct native object, so versioning and rollback
 * are native-store operations; the database row with `isLatest = true` is
 * the customer-visible current version.
 *
 * Durability scope (honest): single-node embedded store in this phase.
 * Multi-node replication exists in the native storage-node runtime but is
 * not wired to customer buckets yet; no multi-node durability is claimed.
 */

export interface CustomerStorageOptions {
  readonly directory: string;
  readonly maximumBytes: number;
  readonly maximumObjectBytes: number;
  readonly maximumMultipartParts: number;
  readonly signedUrlMaximumTtlSeconds: number;
  readonly multipartReplicationEnabled?: boolean;
}

export class CustomerStorageError extends Error {
  constructor(
    message: string,
    readonly code:
      | "BUCKET_NOT_FOUND"
      | "BUCKET_EXISTS"
      | "OBJECT_NOT_FOUND"
      | "INVALID_KEY"
      | "INVALID_BUCKET_NAME"
      | "QUOTA_EXCEEDED"
      | "OBJECT_TOO_LARGE"
      | "STORAGE_UNAVAILABLE"
      | "INTEGRITY_ERROR"
      | "MULTIPART_NOT_FOUND"
      | "MULTIPART_INVALID"
      | "SIGNED_URL_INVALID"
      | "SIGNED_URL_EXPIRED"
      | "VERSION_NOT_FOUND"
      | "CONFLICT",
    readonly statusCode: number,
  ) {
    super(message);
    this.name = "CustomerStorageError";
  }
}

const bucketNamePattern = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/u;
const farFutureExpiryMs = Date.now() + 100 * 365 * 24 * 60 * 60 * 1000;
const emptySha256 = createHash("sha256").digest("hex");

export function validateBucketName(name: string): string {
  const normalized = name.trim().toLowerCase();
  if (
    !bucketNamePattern.test(normalized) ||
    normalized.includes("..") ||
    /^\d+\.\d+\.\d+\.\d+$/u.test(normalized)
  ) {
    throw new CustomerStorageError(
      "Bucket name must be 3-63 lowercase letters, digits, dots or hyphens, start and end with a letter or digit, and not be an IP address",
      "INVALID_BUCKET_NAME",
      400,
    );
  }
  return normalized;
}

/**
 * Canonicalizes an object key. Rejects absolute paths, backslashes, NUL,
 * empty segments (except a single trailing slash is also rejected), and
 * `.`/`..` segments so keys can never escape their bucket namespace.
 */
export function canonicalizeObjectKey(key: string): string {
  if (
    typeof key !== "string" ||
    key.length === 0 ||
    key.length > 1024 ||
    key.includes("\0") ||
    key.includes("\\") ||
    key.startsWith("/") ||
    key.endsWith("/")
  ) {
    throw new CustomerStorageError("Object key is invalid", "INVALID_KEY", 400);
  }
  const segments = key.split("/");
  for (const segment of segments) {
    if (segment.length === 0 || segment === "." || segment === "..") {
      throw new CustomerStorageError("Object key is invalid", "INVALID_KEY", 400);
    }
  }
  return key;
}

function entryHashFor(bucketId: string, key: string, generation: number): string {
  return createHash("sha256")
    .update(bucketId)
    .update("\0")
    .update(key)
    .update("\0")
    .update(String(generation))
    .digest("hex");
}

function multipartEntryHash(uploadId: string, partNumber: number): string {
  return createHash("sha256")
    .update("multipart")
    .update("\0")
    .update(uploadId)
    .update("\0")
    .update(String(partNumber))
    .digest("hex");
}

function multipartNativeObjectId(
  organizationId: string,
  bucketId: string,
  uploadId: string,
  partNumber: number,
): string {
  return objectIdFor(
    organizationId,
    bucketId,
    multipartEntryHash(uploadId, partNumber),
  );
}

function sha256OfToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export interface BucketView {
  readonly id: string;
  readonly name: string;
  readonly visibility: string;
  readonly quotaBytes: string;
  readonly versioningEnabled: boolean;
  readonly cors: unknown;
  readonly lifecycle: unknown;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface ObjectView {
  readonly id: string;
  readonly bucketId: string;
  readonly key: string;
  readonly generation: number;
  readonly sizeBytes: string;
  readonly sha256: string;
  readonly contentType: string;
  readonly etag: string;
  readonly metadata: Record<string, string>;
  readonly isLatest: boolean;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}

export interface UsageView {
  readonly bucketCount: number;
  readonly objectCount: string;
  readonly totalBytes: string;
  readonly buckets: ReadonlyArray<{
    readonly bucketId: string;
    readonly name: string;
    readonly objectCount: number;
    readonly totalBytes: string;
    readonly quotaBytes: string;
  }>;
}

type BucketRow = Prisma.StorageBucketGetPayload<object>;
type ObjectRow = Prisma.StorageObjectGetPayload<object>;

function toBucketView(bucket: BucketRow): BucketView {
  return {
    id: bucket.id,
    name: bucket.name,
    visibility: bucket.visibility,
    quotaBytes: bucket.quotaBytes.toString(),
    versioningEnabled: bucket.versioningEnabled,
    cors: bucket.corsJson,
    lifecycle: bucket.lifecycleJson,
    createdAt: bucket.createdAt,
    updatedAt: bucket.updatedAt,
  };
}

function toObjectView(object: ObjectRow): ObjectView {
  const metadata =
    object.metadataJson !== null &&
    typeof object.metadataJson === "object" &&
    !Array.isArray(object.metadataJson)
      ? (object.metadataJson as Record<string, unknown>)
      : {};
  const stringMetadata: Record<string, string> = {};
  for (const [name, value] of Object.entries(metadata)) {
    if (typeof value === "string") stringMetadata[name] = value;
  }
  return {
    id: object.id,
    bucketId: object.bucketId,
    key: object.key,
    generation: object.generation,
    sizeBytes: object.sizeBytes.toString(),
    sha256: object.sha256,
    contentType: object.contentType,
    etag: object.etag,
    metadata: stringMetadata,
    isLatest: object.isLatest,
    createdAt: object.createdAt,
    updatedAt: object.updatedAt,
  };
}

function mapStoreError(error: unknown): CustomerStorageError {
  if (error instanceof CustomerStorageError) return error;
  if (error instanceof ObjectStoreError) {
    switch (error.code) {
      case "NOT_FOUND":
        return new CustomerStorageError("Object was not found", "OBJECT_NOT_FOUND", 404);
      case "OBJECT_TOO_LARGE":
        return new CustomerStorageError("Object exceeds the maximum size", "OBJECT_TOO_LARGE", 413);
      case "STORAGE_LIMIT":
        return new CustomerStorageError("Storage capacity exceeded", "QUOTA_EXCEEDED", 413);
      case "INTEGRITY_ERROR":
        return new CustomerStorageError("Stored object failed integrity verification", "INTEGRITY_ERROR", 500);
      case "STALE_GENERATION":
        return new CustomerStorageError("Object generation conflict", "CONFLICT", 409);
      default:
        return new CustomerStorageError("Storage operation failed", "STORAGE_UNAVAILABLE", 503);
    }
  }
  return new CustomerStorageError("Storage operation failed", "STORAGE_UNAVAILABLE", 503);
}

interface StagedBody {
  readonly filePath: string;
  readonly sizeBytes: number;
  readonly sha256: string;
}

export interface StorageTransferRecorder {
  record(event: {
    readonly organizationId: string;
    readonly bucketId: string;
    readonly operation: "PUT" | "GET" | "DELETE" | "MULTIPART";
    readonly bytes: number;
    readonly timestampMs: number;
  }): void;
}

/**
 * Phase 6 Step 7 failover read resolver. Injected by app wiring when
 * replication is configured. Given the authoritative DB tuple, it
 * returns the body bytes from a verified replica, or null when no
 * verified replica can serve. Implementations must verify SHA-256
 * against the authoritative tuple before returning bytes.
 */
export interface FailoverReadResolver {
  fetchVerifiedReplica(input: {
    readonly organizationId: string;
    readonly bucketId: string;
    readonly objectId: string;
    readonly nativeObjectId: string;
    readonly generation: number;
    readonly fencingToken: number;
    readonly bodySha256: string;
    readonly bodyLength: bigint;
  }): Promise<Buffer | null>;
}

export class CustomerStorageService {
  readonly store: NativeObjectStore;
  private readonly options: CustomerStorageOptions;
  private readonly stagingDirectory: string;
  private initialized = false;
  private transferRecorder: StorageTransferRecorder | null = null;
  private failoverResolver: FailoverReadResolver | null = null;

  setTransferRecorder(recorder: StorageTransferRecorder | null): void {
    this.transferRecorder = recorder;
  }

  setFailoverResolver(resolver: FailoverReadResolver | null): void {
    this.failoverResolver = resolver;
  }

  /**
   * Try a verified-replica failover read for the authoritative row.
   * Returns null when no resolver is configured or no verified
   * replica can serve — callers then surface the original local
   * failure honestly instead of serving unverified data.
   */
  private async tryFailoverRead(row: ObjectRow): Promise<Buffer | null> {
    if (!this.failoverResolver) return null;
    try {
      return await this.failoverResolver.fetchVerifiedReplica({
        organizationId: row.organizationId,
        bucketId: row.bucketId,
        objectId: row.id,
        nativeObjectId: row.nativeObjectId,
        generation: row.generation,
        fencingToken: row.fencingToken,
        bodySha256: row.sha256,
        bodyLength: row.sizeBytes,
      });
    } catch {
      return null;
    }
  }

  private recordTransfer(event: {
    organizationId: string;
    bucketId: string;
    operation: "PUT" | "GET" | "DELETE" | "MULTIPART";
    bytes: number;
  }): void {
    if (!this.transferRecorder) return;
    try {
      this.transferRecorder.record({ ...event, timestampMs: Date.now() });
    } catch {
      // Telemetry must never fail a storage operation.
    }
  }

  constructor(
    private readonly prisma: PrismaClient,
    options: CustomerStorageOptions,
  ) {
    this.options = options;
    this.store = new NativeObjectStore({
      directory: options.directory,
      maximumBytes: options.maximumBytes,
      maximumObjectBytes: options.maximumObjectBytes,
    });
    this.stagingDirectory = join(options.directory, "customer-staging");
  }

  async initialize(): Promise<void> {
    if (this.initialized) return;
    await this.store.initialize();
    await mkdir(this.stagingDirectory, { recursive: true, mode: 0o700 });
    this.initialized = true;
  }

  async close(): Promise<void> {
    await this.store.close();
  }

  // ---------------------------------------------------------------- buckets

  async createBucket(input: {
    organizationId: string;
    name: string;
    visibility?: "PRIVATE" | "PUBLIC_READ" | undefined;
    quotaBytes?: bigint | undefined;
    versioningEnabled?: boolean | undefined;
    createdById?: string | null | undefined;
  }): Promise<BucketView> {
    const name = validateBucketName(input.name);
    const existing = await this.prisma.storageBucket.findFirst({
      where: { organizationId: input.organizationId, name, deletedAt: null },
      select: { id: true },
    });
    if (existing) {
      throw new CustomerStorageError("A bucket with this name already exists", "BUCKET_EXISTS", 409);
    }
    const bucket = await this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`storage-org:${input.organizationId}`}))`;
      await this.ensureUsageCounter(tx, input.organizationId);
      const created = await tx.storageBucket.create({
        data: {
          organizationId: input.organizationId,
          name,
          visibility: input.visibility ?? "PRIVATE",
          quotaBytes: input.quotaBytes ?? 10_737_418_240n,
          versioningEnabled: input.versioningEnabled ?? false,
          createdById: input.createdById ?? null,
        },
      });
      await tx.storageUsageCounter.update({
        where: { organizationId: input.organizationId },
        data: { bucketCount: { increment: 1 } },
      });
      return created;
    });
    return toBucketView(bucket);
  }

  async listBuckets(organizationId: string): Promise<BucketView[]> {
    const buckets = await this.prisma.storageBucket.findMany({
      where: { organizationId, deletedAt: null },
      orderBy: { name: "asc" },
    });
    return buckets.map(toBucketView);
  }

  async getBucket(organizationId: string, bucketId: string): Promise<BucketView> {
    return toBucketView(await this.requireBucket(organizationId, bucketId));
  }

  async updateBucket(
    organizationId: string,
    bucketId: string,
    patch: {
      visibility?: "PRIVATE" | "PUBLIC_READ" | undefined;
      quotaBytes?: bigint | undefined;
      versioningEnabled?: boolean | undefined;
      cors?: Prisma.InputJsonValue | undefined;
      lifecycle?: Prisma.InputJsonValue | undefined;
      expectedUpdatedAt?: string | undefined;
    },
  ): Promise<BucketView> {
    const bucket = await this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`storage-org:${organizationId}`}))`;
      const current = await tx.storageBucket.findFirst({
        where: { id: bucketId, organizationId, deletedAt: null },
      });
      if (!current) {
        throw new CustomerStorageError("Bucket was not found", "BUCKET_NOT_FOUND", 404);
      }
      if (
        patch.expectedUpdatedAt !== undefined &&
        new Date(patch.expectedUpdatedAt).getTime() !== current.updatedAt.getTime()
      ) {
        throw new CustomerStorageError("Bucket was modified by another operation", "CONFLICT", 409);
      }
      return tx.storageBucket.update({
        where: { id: bucketId },
        data: {
          ...(patch.visibility !== undefined ? { visibility: patch.visibility } : {}),
          ...(patch.quotaBytes !== undefined ? { quotaBytes: patch.quotaBytes } : {}),
          ...(patch.versioningEnabled !== undefined
            ? { versioningEnabled: patch.versioningEnabled }
            : {}),
          ...(patch.cors !== undefined ? { corsJson: patch.cors } : {}),
          ...(patch.lifecycle !== undefined ? { lifecycleJson: patch.lifecycle } : {}),
        },
      });
    });
    return toBucketView(bucket);
  }

  async deleteBucket(organizationId: string, bucketId: string): Promise<void> {
    const bucket = await this.requireBucket(organizationId, bucketId);
    const liveObjects = await this.prisma.storageObject.findMany({
      where: { organizationId, bucketId, deletedAt: null },
      select: { key: true, generation: true, nativeObjectId: true },
    });
    // Tombstone every latest generation in the native store first; only
    // then soft-delete the bucket row. A failure mid-way leaves the bucket
    // visible and retryable rather than half-deleted.
    for (const object of liveObjects) {
      await this.tombstoneNativeObject(
        organizationId,
        bucketId,
        object.key,
        object.generation,
        object.nativeObjectId,
      );
    }
    await this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`storage-org:${organizationId}`}))`;
      await tx.storageObject.updateMany({
        where: { organizationId, bucketId, deletedAt: null },
        data: { deletedAt: new Date(), isLatest: false },
      });
      await tx.storageMultipartUpload.updateMany({
        where: { organizationId, bucketId, status: "INITIATED" },
        data: { status: "ABORTED" },
      });
      await tx.storageSignedUrl.updateMany({
        where: { organizationId, bucketId, revokedAt: null },
        data: { revokedAt: new Date() },
      });
      await tx.storageBucket.update({
        where: { id: bucket.id },
        data: { deletedAt: new Date() },
      });
      await this.reconcileUsage(tx, organizationId);
    });
  }

  // ---------------------------------------------------------------- objects

  async putObject(input: {
    organizationId: string;
    bucketId: string;
    key: string;
    body: Readable;
    contentType?: string | undefined;
    metadata?: Record<string, string> | undefined;
    createdById?: string | null | undefined;
    requestId: string;
  }): Promise<ObjectView> {
    const key = canonicalizeObjectKey(input.key);
    const bucket = await this.requireBucket(input.organizationId, input.bucketId);
    const staged = await this.stageBody(input.body, this.options.maximumObjectBytes);
    try {
      const view = await this.commitObject({
        organizationId: input.organizationId,
        bucket,
        key,
        staged,
        contentType: input.contentType ?? "application/octet-stream",
        metadata: input.metadata ?? {},
        createdById: input.createdById ?? null,
        requestId: input.requestId,
      });
      this.recordTransfer({
        organizationId: input.organizationId,
        bucketId: bucket.id,
        operation: "PUT",
        bytes: staged.sizeBytes,
      });
      return view;
    } finally {
      await rm(staged.filePath, { force: true }).catch(() => undefined);
    }
  }

  async getObject(
    organizationId: string,
    bucketId: string,
    key: string,
  ): Promise<{ view: ObjectView; body: Readable }> {
    const canonical = canonicalizeObjectKey(key);
    const row = await this.requireLatestObject(organizationId, bucketId, canonical);
    try {
      const opened = await this.store.openVerifiedBody(
        organizationId,
        bucketId,
        row.nativeObjectId,
      );
      this.recordTransfer({
        organizationId,
        bucketId,
        operation: "GET",
        bytes: Number(row.sizeBytes),
      });
      return { view: toObjectView(row), body: opened.body };
    } catch (error) {
      // Step 7 failover: local body missing/corrupt/unreadable →
      // verified replica only. If none can serve, surface
      // STORAGE_UNAVAILABLE rather than the raw local error or any
      // unverified bytes. (A deleted blob surfaces as a raw ENOENT
      // from the store, which maps to the generic STORAGE_UNAVAILABLE;
      // failover is still safe because replica bytes are hash-checked
      // against the authoritative tuple before being served.)
      const mapped = mapStoreError(error);
      if (
        mapped.code === "OBJECT_NOT_FOUND" ||
        mapped.code === "INTEGRITY_ERROR" ||
        mapped.code === "STORAGE_UNAVAILABLE"
      ) {
        const replicaBody = await this.tryFailoverRead(row);
        if (replicaBody) {
          this.recordTransfer({
            organizationId,
            bucketId,
            operation: "GET",
            bytes: replicaBody.length,
          });
          return { view: toObjectView(row), body: Readable.from([replicaBody]) };
        }
        throw new CustomerStorageError(
          "Object is unavailable: no verified replica can serve this version",
          "STORAGE_UNAVAILABLE",
          503,
        );
      }
      throw mapped;
    }
  }

  async headObject(
    organizationId: string,
    bucketId: string,
    key: string,
  ): Promise<ObjectView> {
    const canonical = canonicalizeObjectKey(key);
    const row = await this.requireLatestObject(organizationId, bucketId, canonical);
    try {
      await this.store.verify(organizationId, bucketId, row.nativeObjectId);
    } catch (error) {
      const mapped = mapStoreError(error);
      if (
        mapped.code === "OBJECT_NOT_FOUND" ||
        mapped.code === "INTEGRITY_ERROR" ||
        mapped.code === "STORAGE_UNAVAILABLE"
      ) {
        const replicaBody = await this.tryFailoverRead(row);
        if (replicaBody) return toObjectView(row);
        throw new CustomerStorageError(
          "Object is unavailable: no verified replica can serve this version",
          "STORAGE_UNAVAILABLE",
          503,
        );
      }
      throw mapped;
    }
    return toObjectView(row);
  }

  async listObjects(
    organizationId: string,
    bucketId: string,
    prefix?: string | undefined,
  ): Promise<ObjectView[]> {
    await this.requireBucket(organizationId, bucketId);
    const rows = await this.prisma.storageObject.findMany({
      where: {
        organizationId,
        bucketId,
        deletedAt: null,
        isLatest: true,
        ...(prefix ? { key: { startsWith: prefix } } : {}),
      },
      orderBy: { key: "asc" },
      take: 1000,
    });
    return rows.map(toObjectView);
  }

  async listObjectVersions(
    organizationId: string,
    bucketId: string,
    key: string,
  ): Promise<ObjectView[]> {
    const canonical = canonicalizeObjectKey(key);
    await this.requireBucket(organizationId, bucketId);
    const rows = await this.prisma.storageObject.findMany({
      where: { organizationId, bucketId, key: canonical, deletedAt: null },
      orderBy: { generation: "desc" },
    });
    return rows.map(toObjectView);
  }

  async updateObjectMetadata(input: {
    organizationId: string;
    bucketId: string;
    key: string;
    contentType?: string | undefined;
    metadata?: Record<string, string> | undefined;
    createdById?: string | null | undefined;
    requestId: string;
  }): Promise<ObjectView> {
    const canonical = canonicalizeObjectKey(input.key);
    const bucket = await this.requireBucket(input.organizationId, input.bucketId);
    const current = await this.requireLatestObject(
      input.organizationId,
      input.bucketId,
      canonical,
    );
    // Metadata-only update rewrites the same body as a new generation so
    // the native store remains the single source of truth for content.
    const opened = await this.store.openVerifiedBody(
      input.organizationId,
      input.bucketId,
      current.nativeObjectId,
    ).catch((error: unknown) => {
      throw mapStoreError(error);
    });
    const staged = await this.stageBody(opened.body, this.options.maximumObjectBytes);
    try {
      if (staged.sha256 !== current.sha256) {
        throw new CustomerStorageError(
          "Stored object failed integrity verification",
          "INTEGRITY_ERROR",
          500,
        );
      }
      return await this.commitObject({
        organizationId: input.organizationId,
        bucket,
        key: canonical,
        staged,
        contentType: input.contentType ?? current.contentType,
        metadata: input.metadata ?? {},
        createdById: input.createdById ?? null,
        requestId: input.requestId,
        reuseGeneration: current.generation,
      });
    } finally {
      await rm(staged.filePath, { force: true }).catch(() => undefined);
    }
  }

  async deleteObject(
    organizationId: string,
    bucketId: string,
    key: string,
  ): Promise<void> {
    const canonical = canonicalizeObjectKey(key);
    await this.requireBucket(organizationId, bucketId);
    const current = await this.requireLatestObject(organizationId, bucketId, canonical);
    await this.tombstoneNativeObject(
      organizationId,
      bucketId,
      canonical,
      current.generation,
      current.nativeObjectId,
    );
    await this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`storage-org:${organizationId}`}))`;
      await tx.storageObject.updateMany({
        where: { organizationId, bucketId, key: canonical, deletedAt: null },
        data: { deletedAt: new Date(), isLatest: false },
      });
      await this.reconcileUsage(tx, organizationId);
      // Phase 6 Step 6: tombstone replication tasks (DELETE) per node.
      // Tombstone metadata uses generation+1 (see tombstoneNativeObject).
      await enqueueReplicationTasks(tx, {
        organizationId,
        bucketId,
        objectId: current.id,
        nativeObjectId: current.nativeObjectId,
        operation: "DELETE",
        generation: current.generation + 1,
        fencingToken: current.generation + 1,
        bodySha256: current.sha256,
        bodyLength: current.sizeBytes,
      });
    });
    this.recordTransfer({
      organizationId,
      bucketId,
      operation: "DELETE",
      bytes: Number(current.sizeBytes),
    });
  }

  async rollbackObject(
    organizationId: string,
    bucketId: string,
    key: string,
    generation: number,
  ): Promise<ObjectView> {
    const canonical = canonicalizeObjectKey(key);
    await this.requireBucket(organizationId, bucketId);
    const target = await this.prisma.storageObject.findFirst({
      where: {
        organizationId,
        bucketId,
        key: canonical,
        generation,
        deletedAt: null,
      },
    });
    if (!target) {
      throw new CustomerStorageError("Version was not found", "VERSION_NOT_FOUND", 404);
    }
    // Verify the target body is intact before making it current.
    try {
      await this.store.verify(organizationId, bucketId, target.nativeObjectId);
    } catch (error) {
      throw mapStoreError(error);
    }
    const updated = await this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`storage-org:${organizationId}`}))`;
      await tx.storageObject.updateMany({
        where: { organizationId, bucketId, key: canonical, deletedAt: null },
        data: { isLatest: false },
      });
      return tx.storageObject.update({
        where: { id: target.id },
        data: { isLatest: true },
      });
    });
    return toObjectView(updated);
  }

  // -------------------------------------------------------------- multipart

  async initiateMultipart(input: {
    organizationId: string;
    bucketId: string;
    key: string;
    contentType?: string | undefined;
    metadata?: Record<string, string> | undefined;
    createdById?: string | null | undefined;
  }): Promise<{ uploadId: string; key: string }> {
    const canonical = canonicalizeObjectKey(input.key);
    await this.requireBucket(input.organizationId, input.bucketId);
    const uploadId = randomUUID();
    await this.prisma.storageMultipartUpload.create({
      data: {
        organizationId: input.organizationId,
        bucketId: input.bucketId,
        key: canonical,
        nativeUploadId: uploadId,
        status: "INITIATED",
        contentType: input.contentType ?? "application/octet-stream",
        metadataJson: (input.metadata ?? {}) as Prisma.InputJsonObject,
        createdById: input.createdById ?? null,
      },
    });
    return { uploadId, key: canonical };
  }

  async uploadPart(input: {
    organizationId: string;
    bucketId: string;
    uploadId: string;
    partNumber: number;
    body: Readable;
  }): Promise<{ partNumber: number; etag: string; sizeBytes: number }> {
    const upload = await this.requireMultipart(
      input.organizationId,
      input.bucketId,
      input.uploadId,
    );
    if (
      !Number.isInteger(input.partNumber) ||
      input.partNumber < 1 ||
      input.partNumber > this.options.maximumMultipartParts
    ) {
      throw new CustomerStorageError("Part number is out of range", "MULTIPART_INVALID", 400);
    }
    const staged = await this.stageBody(input.body, this.options.maximumObjectBytes);
    try {
      const metadata = this.buildNativeMetadata({
        organizationId: input.organizationId,
        bucketId: input.bucketId,
        entryHash: multipartEntryHash(upload.nativeUploadId, input.partNumber),
        generation: input.partNumber,
        fencingToken: input.partNumber,
        sizeBytes: staged.sizeBytes,
        sha256: staged.sha256,
        requestTarget: `/multipart/${upload.nativeUploadId}/parts/${input.partNumber}`,
      });
      try {
        await this.store.putStream(metadata, createReadStream(staged.filePath));
      } catch (error) {
        throw mapStoreError(error);
      }
      // Prompt 08: replicate the committed part like any other native
      // object. The part's nativeObjectId/generation/fencing are the
      // source identity; executors verify before accepting.
      if (this.options.multipartReplicationEnabled !== false) {
        await this.prisma.$transaction(async (tx) => {
          await enqueueReplicationTasks(tx, {
            organizationId: input.organizationId,
            bucketId: input.bucketId,
            objectId: upload.id,
            nativeObjectId: metadata.objectId,
            operation: "PUT",
            generation: input.partNumber,
            fencingToken: input.partNumber,
            bodySha256: staged.sha256,
            bodyLength: BigInt(staged.sizeBytes),
          });
        });
      }
      return {
        partNumber: input.partNumber,
        etag: `"${staged.sha256}"`,
        sizeBytes: staged.sizeBytes,
      };
    } finally {
      await rm(staged.filePath, { force: true }).catch(() => undefined);
    }
  }

  async listParts(
    organizationId: string,
    bucketId: string,
    uploadId: string,
  ): Promise<Array<{ partNumber: number; etag: string; sizeBytes: number }>> {
    const upload = await this.requireMultipart(organizationId, bucketId, uploadId);
    const parts: Array<{ partNumber: number; etag: string; sizeBytes: number }> = [];
    for (let partNumber = 1; partNumber <= this.options.maximumMultipartParts; partNumber += 1) {
      const nativeObjectId = multipartNativeObjectId(
        organizationId,
        bucketId,
        upload.nativeUploadId,
        partNumber,
      );
      const metadata = await this.store
        .currentMetadata(organizationId, bucketId, nativeObjectId)
        .catch(() => null);
      if (metadata && metadata.state === "STORED") {
        parts.push({
          partNumber,
          etag: `"${metadata.bodySha256}"`,
          sizeBytes: metadata.bodyLength,
        });
      }
    }
    return parts;
  }

  async completeMultipart(input: {
    organizationId: string;
    bucketId: string;
    uploadId: string;
    parts: ReadonlyArray<{ partNumber: number; etag: string }>;
    createdById?: string | null | undefined;
    requestId: string;
  }): Promise<ObjectView> {
    const upload = await this.requireMultipart(
      input.organizationId,
      input.bucketId,
      input.uploadId,
    );
    if (input.parts.length === 0) {
      throw new CustomerStorageError("At least one part is required", "MULTIPART_INVALID", 400);
    }
    const sorted = [...input.parts].sort((a, b) => a.partNumber - b.partNumber);
    for (let index = 1; index < sorted.length; index += 1) {
      if (sorted[index]!.partNumber <= sorted[index - 1]!.partNumber) {
        throw new CustomerStorageError("Part numbers must be unique and ascending", "MULTIPART_INVALID", 400);
      }
    }
    const bucket = await this.requireBucket(input.organizationId, input.bucketId);
    // Assemble parts into a staged file, verifying each part's etag.
    const stagedPath = join(this.stagingDirectory, `assemble-${randomUUID()}.tmp`);
    const digest = createHash("sha256");
    let totalBytes = 0;
    try {
      const output = createWriteStream(stagedPath, { flags: "wx", mode: 0o600 });
      for (const part of sorted) {
        const nativeObjectId = multipartNativeObjectId(
          input.organizationId,
          input.bucketId,
          upload.nativeUploadId,
          part.partNumber,
        );
        const opened = await this.store
          .openVerifiedBody(input.organizationId, input.bucketId, nativeObjectId)
          .catch((error: unknown) => {
            throw mapStoreError(error);
          });
        const expectedEtag = part.etag.replace(/^"|"$/gu, "");
        if (opened.metadata.bodySha256 !== expectedEtag) {
          throw new CustomerStorageError("Part etag does not match stored part", "MULTIPART_INVALID", 400);
        }
        for await (const chunk of opened.body as AsyncIterable<Buffer>) {
          totalBytes += chunk.length;
          if (totalBytes > this.options.maximumObjectBytes) {
            throw new CustomerStorageError("Assembled object exceeds the maximum size", "OBJECT_TOO_LARGE", 413);
          }
          digest.update(chunk);
          if (!output.write(chunk)) {
            await new Promise<void>((resolveWrite) => output.once("drain", resolveWrite));
          }
        }
      }
      await new Promise<void>((resolveWrite, rejectWrite) => {
        output.end(() => resolveWrite());
        output.once("error", rejectWrite);
      });
    } catch (error) {
      await rm(stagedPath, { force: true }).catch(() => undefined);
      throw mapStoreError(error);
    }
    const staged: StagedBody = {
      filePath: stagedPath,
      sizeBytes: totalBytes,
      sha256: digest.digest("hex"),
    };
    try {
      const metadata =
        upload.metadataJson !== null &&
        typeof upload.metadataJson === "object" &&
        !Array.isArray(upload.metadataJson)
          ? (upload.metadataJson as Record<string, unknown>)
          : {};
      const stringMetadata: Record<string, string> = {};
      for (const [name, value] of Object.entries(metadata)) {
        if (typeof value === "string") stringMetadata[name] = value;
      }
      const view = await this.commitObject({
        organizationId: input.organizationId,
        bucket,
        key: upload.key,
        staged,
        contentType: upload.contentType,
        metadata: stringMetadata,
        createdById: input.createdById ?? null,
        requestId: input.requestId,
      });
      await this.prisma.storageMultipartUpload.update({
        where: { id: upload.id },
        data: { status: "COMPLETED", completedAt: new Date() },
      });
      await this.enqueuePartDeleteTasks(input.organizationId, input.bucketId, upload);
      await this.cleanupMultipartParts(input.organizationId, input.bucketId, upload.nativeUploadId);
      this.recordTransfer({
        organizationId: input.organizationId,
        bucketId: input.bucketId,
        operation: "MULTIPART",
        bytes: totalBytes,
      });
      return view;
    } finally {
      await rm(staged.filePath, { force: true }).catch(() => undefined);
    }
  }

  async abortMultipart(
    organizationId: string,
    bucketId: string,
    uploadId: string,
  ): Promise<void> {
    const upload = await this.requireMultipart(organizationId, bucketId, uploadId);
    await this.prisma.storageMultipartUpload.update({
      where: { id: upload.id },
      data: { status: "ABORTED" },
    });
    await this.enqueuePartDeleteTasks(organizationId, bucketId, upload);
    await this.cleanupMultipartParts(organizationId, bucketId, upload.nativeUploadId);
  }

  /**
   * Prompt 08: tombstone replicated parts on abort/complete by
   * enqueueing DELETE tasks (generation+1 fencing mirrors the source
   * tombstone, so stale part PUTs lose deterministically).
   */
  private async enqueuePartDeleteTasks(
    organizationId: string,
    bucketId: string,
    upload: { id: string; nativeUploadId: string },
  ): Promise<void> {
    if (this.options.multipartReplicationEnabled === false) return;
    for (let partNumber = 1; partNumber <= this.options.maximumMultipartParts; partNumber += 1) {
      const nativeObjectId = multipartNativeObjectId(
        organizationId,
        bucketId,
        upload.nativeUploadId,
        partNumber,
      );
      const metadata = await this.store
        .currentMetadata(organizationId, bucketId, nativeObjectId)
        .catch(() => null);
      if (!metadata || metadata.state !== "STORED") continue;
      await this.prisma.$transaction(async (tx) => {
        await enqueueReplicationTasks(tx, {
          organizationId,
          bucketId,
          objectId: upload.id,
          nativeObjectId,
          operation: "DELETE",
          generation: metadata.generation + 1,
          fencingToken: metadata.fencingToken + 1,
          bodySha256: emptySha256,
          bodyLength: 0n,
        });
      });
    }
  }

  async listMultipartUploads(
    organizationId: string,
    bucketId: string,
  ): Promise<Array<{ uploadId: string; key: string; status: string; createdAt: Date }>> {
    await this.requireBucket(organizationId, bucketId);
    const rows = await this.prisma.storageMultipartUpload.findMany({
      where: { organizationId, bucketId, status: "INITIATED" },
      orderBy: { createdAt: "asc" },
      take: 100,
    });
    return rows.map((row) => ({
      uploadId: row.nativeUploadId,
      key: row.key,
      status: row.status,
      createdAt: row.createdAt,
    }));
  }

  // ------------------------------------------------------------ signed URLs

  async createSignedUrl(input: {
    organizationId: string;
    bucketId: string;
    key: string;
    operation: "GET" | "PUT";
    ttlSeconds: number;
    createdById?: string | null | undefined;
  }): Promise<{ token: string; expiresAt: Date }> {
    const canonical = canonicalizeObjectKey(input.key);
    await this.requireBucket(input.organizationId, input.bucketId);
    if (
      !Number.isInteger(input.ttlSeconds) ||
      input.ttlSeconds < 1 ||
      input.ttlSeconds > this.options.signedUrlMaximumTtlSeconds
    ) {
      throw new CustomerStorageError("Signed URL TTL is out of range", "SIGNED_URL_INVALID", 400);
    }
    const token = randomBytes(32).toString("base64url");
    const expiresAt = new Date(Date.now() + input.ttlSeconds * 1000);
    await this.prisma.storageSignedUrl.create({
      data: {
        organizationId: input.organizationId,
        bucketId: input.bucketId,
        objectKey: canonical,
        tokenHash: sha256OfToken(token),
        operation: input.operation,
        expiresAt,
        createdById: input.createdById ?? null,
      },
    });
    return { token, expiresAt };
  }

  async revokeSignedUrl(
    organizationId: string,
    bucketId: string,
    signedUrlId: string,
  ): Promise<void> {
    const updated = await this.prisma.storageSignedUrl.updateMany({
      where: {
        id: signedUrlId,
        organizationId,
        bucketId,
        revokedAt: null,
      },
      data: { revokedAt: new Date() },
    });
    if (updated.count !== 1) {
      throw new CustomerStorageError("Signed URL was not found", "SIGNED_URL_INVALID", 404);
    }
  }

  async listSignedUrls(
    organizationId: string,
    bucketId: string,
  ): Promise<Array<{
    id: string;
    objectKey: string;
    operation: string;
    expiresAt: Date;
    revokedAt: Date | null;
    createdAt: Date;
  }>> {
    await this.requireBucket(organizationId, bucketId);
    const rows = await this.prisma.storageSignedUrl.findMany({
      where: { organizationId, bucketId },
      orderBy: { createdAt: "desc" },
      take: 100,
    });
    return rows.map((row) => ({
      id: row.id,
      objectKey: row.objectKey,
      operation: row.operation,
      expiresAt: row.expiresAt,
      revokedAt: row.revokedAt,
      createdAt: row.createdAt,
    }));
  }

  /**
   * Resolves a signed-URL token to its target. Only the SHA-256 hash of the
   * token is stored; the raw token is never persisted or logged.
   */
  async resolveSignedUrl(token: string, operation: "GET" | "PUT"): Promise<{
    organizationId: string;
    bucketId: string;
    key: string;
  }> {
    if (typeof token !== "string" || token.length < 16 || token.length > 256) {
      throw new CustomerStorageError("Signed URL is invalid", "SIGNED_URL_INVALID", 401);
    }
    const row = await this.prisma.storageSignedUrl.findUnique({
      where: { tokenHash: sha256OfToken(token) },
    });
    if (!row || row.revokedAt !== null || row.operation !== operation) {
      throw new CustomerStorageError("Signed URL is invalid", "SIGNED_URL_INVALID", 401);
    }
    if (row.expiresAt.getTime() <= Date.now()) {
      throw new CustomerStorageError("Signed URL has expired", "SIGNED_URL_EXPIRED", 401);
    }
    return {
      organizationId: row.organizationId,
      bucketId: row.bucketId,
      key: row.objectKey,
    };
  }

  // ------------------------------------------------------------------ usage

  async getUsage(organizationId: string): Promise<UsageView> {
    const counter = await this.prisma.storageUsageCounter.findUnique({
      where: { organizationId },
    });
    const buckets = await this.prisma.storageBucket.findMany({
      where: { organizationId, deletedAt: null },
      select: { id: true, name: true, quotaBytes: true },
      orderBy: { name: "asc" },
    });
    const perBucket: Array<UsageView["buckets"][number]> = [];
    for (const bucket of buckets) {
      const aggregate = await this.prisma.storageObject.aggregate({
        where: { organizationId, bucketId: bucket.id, deletedAt: null },
        _count: { _all: true },
        _sum: { sizeBytes: true },
      });
      perBucket.push({
        bucketId: bucket.id,
        name: bucket.name,
        objectCount: aggregate._count._all,
        totalBytes: (aggregate._sum.sizeBytes ?? 0n).toString(),
        quotaBytes: bucket.quotaBytes.toString(),
      });
    }
    return {
      bucketCount: counter?.bucketCount ?? buckets.length,
      objectCount: (counter?.objectCount ?? 0n).toString(),
      totalBytes: (counter?.totalBytes ?? 0n).toString(),
      buckets: perBucket,
    };
  }

  /**
   * Recomputes the usage counter from persisted object rows. Idempotent;
   * safe to run after any interrupted operation.
   */
  async reconcileUsageForOrganization(organizationId: string): Promise<UsageView> {
    await this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`storage-org:${organizationId}`}))`;
      await this.reconcileUsage(tx, organizationId);
    });
    return this.getUsage(organizationId);
  }

  // -------------------------------------------------------------- internals

  private async requireBucket(
    organizationId: string,
    bucketId: string,
  ): Promise<BucketRow> {
    const bucket = await this.prisma.storageBucket.findFirst({
      where: { id: bucketId, organizationId, deletedAt: null },
    });
    if (!bucket) {
      throw new CustomerStorageError("Bucket was not found", "BUCKET_NOT_FOUND", 404);
    }
    return bucket;
  }

  private async requireLatestObject(
    organizationId: string,
    bucketId: string,
    key: string,
  ): Promise<ObjectRow> {
    await this.requireBucket(organizationId, bucketId);
    const row = await this.prisma.storageObject.findFirst({
      where: {
        organizationId,
        bucketId,
        key,
        deletedAt: null,
        isLatest: true,
      },
    });
    if (!row) {
      throw new CustomerStorageError("Object was not found", "OBJECT_NOT_FOUND", 404);
    }
    return row;
  }

  private async requireMultipart(
    organizationId: string,
    bucketId: string,
    uploadId: string,
  ): Promise<Prisma.StorageMultipartUploadGetPayload<object>> {
    await this.requireBucket(organizationId, bucketId);
    const row = await this.prisma.storageMultipartUpload.findFirst({
      where: {
        organizationId,
        bucketId,
        nativeUploadId: uploadId,
        status: "INITIATED",
      },
    });
    if (!row) {
      throw new CustomerStorageError("Multipart upload was not found", "MULTIPART_NOT_FOUND", 404);
    }
    return row;
  }

  private async ensureUsageCounter(
    tx: Prisma.TransactionClient,
    organizationId: string,
  ): Promise<void> {
    await tx.storageUsageCounter.upsert({
      where: { organizationId },
      create: { organizationId },
      update: {},
    });
  }

  private async reconcileUsage(
    tx: Prisma.TransactionClient,
    organizationId: string,
  ): Promise<void> {
    await this.ensureUsageCounter(tx, organizationId);
    const aggregate = await tx.storageObject.aggregate({
      where: { organizationId, deletedAt: null },
      _count: { _all: true },
      _sum: { sizeBytes: true },
    });
    const bucketCount = await tx.storageBucket.count({
      where: { organizationId, deletedAt: null },
    });
    await tx.storageUsageCounter.update({
      where: { organizationId },
      data: {
        bucketCount,
        objectCount: BigInt(aggregate._count._all),
        totalBytes: aggregate._sum.sizeBytes ?? 0n,
      },
    });
  }

  private async stageBody(body: Readable, maximumBytes: number): Promise<StagedBody> {
    const filePath = join(this.stagingDirectory, `stage-${randomUUID()}.tmp`);
    const digest = createHash("sha256");
    let sizeBytes = 0;
    const meter = new Transform({
      transform(chunk: Buffer, _encoding, callback) {
        sizeBytes += chunk.length;
        if (sizeBytes > maximumBytes) {
          callback(
            new CustomerStorageError(
              "Object exceeds the maximum size",
              "OBJECT_TOO_LARGE",
              413,
            ),
          );
          return;
        }
        digest.update(chunk);
        callback(null, chunk);
      },
    });
    const output = createWriteStream(filePath, { flags: "wx", mode: 0o600 });
    try {
      await pipeline(body, meter, output);
    } catch (error) {
      await rm(filePath, { force: true }).catch(() => undefined);
      throw mapStoreError(error);
    }
    return { filePath, sizeBytes, sha256: digest.digest("hex") };
  }

  private buildNativeMetadata(input: {
    organizationId: string;
    bucketId: string;
    entryHash: string;
    generation: number;
    fencingToken: number;
    sizeBytes: number;
    sha256: string;
    requestTarget: string;
  }): ObjectMetadata {
    return {
      version: 1,
      objectId: objectIdFor(input.organizationId, input.bucketId, input.entryHash),
      organizationId: input.organizationId,
      applicationId: input.bucketId,
      entryHash: input.entryHash,
      hostname: "storage.novaedge.internal",
      requestTarget: input.requestTarget,
      bodySha256: input.sha256,
      bodyLength: input.sizeBytes,
      generation: input.generation,
      fencingToken: input.fencingToken,
      expiresAt: farFutureExpiryMs,
      state: "STORED",
    };
  }

  private async commitObject(input: {
    organizationId: string;
    bucket: BucketRow;
    key: string;
    staged: StagedBody;
    contentType: string;
    metadata: Record<string, string>;
    createdById: string | null;
    requestId: string;
    /** When set, reuse this generation (metadata-only update of same body). */
    reuseGeneration?: number;
  }): Promise<ObjectView> {
    const { organizationId, bucket, key, staged } = input;
    const etag = `"${staged.sha256}"`;
    // The whole commit — quota check, native write, row insert — runs
    // under one per-organization advisory lock held by a single
    // transaction. Concurrent uploads for the same organization serialize
    // here, so the quota aggregate each transaction reads already includes
    // every previously committed upload. The native write copies from the
    // already-staged local file, so the lock is held only briefly.
    const row = await this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`storage-org:${organizationId}`}))`;
      const currentBucket = await tx.storageBucket.findFirst({
        where: { id: bucket.id, organizationId, deletedAt: null },
      });
      if (!currentBucket) {
        throw new CustomerStorageError("Bucket was not found", "BUCKET_NOT_FOUND", 404);
      }
      // Generations are monotonic per key across deletes and overwrites so
      // the native store's stale guard never rejects a legitimate write.
      const latest = await tx.storageObject.findFirst({
        where: { organizationId, bucketId: bucket.id, key },
        orderBy: { generation: "desc" },
        select: { generation: true, sizeBytes: true, deletedAt: true },
      });
      const generation = input.reuseGeneration ?? (latest?.generation ?? 0) + 1;
      const isMetadataOnly = input.reuseGeneration !== undefined;
      const replacedBytes =
        !currentBucket.versioningEnabled && latest && latest.deletedAt === null
          ? latest.sizeBytes
          : 0n;
      // Quota counts every retained generation (versioned history is real
      // stored bytes), not only the latest row per key.
      const aggregate = await tx.storageObject.aggregate({
        where: { organizationId, bucketId: bucket.id, deletedAt: null },
        _sum: { sizeBytes: true },
      });
      const currentBytes = aggregate._sum.sizeBytes ?? 0n;
      const projected =
        currentBytes -
        replacedBytes +
        (isMetadataOnly ? 0n : BigInt(staged.sizeBytes));
      if (projected > currentBucket.quotaBytes) {
        throw new CustomerStorageError("Bucket quota exceeded", "QUOTA_EXCEEDED", 413);
      }

      const entryHash = entryHashFor(bucket.id, key, generation);
      const nativeObjectId = objectIdFor(organizationId, bucket.id, entryHash);
      const metadata = this.buildNativeMetadata({
        organizationId,
        bucketId: bucket.id,
        entryHash,
        generation,
        fencingToken: generation,
        sizeBytes: staged.sizeBytes,
        sha256: staged.sha256,
        requestTarget: `/objects/${encodeURIComponent(key)}`,
      });
      try {
        await this.store.putStream(metadata, createReadStream(staged.filePath));
      } catch (error) {
        throw mapStoreError(error);
      }

      if (isMetadataOnly) {
        const updated = await tx.storageObject.updateMany({
          where: {
            organizationId,
            bucketId: bucket.id,
            key,
            generation,
            deletedAt: null,
          },
          data: {
            contentType: input.contentType.slice(0, 255),
            metadataJson: input.metadata as Prisma.InputJsonObject,
          },
        });
        if (updated.count !== 1) {
          throw new CustomerStorageError("Object was not found", "OBJECT_NOT_FOUND", 404);
        }
        const current = await tx.storageObject.findFirst({
          where: {
            organizationId,
            bucketId: bucket.id,
            key,
            generation,
            deletedAt: null,
          },
        });
        if (!current) {
          throw new CustomerStorageError("Object was not found", "OBJECT_NOT_FOUND", 404);
        }
        return current;
      }
      if (!currentBucket.versioningEnabled) {
        await tx.storageObject.updateMany({
          where: { organizationId, bucketId: bucket.id, key, deletedAt: null },
          data: { deletedAt: new Date(), isLatest: false },
        });
      } else {
        await tx.storageObject.updateMany({
          where: { organizationId, bucketId: bucket.id, key, deletedAt: null, isLatest: true },
          data: { isLatest: false },
        });
      }
      const created = await tx.storageObject.create({
        data: {
          organizationId,
          bucketId: bucket.id,
          key,
          nativeObjectId,
          generation,
          fencingToken: generation,
          sizeBytes: BigInt(staged.sizeBytes),
          sha256: staged.sha256,
          contentType: input.contentType.slice(0, 255),
          etag,
          metadataJson: input.metadata as Prisma.InputJsonObject,
          isLatest: true,
          createdById: input.createdById,
        },
      });
      await this.reconcileUsage(tx, organizationId);
      // Phase 6 Step 6: durable replication tasks in the same transaction.
      // No-op when no storage nodes are registered.
      await enqueueReplicationTasks(tx, {
        organizationId,
        bucketId: bucket.id,
        objectId: created.id,
        nativeObjectId: created.nativeObjectId,
        operation: "PUT",
        generation: created.generation,
        fencingToken: created.fencingToken,
        bodySha256: created.sha256,
        bodyLength: created.sizeBytes,
      });
      await tx.billingUsageEvent.upsert({
        where: {
          organizationId_eventKey: {
            organizationId,
            eventKey: `storage-object:${created.id}`,
          },
        },
        create: {
          organizationId,
          meter: "STORAGE",
          eventKey: `storage-object:${created.id}`,
          quantity: staged.sizeBytes,
          unit: "bytes",
          occurredAt: new Date(),
          sourceSystem: "customer-storage",
          sourceReference: created.id,
        },
        update: {},
      });
      return created;
    });
    return toObjectView(row);
  }

  private async tombstoneNativeObject(
    organizationId: string,
    bucketId: string,
    key: string,
    generation: number,
    nativeObjectId: string,
  ): Promise<void> {
    const metadata: ObjectMetadata = {
      version: 1,
      objectId: nativeObjectId,
      organizationId,
      applicationId: bucketId,
      entryHash: entryHashFor(bucketId, key, generation),
      hostname: "storage.novaedge.internal",
      requestTarget: `/objects/${encodeURIComponent(key)}`,
      bodySha256: emptySha256,
      bodyLength: 0,
      generation: generation + 1,
      fencingToken: generation + 1,
      expiresAt: farFutureExpiryMs,
      state: "DELETED",
    };
    try {
      await this.store.tombstone(metadata);
    } catch (error) {
      throw mapStoreError(error);
    }
  }

  private async cleanupMultipartParts(
    organizationId: string,
    bucketId: string,
    uploadId: string,
  ): Promise<void> {
    for (let partNumber = 1; partNumber <= this.options.maximumMultipartParts; partNumber += 1) {
      const nativeObjectId = multipartNativeObjectId(
        organizationId,
        bucketId,
        uploadId,
        partNumber,
      );
      const metadata = await this.store
        .currentMetadata(organizationId, bucketId, nativeObjectId)
        .catch(() => null);
      if (!metadata || metadata.state !== "STORED") continue;
      const tombstone: ObjectMetadata = {
        ...metadata,
        bodySha256: emptySha256,
        bodyLength: 0,
        generation: metadata.generation + 1,
        fencingToken: metadata.fencingToken + 1,
        state: "DELETED",
      };
      await this.store.tombstone(tombstone).catch(() => undefined);
    }
  }
}
