import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import {
  constants,
  createReadStream,
  createWriteStream,
} from "node:fs";
import {
  lstat,
  mkdir,
  open,
  readFile,
  rename,
  rm,
  readdir,
  stat,
} from "node:fs/promises";
import { join, resolve } from "node:path";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { z } from "zod";

const uuidPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const sha256Pattern = /^[a-f0-9]{64}$/u;
const maximumMetadataBytes = 16 * 1024;
const objectMetadataSchema = z.object({
  version: z.literal(1),
  objectId: z.string().regex(sha256Pattern),
  organizationId: z.string().regex(uuidPattern),
  applicationId: z.string().regex(uuidPattern),
  entryHash: z.string().regex(sha256Pattern),
  hostname: z.string().min(1).max(253),
  requestTarget: z.string().startsWith("/").max(2_048),
  bodySha256: z.string().regex(sha256Pattern),
  bodyLength: z.number().int().safe().min(0).max(64 * 1024 * 1024),
  generation: z.number().int().safe().min(0),
  fencingToken: z.number().int().safe().min(0),
  expiresAt: z.number().int().safe().positive(),
  state: z.enum(["STORED", "DELETED"]),
  deletedAt: z.number().int().safe().nonnegative().optional(),
}).strict();

export type ObjectMetadata = z.infer<typeof objectMetadataSchema>;

/**
 * Durable high-water mark for an object identity. Written on every metadata
 * publication and retained after tombstone garbage collection so that a
 * delayed stale PUT can never resurrect a collected deletion (the store
 * must never treat "no current.json" as "no history").
 */
export interface ObjectWatermark {
  readonly generation: number;
  readonly fencingToken: number;
  readonly state: "STORED" | "DELETED";
  readonly bodySha256: string;
  readonly bodyLength: number;
  readonly deletedAt: number | null;
  readonly updatedAt: number;
}

export interface NativeObjectStoreOptions {
  readonly directory: string;
  readonly maximumBytes: number;
  readonly maximumObjectBytes: number;
}

export interface StoredObject {
  readonly metadata: ObjectMetadata;
  readonly bodyPath: string | null;
}

export interface StreamWriteResult {
  readonly bytesWritten: number;
  readonly sha256: string;
}

export interface NativeStorageStatistics {
  readonly usedBytes: number;
  readonly objectCount: number;
  readonly corruptObjectCount: number;
}

export class ObjectStoreError extends Error {
  constructor(
    message: string,
    readonly code:
      | "INVALID_METADATA"
      | "NOT_FOUND"
      | "STALE_GENERATION"
      | "INTEGRITY_ERROR"
      | "OBJECT_TOO_LARGE"
      | "STORAGE_LIMIT",
  ) {
    super(message);
    this.name = "ObjectStoreError";
  }
}

export function objectIdFor(
  organizationId: string,
  applicationId: string,
  entryHash: string,
): string {
  return createHash("sha256")
    .update(organizationId)
    .update("\0")
    .update(applicationId)
    .update("\0")
    .update(entryHash)
    .digest("hex");
}

function isSameDigest(left: string, right: string): boolean {
  if (!sha256Pattern.test(left) || !sha256Pattern.test(right)) return false;
  return timingSafeEqual(Buffer.from(left, "hex"), Buffer.from(right, "hex"));
}

function validateMetadata(
  input: unknown,
  maximumObjectBytes: number,
): ObjectMetadata {
  const parsed = objectMetadataSchema.safeParse(input);
  if (!parsed.success) {
    throw new ObjectStoreError("Object metadata is invalid", "INVALID_METADATA");
  }
  const metadata = parsed.data;
  if (
    metadata.objectId !== objectIdFor(
      metadata.organizationId,
      metadata.applicationId,
      metadata.entryHash,
    ) ||
    metadata.bodyLength > maximumObjectBytes ||
    (metadata.state === "DELETED" &&
      (metadata.bodyLength !== 0 ||
        metadata.bodySha256 !== createHash("sha256").digest("hex"))) ||
    (metadata.state === "STORED" && metadata.deletedAt !== undefined)
  ) {
    throw new ObjectStoreError("Object metadata does not match its identity", "INVALID_METADATA");
  }
  return metadata;
}

export class NativeObjectStore {
  readonly directory: string;
  readonly maximumBytes: number;
  readonly maximumObjectBytes: number;
  private writeLock: Promise<void> = Promise.resolve();
  // Maintained under the write lock and recomputed from disk at startup;
  // avoids a full recursive walk on every PUT capacity check.
  private usedBytesCounter = 0;
  private usedBytesCounterReady = false;

  constructor(options: NativeObjectStoreOptions) {
    if (
      !options.directory.startsWith("/") ||
      !Number.isSafeInteger(options.maximumBytes) ||
      options.maximumBytes < 1_024 ||
      !Number.isSafeInteger(options.maximumObjectBytes) ||
      options.maximumObjectBytes < 1_024 ||
      options.maximumObjectBytes > options.maximumBytes
    ) {
      throw new Error("Native object store limits are invalid");
    }
    this.directory = resolve(options.directory);
    this.maximumBytes = options.maximumBytes;
    this.maximumObjectBytes = options.maximumObjectBytes;
  }

  async initialize(): Promise<void> {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    const root = await lstat(this.directory);
    if (
      root.isSymbolicLink() ||
      !root.isDirectory() ||
      (root.mode & 0o077) !== 0
    ) {
      throw new Error("Native object store directory must be a private directory");
    }
    for (const name of ["objects", "replication-jobs", "registrations", "acknowledgements", "tombstones", "gc-intent"]) {
      const path = join(this.directory, name);
      await mkdir(path, { recursive: true, mode: 0o700 });
      const info = await lstat(path);
      if (info.isSymbolicLink() || !info.isDirectory() || (info.mode & 0o077) !== 0) {
        throw new Error("Native object store subdirectories must be private directories");
      }
    }
    await this.removeInterruptedObjectWrites(join(this.directory, "objects"));
    this.usedBytesCounter = await this.walkStoredBytes();
    this.usedBytesCounterReady = true;
  }

  private async walkStoredBytes(): Promise<number> {
    let total = 0;
    const visit = async (directory: string): Promise<void> => {
      let entries;
      try {
        entries = await readdir(directory, { withFileTypes: true });
      } catch (error) {
        if (
          error !== null &&
          typeof error === "object" &&
          "code" in error &&
          error.code === "ENOENT"
        ) return;
        throw error;
      }
      for (const entry of entries) {
        if (entry.isSymbolicLink()) {
          throw new ObjectStoreError("Storage directory contains a symbolic link", "INTEGRITY_ERROR");
        }
        const path = join(directory, entry.name);
        if (entry.isDirectory()) await visit(path);
        else if (entry.isFile() && entry.name.endsWith(".blob")) {
          total += (await stat(path)).size;
        }
      }
    };
    await visit(join(this.directory, "objects"));
    return total;
  }

  async putStream(
    input: ObjectMetadata,
    source: Readable,
  ): Promise<ObjectMetadata> {
    const validated = validateMetadata(input, this.maximumObjectBytes);
    // The store, not the caller, owns the tombstone timestamp: expiresAt is
    // caller-supplied and unenforced for tombstones, and a caller-supplied
    // deletedAt must never be trusted for retention decisions (a forged
    // epoch deletedAt would waive the GC grace period).
    const metadata: ObjectMetadata = validated.state === "DELETED"
      ? { ...validated, deletedAt: Date.now() }
      : validated;
    return this.withWriteLock(async () => {
      const objectDirectory = this.objectDirectory(
        metadata.organizationId,
        metadata.applicationId,
        metadata.objectId,
      );
      await mkdir(objectDirectory, { recursive: true, mode: 0o700 });
      // Healing reads: a corrupt current/watermark must not freeze the
      // object forever. The stale guard still applies from whichever
      // record is readable (watermark alone suffices to fence stale
      // generations); a successful publish rewrites both records.
      const existing = await this.readMetadataFromDirectory(objectDirectory).catch(
        (error: unknown) => {
          if (error instanceof ObjectStoreError) return null;
          throw error;
        },
      );
      const watermark = await this.readWatermark(objectDirectory).catch(
        (error: unknown) => {
          if (error instanceof ObjectStoreError || error instanceof SyntaxError) return null;
          throw error;
        },
      );
      this.assertNotStale(
        this.staleGuard(existing, watermark),
        metadata,
      );
      if (metadata.state === "DELETED") {
        const previousSize = existing?.state === "STORED" ? existing.bodyLength : 0;
        await this.publishMetadata(objectDirectory, metadata);
        await this.deleteStoredBody(metadata);
        if (this.usedBytesCounterReady) {
          this.usedBytesCounter = Math.max(0, this.usedBytesCounter - previousSize);
        }
        return metadata;
      }

      const existingSize = existing?.state === "STORED" ? existing.bodyLength : 0;
      const usage = await this.totalStoredBytes();
      if (usage - existingSize + metadata.bodyLength > this.maximumBytes) {
        throw new ObjectStoreError("Native storage capacity exceeded", "STORAGE_LIMIT");
      }
      const tempPath = join(objectDirectory, `.upload-${randomUUID()}.tmp`);
      const bodyPath = this.bodyPath(objectDirectory, metadata);
      const result = await this.writeBodyStream(
        source,
        tempPath,
        this.maximumObjectBytes,
      );
      if (
        result.bytesWritten !== metadata.bodyLength ||
        !isSameDigest(result.sha256, metadata.bodySha256)
      ) {
        await rm(tempPath, { force: true });
        throw new ObjectStoreError("Transferred object failed length or SHA-256 verification", "INTEGRITY_ERROR");
      }
      try {
        const handle = await open(tempPath, constants.O_RDONLY | constants.O_NOFOLLOW);
        try {
          await handle.sync();
        } finally {
          await handle.close();
        }
        await rename(tempPath, bodyPath);
        await this.syncDirectory(objectDirectory);
        await this.publishMetadata(objectDirectory, metadata);
        if (this.usedBytesCounterReady) {
          this.usedBytesCounter += metadata.bodyLength - existingSize;
        }
        // Remove superseded generation bodies so overwrites do not leak
        // quota (an orphaned .blob is otherwise only reclaimed by a later
        // DELETE/GC of this same object).
        await this.deleteStoredBodiesExcept(objectDirectory, bodyPath);
      } catch (error) {
        await rm(tempPath, { force: true });
        throw error;
      }
      return metadata;
    });
  }

  async tombstone(metadata: ObjectMetadata): Promise<ObjectMetadata> {
    if (metadata.state !== "DELETED") {
      throw new ObjectStoreError("Delete requires a tombstone generation", "INVALID_METADATA");
    }
    return this.putStream(metadata, Readable.from([]));
  }

  async get(
    organizationId: string,
    applicationId: string,
    objectId: string,
  ): Promise<StoredObject> {
    const objectDirectory = this.objectDirectory(organizationId, applicationId, objectId);
    const metadata = await this.readMetadataFromDirectory(objectDirectory);
    if (
      !metadata ||
      metadata.state !== "STORED" ||
      metadata.organizationId !== organizationId ||
      metadata.applicationId !== applicationId ||
      metadata.objectId !== objectId
    ) {
      throw new ObjectStoreError("Object was not found", "NOT_FOUND");
    }
    if (metadata.expiresAt <= Date.now()) {
      throw new ObjectStoreError("Object has expired", "NOT_FOUND");
    }
    return { metadata, bodyPath: this.bodyPath(objectDirectory, metadata) };
  }

  async verify(
    organizationId: string,
    applicationId: string,
    objectId: string,
  ): Promise<ObjectMetadata> {
    const stored = await this.get(organizationId, applicationId, objectId);
    const bodyPath = stored.bodyPath;
    if (!bodyPath) throw new ObjectStoreError("Object body is missing", "NOT_FOUND");
    const fileInfo = await lstat(bodyPath);
    if (fileInfo.isSymbolicLink() || !fileInfo.isFile()) {
      throw new ObjectStoreError("Stored body is not a regular file", "INTEGRITY_ERROR");
    }
    const result = await this.hashFile(bodyPath, this.maximumObjectBytes);
    if (
      result.bytesWritten !== stored.metadata.bodyLength ||
      !isSameDigest(result.sha256, stored.metadata.bodySha256)
    ) {
      throw new ObjectStoreError("Stored body failed integrity validation", "INTEGRITY_ERROR");
    }
    return stored.metadata;
  }

  async openVerifiedBody(
    organizationId: string,
    applicationId: string,
    objectId: string,
  ): Promise<{ readonly metadata: ObjectMetadata; readonly body: Readable }> {
    const metadata = await this.verify(organizationId, applicationId, objectId);
    const bodyPath = this.bodyPath(
      this.objectDirectory(organizationId, applicationId, objectId),
      metadata,
    );
    return { metadata, body: createReadStream(bodyPath, { flags: "r" }) };
  }

  async currentMetadata(
    organizationId: string,
    applicationId: string,
    objectId: string,
  ): Promise<ObjectMetadata | null> {
    return this.readMetadataFromDirectory(
      this.objectDirectory(organizationId, applicationId, objectId),
    );
  }

  async writeBodyStream(
    source: Readable,
    filePath: string,
    maximumBytes = this.maximumObjectBytes,
  ): Promise<StreamWriteResult> {
    const digest = createHash("sha256");
    let bytesWritten = 0;
    const meter = new Transform({
      transform(chunk: Buffer, _encoding, callback) {
        bytesWritten += chunk.length;
        if (bytesWritten > maximumBytes) {
          callback(new ObjectStoreError("Object exceeds the configured size limit", "OBJECT_TOO_LARGE"));
          return;
        }
        digest.update(chunk);
        callback(null, chunk);
      },
    });
    const output = createWriteStream(filePath, {
      flags: "wx",
      mode: 0o600,
    });
    try {
      await pipeline(source, meter, output);
      return { bytesWritten, sha256: digest.digest("hex") };
    } catch (error) {
      await rm(filePath, { force: true });
      throw error;
    }
  }

  async readBodyStream(
    filePath: string,
    expectedLength: number,
    expectedSha256: string,
  ): Promise<Readable> {
    const result = await this.hashFile(filePath, this.maximumObjectBytes);
    if (
      result.bytesWritten !== expectedLength ||
      !isSameDigest(result.sha256, expectedSha256)
    ) {
      throw new ObjectStoreError("Stored body failed integrity validation", "INTEGRITY_ERROR");
    }
    return createReadStream(filePath, { flags: "r" });
  }

  private async deleteStoredBodiesExcept(
    objectDirectory: string,
    keepPath: string,
  ): Promise<void> {
    const files = await readdir(objectDirectory, { withFileTypes: true }).catch(() => []);
    for (const file of files) {
      if (!file.isFile() || !file.name.endsWith(".blob")) continue;
      const candidate = join(objectDirectory, file.name);
      if (candidate !== keepPath) await rm(candidate, { force: true });
    }
  }

  async deleteStoredBody(metadata: ObjectMetadata): Promise<void> {
    if (metadata.state !== "DELETED") return;
    const objectDirectory = this.objectDirectory(
      metadata.organizationId,
      metadata.applicationId,
      metadata.objectId,
    );
    const files = await readdir(objectDirectory, { withFileTypes: true }).catch(() => []);
    for (const file of files) {
      if (file.isFile() && file.name.endsWith(".blob")) {
        await rm(join(objectDirectory, file.name), { force: true });
      }
    }
  }

  async readMetadataFile(filePath: string): Promise<ObjectMetadata> {
    const info = await lstat(filePath);
    if (info.isSymbolicLink() || !info.isFile() || info.size > maximumMetadataBytes) {
      throw new ObjectStoreError("Stored object metadata is invalid", "INVALID_METADATA");
    }
    let decoded: unknown;
    try {
      decoded = JSON.parse(await readFile(filePath, "utf8")) as unknown;
    } catch {
      throw new ObjectStoreError("Stored object metadata cannot be decoded", "INVALID_METADATA");
    }
    return validateMetadata(decoded, this.maximumObjectBytes);
  }

  objectDirectory(organizationId: string, applicationId: string, objectId: string): string {
    if (
      !uuidPattern.test(organizationId) ||
      !uuidPattern.test(applicationId) ||
      !sha256Pattern.test(objectId)
    ) {
      throw new ObjectStoreError("Object path identity is invalid", "INVALID_METADATA");
    }
    return join(this.directory, "objects", organizationId, applicationId, objectId);
  }

  bodyPath(objectDirectory: string, metadata: ObjectMetadata): string {
    return join(
      objectDirectory,
      `${metadata.generation}-${metadata.fencingToken}-${metadata.bodySha256}.blob`,
    );
  }

  async close(): Promise<void> {}

  async statistics(): Promise<NativeStorageStatistics> {
    let usedBytes = 0;
    let objectCount = 0;
    let corruptObjectCount = 0;
    const root = join(this.directory, "objects");
    const visit = async (directory: string): Promise<void> => {
      let entries;
      try {
        entries = await readdir(directory, { withFileTypes: true });
      } catch (error) {
        if (
          error !== null &&
          typeof error === "object" &&
          "code" in error &&
          error.code === "ENOENT"
        ) return;
        throw error;
      }
      for (const entry of entries) {
        if (entry.isSymbolicLink()) {
          throw new ObjectStoreError(
            "Storage directory contains a symbolic link",
            "INTEGRITY_ERROR",
          );
        }
        const path = join(directory, entry.name);
        if (entry.isDirectory()) {
          await visit(path);
          continue;
        }
        if (!entry.isFile()) continue;
        if (entry.name === "current.json") {
          try {
            const metadata = await this.readMetadataFile(path);
            if (metadata.state === "STORED" && metadata.expiresAt > Date.now()) {
              objectCount += 1;
            }
          } catch {
            // One corrupt record must not take down metrics for every
            // other object; it is reported via corruptObjectCount.
            corruptObjectCount += 1;
          }
        } else if (entry.name.endsWith(".blob")) {
          usedBytes += (await stat(path)).size;
        }
      }
    };
    await visit(root);
    return {
      usedBytes: this.usedBytesCounterReady ? this.usedBytesCounter : usedBytes,
      objectCount,
      corruptObjectCount,
    };
  }

  private async withWriteLock<T>(callback: () => Promise<T>): Promise<T> {
    const previous = this.writeLock;
    let release!: () => void;
    this.writeLock = new Promise<void>((resolveLock) => {
      release = resolveLock;
    });
    await previous;
    try {
      return await callback();
    } finally {
      release();
    }
  }

  private staleGuard(
    current: ObjectMetadata | null,
    watermark: ObjectWatermark | null,
  ): Pick<ObjectMetadata, "generation" | "fencingToken" | "state" | "bodySha256" | "bodyLength"> | null {
    if (!current && !watermark) return null;
    if (!watermark) return current;
    if (!current) return watermark;
    const watermarkIsNewer =
      watermark.generation > current.generation ||
      (watermark.generation === current.generation &&
        watermark.fencingToken > current.fencingToken);
    return watermarkIsNewer ? watermark : current;
  }

  private assertNotStale(
    current: Pick<ObjectMetadata, "generation" | "fencingToken" | "state" | "bodySha256" | "bodyLength"> | null,
    incoming: ObjectMetadata,
  ): void {
    if (!current) return;
    const newer =
      incoming.generation > current.generation ||
      (incoming.generation === current.generation &&
        incoming.fencingToken > current.fencingToken);
    const sameVersion =
      incoming.generation === current.generation &&
      incoming.fencingToken === current.fencingToken;
    if (!newer && !sameVersion) {
      throw new ObjectStoreError("Stale object generation was rejected", "STALE_GENERATION");
    }
    if (
      sameVersion &&
      (incoming.state !== current.state ||
        incoming.bodySha256 !== current.bodySha256 ||
        incoming.bodyLength !== current.bodyLength)
    ) {
      throw new ObjectStoreError("Object version conflicts with the stored generation", "STALE_GENERATION");
    }
  }

  private async readMetadataFromDirectory(
    objectDirectory: string,
  ): Promise<ObjectMetadata | null> {
    try {
      return await this.readMetadataFile(join(objectDirectory, "current.json"));
    } catch (error) {
      if (
        error !== null &&
        typeof error === "object" &&
        "code" in error &&
        error.code === "ENOENT"
      ) {
        return null;
      }
      throw error;
    }
  }

  private async publishMetadata(
    objectDirectory: string,
    metadata: ObjectMetadata,
  ): Promise<void> {
    // Watermark first: if the process dies between the two publications the
    // durable high-water mark already covers the new generation, and the
    // stale guard prefers the newer of current/watermark.
    await this.atomicPublishFile(
      objectDirectory,
      "watermark.json",
      `.watermark-${randomUUID()}.tmp`,
      JSON.stringify(this.watermarkFor(metadata)),
    );
    await this.atomicPublishFile(
      objectDirectory,
      "current.json",
      `.metadata-${randomUUID()}.tmp`,
      JSON.stringify(metadata),
    );
  }

  private watermarkFor(metadata: ObjectMetadata): ObjectWatermark {
    return {
      generation: metadata.generation,
      fencingToken: metadata.fencingToken,
      state: metadata.state,
      bodySha256: metadata.bodySha256,
      bodyLength: metadata.bodyLength,
      deletedAt: metadata.deletedAt ?? null,
      updatedAt: Date.now(),
    };
  }

  async readWatermark(objectDirectory: string): Promise<ObjectWatermark | null> {
    try {
      const info = await lstat(join(objectDirectory, "watermark.json"));
      if (info.isSymbolicLink() || !info.isFile() || info.size > maximumMetadataBytes) {
        throw new ObjectStoreError("Stored object watermark is invalid", "INVALID_METADATA");
      }
      const parsed = z.object({
        generation: z.number().int().safe().min(0),
        fencingToken: z.number().int().safe().min(0),
        state: z.enum(["STORED", "DELETED"]),
        bodySha256: z.string().regex(sha256Pattern),
        bodyLength: z.number().int().safe().min(0),
        deletedAt: z.number().int().safe().nonnegative().nullable(),
        updatedAt: z.number().int().safe().positive(),
      }).strict().safeParse(
        JSON.parse(await readFile(join(objectDirectory, "watermark.json"), "utf8")) as unknown,
      );
      if (!parsed.success) {
        throw new ObjectStoreError("Stored object watermark is invalid", "INVALID_METADATA");
      }
      return parsed.data;
    } catch (error) {
      if (
        error !== null &&
        typeof error === "object" &&
        "code" in error &&
        error.code === "ENOENT"
      ) {
        return null;
      }
      throw error;
    }
  }

  /**
   * Physically removes a collected tombstone: current.json and any bodies
   * are deleted, but the watermark is retained so stale generations keep
   * being rejected. Returns false when no DELETED current record exists.
   * Callers must re-verify collection safety before invoking this.
   */
  async collectTombstone(
    organizationId: string,
    applicationId: string,
    objectId: string,
    expected?: { readonly generation: number; readonly fencingToken: number },
  ): Promise<boolean> {
    return this.withWriteLock(async () => {
      const objectDirectory = this.objectDirectory(organizationId, applicationId, objectId);
      const current = await this.readMetadataFromDirectory(objectDirectory);
      if (!current || current.state !== "DELETED") return false;
      // Generation-blind collection would let a newer DELETE that landed
      // after the caller's safety evaluation be removed before its
      // replication jobs run, stranding peers with a live copy.
      if (
        expected &&
        (current.generation !== expected.generation ||
          current.fencingToken !== expected.fencingToken)
      ) {
        return false;
      }
      // Tombstones written before watermarks existed have none on disk;
      // synthesize it from the current record before removing anything.
      const watermark = await this.readWatermark(objectDirectory);
      if (!watermark) {
        await this.atomicPublishFile(
          objectDirectory,
          "watermark.json",
          `.watermark-${randomUUID()}.tmp`,
          JSON.stringify(this.watermarkFor(current)),
        );
      }
      await rm(join(objectDirectory, "current.json"), { force: true });
      await this.deleteStoredBody(current);
      await this.syncDirectory(objectDirectory);
      return true;
    });
  }

  async listCurrentMetadata(): Promise<ObjectMetadata[]> {
    const results: ObjectMetadata[] = [];
    const root = join(this.directory, "objects");
    const visit = async (directory: string): Promise<void> => {
      let entries;
      try {
        entries = await readdir(directory, { withFileTypes: true });
      } catch (error) {
        if (
          error !== null &&
          typeof error === "object" &&
          "code" in error &&
          error.code === "ENOENT"
        ) return;
        throw error;
      }
      for (const entry of entries) {
        if (entry.isSymbolicLink()) {
          throw new ObjectStoreError(
            "Storage directory contains a symbolic link",
            "INTEGRITY_ERROR",
          );
        }
        const path = join(directory, entry.name);
        if (entry.isDirectory()) {
          await visit(path);
          continue;
        }
        if (entry.isFile() && entry.name === "current.json") {
          try {
            results.push(await this.readMetadataFile(path));
          } catch {
            // Skip corrupt records: one bad file must not abort the whole
            // listing (which would block GC and metrics for all objects).
            // The corrupt object itself is never collected — safe-side.
            continue;
          }
        }
      }
    };
    await visit(root);
    results.sort((a, b) => a.objectId.localeCompare(b.objectId));
    return results;
  }

  private async atomicPublishFile(
    directory: string,
    fileName: string,
    temporaryName: string,
    content: string,
  ): Promise<void> {
    const temporaryPath = join(directory, temporaryName);
    const handle = await open(
      temporaryPath,
      constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW,
      0o600,
    );
    try {
      await handle.writeFile(content);
      await handle.sync();
    } catch (error) {
      await handle.close().catch(() => undefined);
      await rm(temporaryPath, { force: true });
      throw error;
    }
    await handle.close();
    try {
      await rename(temporaryPath, join(directory, fileName));
      await this.syncDirectory(directory);
    } catch (error) {
      await rm(temporaryPath, { force: true });
      throw error;
    }
  }

  private async totalStoredBytes(): Promise<number> {
    if (this.usedBytesCounterReady) return this.usedBytesCounter;
    let total = 0;
    const root = join(this.directory, "objects");
    const visit = async (directory: string): Promise<void> => {
      let entries;
      try {
        entries = await readdir(directory, { withFileTypes: true });
      } catch (error) {
        if (
          error !== null &&
          typeof error === "object" &&
          "code" in error &&
          error.code === "ENOENT"
        ) return;
        throw error;
      }

      for (const entry of entries) {
        if (entry.isSymbolicLink()) {
          throw new ObjectStoreError("Storage directory contains a symbolic link", "INTEGRITY_ERROR");
        }
        const path = join(directory, entry.name);
        if (entry.isDirectory()) await visit(path);
        else if (entry.isFile() && entry.name.endsWith(".blob")) {
          total += (await stat(path)).size;
          if (total > this.maximumBytes) return;
        }
      }
    };
    await visit(root);
    return total;
  }

  private async removeInterruptedObjectWrites(directory: string): Promise<void> {
    let entries;
    try {
      entries = await readdir(directory, { withFileTypes: true });
    } catch (error) {
      if (
        error !== null &&
        typeof error === "object" &&
        "code" in error &&
        error.code === "ENOENT"
      ) return;
      throw error;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) {
        throw new ObjectStoreError(
          "Storage directory contains a symbolic link",
          "INTEGRITY_ERROR",
        );
      }
      const path = join(directory, entry.name);
      if (entry.isDirectory()) {
        await this.removeInterruptedObjectWrites(path);
      } else if (
        entry.isFile() &&
        /^\.(upload|metadata|watermark)-[0-9a-f-]{36}\.tmp$/u.test(entry.name)
      ) {
        await rm(path, { force: true });
      }
    }
    // Orphaned bodies: a crash after body rename but before metadata
    // publication (or a superseded generation) leaves .blob files that no
    // current record references. They consume quota forever unless swept.
    // Only the body named by a STORED current record is live.
    const names = entries.filter((entry) => entry.isFile() && entry.name.endsWith(".blob"));
    if (names.length > 0) {
      let expectedBodyName: string | null = null;
      try {
        const current = await this.readMetadataFile(join(directory, "current.json"));
        if (current.state === "STORED") {
          expectedBodyName = `${current.generation}-${current.fencingToken}-${current.bodySha256}.blob`;
        }
      } catch {
        expectedBodyName = null;
      }
      for (const entry of names) {
        if (entry.name !== expectedBodyName) {
          await rm(join(directory, entry.name), { force: true });
        }
      }
    }
  }

  private async hashFile(
    filePath: string,
    maximumBytes: number,
  ): Promise<StreamWriteResult> {
    const digest = createHash("sha256");
    let bytesWritten = 0;
    const meter = new Transform({
      transform(chunk: Buffer, _encoding, callback) {
        bytesWritten += chunk.length;
        if (bytesWritten > maximumBytes) {
          callback(new ObjectStoreError("Stored object exceeds the size limit", "INTEGRITY_ERROR"));
          return;
        }
        digest.update(chunk);
        callback(null, chunk);
      },
    });
    await pipeline(createReadStream(filePath, { flags: "r" }), meter, new Transform({
      transform(_chunk, _encoding, callback) {
        callback();
      },
    }));
    return { bytesWritten, sha256: digest.digest("hex") };
  }

  private async syncDirectory(directory: string): Promise<void> {
    const handle = await open(directory, constants.O_RDONLY);
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }
  }
}

export default NativeObjectStore;
