import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import test from "node:test";
import {
  NativeObjectStore,
  ObjectStoreError,
  objectIdFor,
  type ObjectMetadata,
} from "./native-object-store.js";

test("native object storage streams, verifies, and cleans interrupted writes", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-native-store-"));
  const store = new NativeObjectStore({
    directory,
    maximumBytes: 16 * 1024 * 1024,
    maximumObjectBytes: 8 * 1024 * 1024,
  });
  t.after(async () => {
    await store.close();
    await rm(directory, { recursive: true, force: true });
  });
  await store.initialize();

  const organizationId = randomUUID();
  const applicationId = randomUUID();
  const body = Buffer.alloc(4 * 1024 * 1024, 0x5a);
  const entryHash = createHash("sha256").update("stream-test").digest("hex");
  const metadata: ObjectMetadata = {
    version: 1,
    objectId: objectIdFor(organizationId, applicationId, entryHash),
    organizationId,
    applicationId,
    entryHash,
    hostname: "cache.example.test",
    requestTarget: "/large-object",
    bodySha256: createHash("sha256").update(body).digest("hex"),
    bodyLength: body.length,
    generation: 1,
    fencingToken: 1,
    expiresAt: Date.now() + 60_000,
    state: "STORED",
  };
  async function* chunks(): AsyncGenerator<Buffer> {
    for (let offset = 0; offset < body.length; offset += 64 * 1024) {
      yield body.subarray(offset, offset + 64 * 1024);
    }
  }

  await store.putStream(metadata, Readable.from(chunks()));
  const verified = await store.openVerifiedBody(
    organizationId,
    applicationId,
    metadata.objectId,
  );
  const received: Buffer[] = [];
  for await (const chunk of verified.body) {
    received.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const receivedBody = Buffer.concat(received);
  assert.equal(receivedBody.length, body.length);
  assert.equal(createHash("sha256").update(receivedBody).digest("hex"), metadata.bodySha256);

  const interruptedEntryHash = createHash("sha256").update("interrupted").digest("hex");
  const interruptedMetadata: ObjectMetadata = {
    ...metadata,
    objectId: objectIdFor(organizationId, applicationId, interruptedEntryHash),
    entryHash: interruptedEntryHash,
    bodySha256: createHash("sha256").update("expected").digest("hex"),
    bodyLength: 8,
  };
  async function* interruptedChunks(): AsyncGenerator<Buffer> {
    yield Buffer.from("partial");
    throw new Error("stream interrupted");
  }
  const failedSource = Readable.from(interruptedChunks());
  await assert.rejects(store.putStream(interruptedMetadata, failedSource), /stream interrupted/);
  const interruptedDirectory = store.objectDirectory(
    organizationId,
    applicationId,
    interruptedMetadata.objectId,
  );
  assert.deepEqual(await readdir(interruptedDirectory), []);
});

test("native storage rejects invalid body metadata and fences concurrent same-generation writes", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-native-integrity-"));
  const store = new NativeObjectStore({
    directory,
    maximumBytes: 16 * 1024 * 1024,
    maximumObjectBytes: 8 * 1024 * 1024,
  });
  t.after(async () => {
    await store.close();
    await rm(directory, { recursive: true, force: true });
  });
  await store.initialize();

  const organizationId = randomUUID();
  const applicationId = randomUUID();
  const bodyA = Buffer.from("first concurrent object body");
  const bodyB = Buffer.from("second concurrent body data");
  const entryHash = createHash("sha256").update("same-object").digest("hex");
  const metadataFor = (body: Buffer): ObjectMetadata => ({
    version: 1,
    objectId: objectIdFor(organizationId, applicationId, entryHash),
    organizationId,
    applicationId,
    entryHash,
    hostname: "cache.example.test",
    requestTarget: "/same-object",
    bodySha256: createHash("sha256").update(body).digest("hex"),
    bodyLength: body.length,
    generation: 1,
    fencingToken: 1,
    expiresAt: Date.now() + 60_000,
    state: "STORED",
  });
  const invalidLength = {
    ...metadataFor(bodyA),
    bodyLength: bodyA.length + 1,
  };
  await assert.rejects(
    store.putStream(invalidLength, Readable.from([bodyA])),
    (error: unknown) =>
      error instanceof ObjectStoreError && error.code === "INTEGRITY_ERROR",
  );
  const objectDirectory = store.objectDirectory(
    organizationId,
    applicationId,
    invalidLength.objectId,
  );
  assert.deepEqual(await readdir(objectDirectory), []);

  const outcomes = await Promise.allSettled([
    store.putStream(metadataFor(bodyA), Readable.from([bodyA])),
    store.putStream(metadataFor(bodyB), Readable.from([bodyB])),
  ]);
  assert.equal(outcomes[0]?.status, "fulfilled");
  assert.equal(outcomes[1]?.status, "rejected");
  assert.ok(
    outcomes[1]?.status === "rejected" &&
      outcomes[1].reason instanceof ObjectStoreError &&
      outcomes[1].reason.code === "STALE_GENERATION",
  );
  const stored = await store.openVerifiedBody(
    organizationId,
    applicationId,
    metadataFor(bodyA).objectId,
  );
  const chunks: Buffer[] = [];
  for await (const chunk of stored.body) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  assert.deepEqual(Buffer.concat(chunks), bodyA);
  assert.equal(
    (await readdir(objectDirectory)).filter((name) => name.endsWith(".blob")).length,
    1,
  );
});

test("native storage enforces capacity and object limits without publishing overflow", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-native-capacity-"));
  const store = new NativeObjectStore({
    directory,
    maximumBytes: 1_024,
    maximumObjectBytes: 1_024,
  });
  t.after(async () => {
    await store.close();
    await rm(directory, { recursive: true, force: true });
  });
  await store.initialize();

  const organizationId = randomUUID();
  const applicationId = randomUUID();
  const makeMetadata = (name: string, body: Buffer): ObjectMetadata => {
    const entryHash = createHash("sha256").update(name).digest("hex");
    return {
      version: 1,
      objectId: objectIdFor(organizationId, applicationId, entryHash),
      organizationId,
      applicationId,
      entryHash,
      hostname: "cache.example.test",
      requestTarget: `/${name}`,
      bodySha256: createHash("sha256").update(body).digest("hex"),
      bodyLength: body.length,
      generation: 1,
      fencingToken: 1,
      expiresAt: Date.now() + 60_000,
      state: "STORED",
    };
  };
  const firstBody = Buffer.alloc(800, 0x11);
  const firstMetadata = makeMetadata("capacity-first", firstBody);
  await store.putStream(firstMetadata, Readable.from([firstBody]));

  const overflowBody = Buffer.alloc(300, 0x22);
  const overflowMetadata = makeMetadata("capacity-overflow", overflowBody);
  await assert.rejects(
    store.putStream(overflowMetadata, Readable.from([overflowBody])),
    (error: unknown) =>
      error instanceof ObjectStoreError && error.code === "STORAGE_LIMIT",
  );
  assert.equal(
    await store.currentMetadata(
      organizationId,
      applicationId,
      overflowMetadata.objectId,
    ),
    null,
  );

  const oversizedBody = Buffer.alloc(1_025, 0x33);
  const oversizedMetadata = makeMetadata("object-overflow", oversizedBody);
  await assert.rejects(
    store.putStream(oversizedMetadata, Readable.from([oversizedBody])),
    (error: unknown) =>
      error instanceof ObjectStoreError && error.code === "INVALID_METADATA",
  );
  assert.equal(
    await store.currentMetadata(
      organizationId,
      applicationId,
      oversizedMetadata.objectId,
    ),
    null,
  );
  assert.equal(
    (await store.statistics()).usedBytes,
    firstBody.length,
  );
});

test("native storage keeps delete tombstones across duplicate and stale replication", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-native-tombstone-"));
  const store = new NativeObjectStore({
    directory,
    maximumBytes: 4 * 1024 * 1024,
    maximumObjectBytes: 2 * 1024 * 1024,
  });
  t.after(async () => {
    await store.close();
    await rm(directory, { recursive: true, force: true });
  });
  await store.initialize();

  const organizationId = randomUUID();
  const applicationId = randomUUID();
  const body = Buffer.from("object to delete");
  const entryHash = createHash("sha256").update("tombstone-case").digest("hex");
  const objectMetadata: ObjectMetadata = {
    version: 1,
    objectId: objectIdFor(organizationId, applicationId, entryHash),
    organizationId,
    applicationId,
    entryHash,
    hostname: "cache.example.test",
    requestTarget: "/tombstone-case",
    bodySha256: createHash("sha256").update(body).digest("hex"),
    bodyLength: body.length,
    generation: 1,
    fencingToken: 1,
    expiresAt: Date.now() + 60_000,
    state: "STORED",
  };
  await store.putStream(objectMetadata, Readable.from([body]));
  const tombstone: ObjectMetadata = {
    ...objectMetadata,
    bodySha256: createHash("sha256").digest("hex"),
    bodyLength: 0,
    generation: 2,
    fencingToken: 2,
    state: "DELETED",
  };
  await store.tombstone(tombstone);
  await store.tombstone(tombstone);
  await assert.rejects(
    store.putStream(objectMetadata, Readable.from([body])),
    (error: unknown) =>
      error instanceof ObjectStoreError && error.code === "STALE_GENERATION",
  );
  await assert.rejects(
    store.get(organizationId, applicationId, objectMetadata.objectId),
    (error: unknown) =>
      error instanceof ObjectStoreError && error.code === "NOT_FOUND",
  );
  assert.equal((await store.currentMetadata(
    organizationId,
    applicationId,
    objectMetadata.objectId,
  ))?.state, "DELETED");
  assert.equal((await store.statistics()).usedBytes, 0);
});

test("tombstone collection requires the expected generation and overwrites forged deletedAt", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-native-gc-expected-"));
  const store = new NativeObjectStore({
    directory,
    maximumBytes: 4 * 1024 * 1024,
    maximumObjectBytes: 2 * 1024 * 1024,
  });
  t.after(async () => {
    await store.close();
    await rm(directory, { recursive: true, force: true });
  });
  await store.initialize();

  const organizationId = randomUUID();
  const applicationId = randomUUID();
  const body = Buffer.from("collect-me-not-yet");
  const entryHash = createHash("sha256").update("gc-expected").digest("hex");
  const objectMetadata: ObjectMetadata = {
    version: 1,
    objectId: objectIdFor(organizationId, applicationId, entryHash),
    organizationId,
    applicationId,
    entryHash,
    hostname: "cache.example.test",
    requestTarget: "/gc-expected",
    bodySha256: createHash("sha256").update(body).digest("hex"),
    bodyLength: body.length,
    generation: 1,
    fencingToken: 1,
    expiresAt: Date.now() + 60_000,
    state: "STORED",
  };
  await store.putStream(objectMetadata, Readable.from([body]));
  const before = Date.now();
  const tombstone: ObjectMetadata = {
    ...objectMetadata,
    bodySha256: createHash("sha256").digest("hex"),
    bodyLength: 0,
    generation: 2,
    fencingToken: 2,
    state: "DELETED",
    deletedAt: 1,
  };
  const stored = await store.tombstone(tombstone);
  // Forged caller deletedAt must be replaced by the store clock.
  assert.ok(stored.deletedAt !== undefined && stored.deletedAt >= before);
  const objectDirectory = store.objectDirectory(
    organizationId,
    applicationId,
    objectMetadata.objectId,
  );
  // A newer-generation expectation must not collect this tombstone.
  assert.equal(
    await store.collectTombstone(
      organizationId,
      applicationId,
      objectMetadata.objectId,
      { generation: 3, fencingToken: 3 },
    ),
    false,
  );
  assert.equal(
    (await store.currentMetadata(organizationId, applicationId, objectMetadata.objectId))?.state,
    "DELETED",
  );
  assert.equal(
    await store.collectTombstone(
      organizationId,
      applicationId,
      objectMetadata.objectId,
      { generation: 2, fencingToken: 2 },
    ),
    true,
  );
  assert.equal(
    await store.currentMetadata(organizationId, applicationId, objectMetadata.objectId),
    null,
  );
  const watermark = JSON.parse(
    await readFile(join(objectDirectory, "watermark.json"), "utf8"),
  ) as { state: string; generation: number };
  assert.equal(watermark.state, "DELETED");
  assert.equal(watermark.generation, 2);
  // Stale PUT still rejected by the retained watermark after collection.
  await assert.rejects(
    store.putStream(objectMetadata, Readable.from([body])),
    (error: unknown) =>
      error instanceof ObjectStoreError && error.code === "STALE_GENERATION",
  );
});

test("corrupt current metadata is reported, skipped by listings, and healed by a newer write", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-native-corrupt-"));
  const store = new NativeObjectStore({
    directory,
    maximumBytes: 4 * 1024 * 1024,
    maximumObjectBytes: 2 * 1024 * 1024,
  });
  t.after(async () => {
    await store.close();
    await rm(directory, { recursive: true, force: true });
  });
  await store.initialize();

  const organizationId = randomUUID();
  const applicationId = randomUUID();
  const body = Buffer.from("heal-me");
  const entryHash = createHash("sha256").update("corrupt-heal").digest("hex");
  const metadata: ObjectMetadata = {
    version: 1,
    objectId: objectIdFor(organizationId, applicationId, entryHash),
    organizationId,
    applicationId,
    entryHash,
    hostname: "cache.example.test",
    requestTarget: "/corrupt-heal",
    bodySha256: createHash("sha256").update(body).digest("hex"),
    bodyLength: body.length,
    generation: 1,
    fencingToken: 1,
    expiresAt: Date.now() + 60_000,
    state: "STORED",
  };
  await store.putStream(metadata, Readable.from([body]));
  const objectDirectory = store.objectDirectory(organizationId, applicationId, metadata.objectId);
  await writeFile(join(objectDirectory, "current.json"), "{not json");

  const stats = await store.statistics();
  assert.equal(stats.corruptObjectCount, 1);
  assert.equal(stats.objectCount, 0);
  assert.deepEqual(await store.listCurrentMetadata(), []);

  const healed: ObjectMetadata = { ...metadata, generation: 2, fencingToken: 2 };
  await store.putStream(healed, Readable.from([body]));
  const reread = await store.get(organizationId, applicationId, metadata.objectId);
  assert.equal(reread.metadata.generation, 2);
  assert.equal((await store.statistics()).corruptObjectCount, 0);
});

test("overwrite removes superseded generation bodies", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-native-overwrite-"));
  const store = new NativeObjectStore({
    directory,
    maximumBytes: 4 * 1024 * 1024,
    maximumObjectBytes: 2 * 1024 * 1024,
  });
  t.after(async () => {
    await store.close();
    await rm(directory, { recursive: true, force: true });
  });
  await store.initialize();

  const organizationId = randomUUID();
  const applicationId = randomUUID();
  const entryHash = createHash("sha256").update("overwrite-case").digest("hex");
  const base: ObjectMetadata = {
    version: 1,
    objectId: objectIdFor(organizationId, applicationId, entryHash),
    organizationId,
    applicationId,
    entryHash,
    hostname: "cache.example.test",
    requestTarget: "/overwrite-case",
    bodySha256: "",
    bodyLength: 0,
    generation: 1,
    fencingToken: 1,
    expiresAt: Date.now() + 60_000,
    state: "STORED",
  };
  const bodyA = Buffer.from("version-one-body");
  const bodyB = Buffer.from("version-two-body!");
  await store.putStream(
    { ...base, bodySha256: createHash("sha256").update(bodyA).digest("hex"), bodyLength: bodyA.length },
    Readable.from([bodyA]),
  );
  await store.putStream(
    {
      ...base,
      generation: 2,
      fencingToken: 2,
      bodySha256: createHash("sha256").update(bodyB).digest("hex"),
      bodyLength: bodyB.length,
    },
    Readable.from([bodyB]),
  );
  const objectDirectory = store.objectDirectory(organizationId, applicationId, base.objectId);
  const blobs = (await readdir(objectDirectory)).filter((name) => name.endsWith(".blob"));
  assert.deepEqual(blobs, [
    `2-2-${createHash("sha256").update(bodyB).digest("hex")}.blob`,
  ]);
  assert.equal((await store.statistics()).usedBytes, bodyB.length);
});
