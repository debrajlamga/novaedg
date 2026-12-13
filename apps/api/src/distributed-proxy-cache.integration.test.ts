import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import test, { after } from "node:test";
import {
  DeleteObjectCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  S3Client,
} from "@aws-sdk/client-s3";
import type { PrismaClient } from "./generated/prisma/client.js";
import { createPrismaClient } from "./database.js";
import {
  DistributedProxyCacheStorage,
  type DistributedProxyCacheStorageOptions,
} from "./distributed-proxy-cache-store.js";
import {
  ProxyCacheIntegrityError,
  type ProxyCacheFillLease,
  type ProxyCacheScope,
} from "./proxy-cache-store.js";
import { getTestDatabaseUrl, verifyTestDatabaseIdentity } from "./test-database-safety.js";

const s3Endpoint = process.env.M29_S3_ENDPOINT?.trim();
const s3Bucket = process.env.M29_S3_BUCKET?.trim();
const s3Region = process.env.M29_S3_REGION?.trim() || "us-east-1";
const s3AccessKeyId = process.env.M29_S3_ACCESS_KEY_ID?.trim();
const s3SecretAccessKey = process.env.M29_S3_SECRET_ACCESS_KEY;
const sharedObjectStoreConfigured = Boolean(
  s3Endpoint && s3Bucket && s3AccessKeyId && s3SecretAccessKey,
);
const skipReason =
  "requires M29_S3_ENDPOINT, M29_S3_BUCKET, M29_S3_ACCESS_KEY_ID and M29_S3_SECRET_ACCESS_KEY";

const temporaryDirectories: string[] = [];
let prisma: PrismaClient | undefined;
let s3: S3Client | undefined;

function client(): S3Client {
  if (!s3) {
    assert.ok(s3Endpoint && s3AccessKeyId && s3SecretAccessKey);
    s3 = new S3Client({
      endpoint: s3Endpoint,
      region: s3Region,
      forcePathStyle: true,
      credentials: {
        accessKeyId: s3AccessKeyId,
        secretAccessKey: s3SecretAccessKey,
      },
      maxAttempts: 2,
    });
  }
  return s3;
}

function database(): PrismaClient {
  if (!prisma) {
    const databaseUrl = getTestDatabaseUrl();
    prisma = createPrismaClient(databaseUrl, { max: 12 });
  }
  return prisma;
}

async function createScopePair(): Promise<{
  readonly organizationId: string;
  readonly applicationId: string;
  readonly otherOrganizationId: string;
  readonly otherApplicationId: string;
}> {
  const db = database();
  const organizationId = randomUUID();
  const otherOrganizationId = randomUUID();
  const applicationId = randomUUID();
  const otherApplicationId = randomUUID();
  await db.organization.create({
    data: {
      id: organizationId,
      name: "M29 shared cache",
      slug: `m29-${randomUUID().slice(0, 12)}`,
    },
  });
  await db.organization.create({
    data: {
      id: otherOrganizationId,
      name: "M29 other tenant",
      slug: `m29b-${randomUUID().slice(0, 12)}`,
    },
  });
  await db.proxyApplication.create({
    data: {
      id: applicationId,
      organizationId,
      name: "M29 cache app",
      slug: `m29-${randomUUID().slice(0, 12)}`,
    },
  });
  await db.proxyApplication.create({
    data: {
      id: otherApplicationId,
      organizationId: otherOrganizationId,
      name: "M29 other app",
      slug: `m29b-${randomUUID().slice(0, 12)}`,
    },
  });
  return {
    organizationId,
    applicationId,
    otherOrganizationId,
    otherApplicationId,
  };
}

async function createStore(
  options: {
    readonly maximumBytes?: number;
    readonly maximumObjectBytes?: number;
    readonly maximumConcurrentFills?: number;
    readonly regionId?: string;
  } = {},
): Promise<{
  readonly store: DistributedProxyCacheStorage;
  readonly directory: string;
}> {
  assert.ok(s3Endpoint && s3Bucket && s3AccessKeyId && s3SecretAccessKey);
  const directory = await mkdtemp(join(tmpdir(), "novaedge-m29-cache-"));
  temporaryDirectories.push(directory);
  const storageOptions: DistributedProxyCacheStorageOptions = {
    directory,
    maximumBytes: options.maximumBytes ?? 16 * 1024 * 1024,
    maximumObjectBytes: options.maximumObjectBytes ?? 1024 * 1024,
    maximumConcurrentFills: options.maximumConcurrentFills ?? 8,
    endpoint: s3Endpoint,
    bucket: s3Bucket,
    region: s3Region,
    accessKeyId: s3AccessKeyId,
    secretAccessKey: s3SecretAccessKey,
    allowInsecureLoopbackForTests: true,
    ...(options.regionId ? { regionId: options.regionId } : {}),
    prisma: database(),
  };
  const store = new DistributedProxyCacheStorage(storageOptions);
  await store.initialize();
  return { store, directory };
}

function entryScope(
  ids: { readonly organizationId: string; readonly applicationId: string },
  hostname = "cache.m29.example.test",
): ProxyCacheScope {
  return {
    organizationId: ids.organizationId,
    applicationId: ids.applicationId,
    hostname,
  };
}

async function acquireOwner(
  store: DistributedProxyCacheStorage,
  scope: ProxyCacheScope,
  target: string,
  headers: Record<string, string> = {},
  maximumTtlSeconds = 60,
): Promise<ProxyCacheFillLease> {
  const coordination = await store.coordinateFill(
    scope,
    target,
    headers,
    maximumTtlSeconds,
  );
  assert.equal(coordination.kind, "owner");
  if (coordination.kind !== "owner") throw new Error("unreachable");
  return coordination.lease;
}

async function writeBody(
  store: DistributedProxyCacheStorage,
  scope: ProxyCacheScope,
  target: string,
  body: Buffer,
  lease: ProxyCacheFillLease,
  options: {
    readonly headers?: Record<string, string>;
    readonly varyNames?: readonly string[];
    readonly expiresAt?: number;
    readonly responseHeaders?: Record<string, string>;
  } = {},
): Promise<void> {
  const writer = await store.createWriter({
    scope,
    requestTarget: target,
    requestHeaders: options.headers ?? {},
    responseHeaders: options.responseHeaders ?? {
      "content-type": "application/octet-stream",
      "content-length": String(body.length),
    },
    varyNames: options.varyNames ?? [],
    expiresAt: options.expiresAt ?? Date.now() + 60_000,
    expectedBytes: body.length,
    fillLease: lease,
  });
  assert.ok(writer);
  if (!writer) throw new Error("unreachable");
  const finished = once(writer, "finish");
  writer.end(body);
  await finished;
}

async function readBody(
  store: DistributedProxyCacheStorage,
  scope: ProxyCacheScope,
  target: string,
  headers: Record<string, string> = {},
): Promise<Buffer> {
  const lookup = await store.lookup(scope, target, headers, 60);
  assert.equal(lookup.kind, "hit");
  if (lookup.kind !== "hit") throw new Error("unreachable");
  const { handle, body } = await store.openBody(lookup);
  const chunks: Buffer[] = [];
  for await (const chunk of body) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  await handle.close().catch(() => undefined);
  return Buffer.concat(chunks);
}

async function deleteTenantObjects(organizationId: string): Promise<void> {
  if (!s3Bucket) return;
  let continuationToken: string | undefined;
  do {
    const listed = await client().send(new ListObjectsV2Command({
      Bucket: s3Bucket,
      Prefix: `v1/${organizationId}/`,
      ...(continuationToken ? { ContinuationToken: continuationToken } : {}),
    }));
    for (const object of listed.Contents ?? []) {
      if (!object.Key) continue;
      await client().send(new DeleteObjectCommand({
        Bucket: s3Bucket,
        Key: object.Key,
      }));
    }
    continuationToken = listed.IsTruncated ? listed.NextContinuationToken : undefined;
  } while (continuationToken);
}

async function removeOrganization(organizationId: string): Promise<void> {
  await database().organization.deleteMany({ where: { id: organizationId } });
  await deleteTenantObjects(organizationId).catch(() => undefined);
}

after(async () => {
  for (const directory of temporaryDirectories) {
    await rm(directory, { recursive: true, force: true }).catch(() => undefined);
  }
  s3?.destroy();
  await prisma?.$disconnect();
});

test(
  "shared object store round-trips SHA-256 verified bodies with tenant and Vary isolation",
  { skip: sharedObjectStoreConfigured ? false : skipReason },
  async () => {
    const databaseUrl = getTestDatabaseUrl();
    const db = database();
    await db.$connect();
    await verifyTestDatabaseIdentity(db, databaseUrl);
    const ids = await createScopePair();
    const { store } = await createStore();
    const scope = entryScope(ids);
    const otherScope = entryScope(
      { organizationId: ids.otherOrganizationId, applicationId: ids.otherApplicationId },
      "cache.m29.example.test",
    );
    const target = "/assets/app.js?v=1";
    const gzipBody = Buffer.from("console.log('gzip');");
    const identityBody = Buffer.from("console.log('identity');");
    try {
      const gzipLease = await acquireOwner(store, scope, target, {
        "accept-encoding": "gzip",
      });
      await writeBody(store, scope, target, gzipBody, gzipLease, {
        headers: { "accept-encoding": "gzip" },
        varyNames: ["accept-encoding"],
      });
      const identityLease = await acquireOwner(store, scope, target, {
        "accept-encoding": "identity",
      });
      await writeBody(store, scope, target, identityBody, identityLease, {
        headers: { "accept-encoding": "identity" },
        varyNames: ["accept-encoding"],
      });

      assert.deepEqual(
        await readBody(store, scope, target, { "accept-encoding": "gzip" }),
        gzipBody,
      );
      assert.deepEqual(
        await readBody(store, scope, target, { "accept-encoding": "identity" }),
        identityBody,
      );
      assert.equal(
        (await store.lookup(scope, target, { "accept-encoding": "br" }, 60)).kind,
        "miss",
      );
      assert.equal(
        (await store.lookup(otherScope, target, { "accept-encoding": "gzip" }, 60)).kind,
        "miss",
      );
      const stored = await db.proxyCacheObject.findMany({
        where: { organizationId: ids.organizationId, proxyApplicationId: ids.applicationId },
        select: { objectKey: true, bodySha256: true, bodyLength: true },
      });
      assert.equal(stored.length, 2);
      for (const row of stored) {
        assert.match(row.bodySha256, /^[a-f0-9]{64}$/);
        assert.ok(row.bodyLength > 0);
        assert.ok(row.objectKey.startsWith(`v1/${ids.organizationId}/${ids.applicationId}/`));
      }
    } finally {
      await store.close();
      await removeOrganization(ids.organizationId);
      await removeOrganization(ids.otherOrganizationId);
    }
  },
);

test(
  "shared object store rejects corrupted bodies and length changes instead of serving them",
  { skip: sharedObjectStoreConfigured ? false : skipReason },
  async () => {
    const databaseUrl = getTestDatabaseUrl();
    const db = database();
    await db.$connect();
    await verifyTestDatabaseIdentity(db, databaseUrl);
    const ids = await createScopePair();
    const { store } = await createStore();
    const scope = entryScope(ids);
    const target = "/assets/corruptible.bin";
    const body = Buffer.from("legitimate-cache-body");
    try {
      const lease = await acquireOwner(store, scope, target);
      await writeBody(store, scope, target, body, lease);
      const lookup = await store.lookup(scope, target, {}, 60);
      assert.equal(lookup.kind, "hit");
      assert.ok(lookup.bodyPath);

      assert.ok(s3Bucket);
      await client().send(new PutObjectCommand({
        Bucket: s3Bucket,
        Key: lookup.bodyPath,
        Body: Buffer.from("tampered-cache-body!!"),
        ContentLength: body.length,
      }));
      await assert.rejects(
        () => store.openBody(lookup),
        (error: unknown) => error instanceof ProxyCacheIntegrityError,
      );

      await client().send(new PutObjectCommand({
        Bucket: s3Bucket,
        Key: lookup.bodyPath,
        Body: Buffer.from("short"),
        ContentLength: 5,
      }));
      await assert.rejects(
        () => store.openBody(lookup),
        (error: unknown) => error instanceof ProxyCacheIntegrityError,
      );
    } finally {
      await store.close();
      await removeOrganization(ids.organizationId);
      await removeOrganization(ids.otherOrganizationId);
    }
  },
);

test(
  "shared object store does not publish interrupted or oversized fills",
  { skip: sharedObjectStoreConfigured ? false : skipReason },
  async () => {
    const databaseUrl = getTestDatabaseUrl();
    const db = database();
    await db.$connect();
    await verifyTestDatabaseIdentity(db, databaseUrl);
    const ids = await createScopePair();
    const { store } = await createStore({ maximumObjectBytes: 4 * 1024 });
    const scope = entryScope(ids);
    const target = "/assets/interrupted.bin";
    try {
      const lease = await acquireOwner(store, scope, target);
      const writer = await store.createWriter({
        scope,
        requestTarget: target,
        requestHeaders: {},
        responseHeaders: { "content-type": "text/plain", "content-length": "64" },
        varyNames: [],
        expiresAt: Date.now() + 60_000,
        expectedBytes: 64,
        fillLease: lease,
      });
      assert.ok(writer);
      if (!writer) throw new Error("unreachable");
      writer.write(Buffer.alloc(16, 1));
      const destroyed = once(writer, "close");
      writer.destroy(new Error("simulated origin interruption"));
      await destroyed.catch(() => undefined);
      assert.equal((await store.lookup(scope, target, {}, 60)).kind, "miss");
      assert.equal(
        await db.proxyCacheObject.count({
          where: { organizationId: ids.organizationId, proxyApplicationId: ids.applicationId },
        }),
        0,
      );

      const oversizedLease = await acquireOwner(store, scope, "/assets/too-large.bin");
      const oversized = await store.createWriter({
        scope,
        requestTarget: "/assets/too-large.bin",
        requestHeaders: {},
        responseHeaders: { "content-type": "text/plain" },
        varyNames: [],
        expiresAt: Date.now() + 60_000,
        expectedBytes: 5 * 1024,
        fillLease: oversizedLease,
      });
      assert.equal(oversized, null);
      await store.releaseFillLease(oversizedLease);
    } finally {
      await store.close();
      await removeOrganization(ids.organizationId);
      await removeOrganization(ids.otherOrganizationId);
    }
  },
);

test(
  "shared object store expires metadata, evicts the oldest body and retries deletion",
  { skip: sharedObjectStoreConfigured ? false : skipReason },
  async () => {
    const databaseUrl = getTestDatabaseUrl();
    const db = database();
    await db.$connect();
    await verifyTestDatabaseIdentity(db, databaseUrl);
    const ids = await createScopePair();
    await db.cdnCacheTier.create({
      data: {
        organizationId: ids.organizationId,
        name: `m29-tier-${randomUUID().slice(0, 8)}`,
        status: "ACTIVE",
        priority: 10,
        maximumBytes: 2_500n,
        maximumObjectBytes: 2_000n,
        fillConcurrency: 4,
      },
    });
    const { store } = await createStore();
    const scope = entryScope(ids);
    try {
      const body = Buffer.alloc(1_000, 7);
      const targets = ["/assets/one.bin", "/assets/two.bin", "/assets/three.bin"];
      let oldestKey: string | undefined;
      for (const target of targets) {
        const lease = await acquireOwner(store, scope, target);
        await writeBody(store, scope, target, body, lease);
        if (target === targets[0]) {
          const oldest = await store.lookup(scope, target, {}, 60);
          assert.equal(oldest.kind, "hit");
          oldestKey = oldest.bodyPath;
        }
      }
      const rows = await db.proxyCacheObject.findMany({
        where: { organizationId: ids.organizationId },
        orderBy: { createdAt: "asc" },
        select: { objectKey: true, bodyLength: true },
      });
      assert.equal(rows.length, 2);
      assert.ok(rows.reduce((sum, row) => sum + row.bodyLength, 0) <= 2_500);
      assert.equal((await store.lookup(scope, targets[0]!, {}, 60)).kind, "miss");
      assert.equal((await store.lookup(scope, targets[1]!, {}, 60)).kind, "hit");
      assert.equal((await store.lookup(scope, targets[2]!, {}, 60)).kind, "hit");

      const expiringTarget = "/assets/expiring.bin";
      const expiringLease = await acquireOwner(store, scope, expiringTarget);
      await writeBody(store, scope, expiringTarget, body, expiringLease, {
        expiresAt: Date.now() + 250,
      });
      await new Promise((resolve) => setTimeout(resolve, 350));
      assert.equal((await store.lookup(scope, expiringTarget, {}, 60)).kind, "expired");

      await store.cleanupExpired();
      assert.ok(s3Bucket);
      if (oldestKey) {
        await assert.rejects(
          () => client().send(new HeadObjectCommand({ Bucket: s3Bucket, Key: oldestKey })),
          (error: unknown) => {
            const status = (error as { $metadata?: { httpStatusCode?: number } })
              .$metadata?.httpStatusCode;
            assert.equal(status, 404);
            return true;
          },
        );
      }
      assert.equal(
        await db.proxyCacheObjectCleanup.count({
          where: { objectKey: { startsWith: `v1/${ids.organizationId}/` } },
        }),
        0,
      );
    } finally {
      await store.close();
      await removeOrganization(ids.organizationId);
      await removeOrganization(ids.otherOrganizationId);
    }
  },
);

test(
  "purge advances the generation, blocks stale fills and preserves other tenants",
  { skip: sharedObjectStoreConfigured ? false : skipReason },
  async () => {
    const databaseUrl = getTestDatabaseUrl();
    const db = database();
    await db.$connect();
    await verifyTestDatabaseIdentity(db, databaseUrl);
    const ids = await createScopePair();
    const { store } = await createStore();
    const scope = entryScope(ids);
    const otherScope = entryScope(
      { organizationId: ids.otherOrganizationId, applicationId: ids.otherApplicationId },
      "cache.m29.example.test",
    );
    const target = "/assets/purge-race.txt";
    const existingTarget = "/assets/purge-existing.txt";
    const body = Buffer.from("purge-race-body");
    try {
      const otherLease = await acquireOwner(store, otherScope, target);
      await writeBody(store, otherScope, target, body, otherLease);

      const existingLease = await acquireOwner(store, scope, existingTarget);
      await writeBody(store, scope, existingTarget, Buffer.from("existing-body"), existingLease);
      const staleLease = await acquireOwner(store, scope, target);
      const purged = await store.purge(scope, {
        scope: "URL",
        hostname: scope.hostname,
        requestTarget: existingTarget,
      });
      assert.equal(purged.entriesRemoved, 1);
      assert.equal((await store.lookup(scope, existingTarget, {}, 60)).kind, "miss");
      assert.equal((await store.lookup(scope, target, {}, 60)).kind, "miss");

      await writeBody(store, scope, target, Buffer.from("stale-body"), staleLease);
      assert.equal((await store.lookup(scope, target, {}, 60)).kind, "miss");
      assert.equal(
        await db.proxyCacheObject.count({
          where: { organizationId: ids.organizationId, proxyApplicationId: ids.applicationId },
        }),
        0,
      );
      assert.deepEqual(await readBody(store, otherScope, target), body);

      const freshLease = await acquireOwner(store, scope, target);
      await writeBody(store, scope, target, Buffer.from("fresh-body"), freshLease);
      assert.deepEqual(
        await readBody(store, scope, target),
        Buffer.from("fresh-body"),
      );
    } finally {
      await store.close();
      await removeOrganization(ids.organizationId);
      await removeOrganization(ids.otherOrganizationId);
    }
  },
);

test(
  "expired leases recover with a higher fence and stale owners cannot publish or release",
  { skip: sharedObjectStoreConfigured ? false : skipReason },
  async () => {
    const databaseUrl = getTestDatabaseUrl();
    const db = database();
    await db.$connect();
    await verifyTestDatabaseIdentity(db, databaseUrl);
    const ids = await createScopePair();
    const { store } = await createStore();
    const scope = entryScope(ids);
    const target = "/assets/lease-recovery.txt";
    try {
      const staleLease = await acquireOwner(store, scope, target);
      await db.proxyCacheFillLease.updateMany({
        where: {
          organizationId: ids.organizationId,
          proxyApplicationId: ids.applicationId,
          fillKey: staleLease.fillKey,
        },
        data: { leaseUntil: new Date(Date.now() - 5_000) },
      });
      assert.equal(await store.renewFillLease(staleLease), false);

      const freshLease = await acquireOwner(store, scope, target);
      assert.ok(BigInt(freshLease.fencingToken) > BigInt(staleLease.fencingToken));
      assert.notEqual(freshLease.ownerToken, staleLease.ownerToken);
      assert.equal(await store.renewFillLease(staleLease), false);
      await store.releaseFillLease(staleLease);

      await writeBody(store, scope, target, Buffer.from("stale-owner"), staleLease);
      assert.equal((await store.lookup(scope, target, {}, 60)).kind, "miss");
      assert.equal(await store.renewFillLease(freshLease), true);
      await writeBody(store, scope, target, Buffer.from("fresh-owner"), freshLease);
      assert.deepEqual(
        await readBody(store, scope, target),
        Buffer.from("fresh-owner"),
      );
    } finally {
      await store.close();
      await removeOrganization(ids.organizationId);
      await removeOrganization(ids.otherOrganizationId);
    }
  },
);

test(
  "independent store instances coalesce one fill and bound waiters and concurrency",
  { skip: sharedObjectStoreConfigured ? false : skipReason },
  async () => {
    const databaseUrl = getTestDatabaseUrl();
    const db = database();
    await db.$connect();
    await verifyTestDatabaseIdentity(db, databaseUrl);
    const ids = await createScopePair();
    await db.cdnCacheTier.create({
      data: {
        organizationId: ids.organizationId,
        name: `m29-coalesce-${randomUUID().slice(0, 8)}`,
        status: "ACTIVE",
        priority: 10,
        maximumBytes: 16 * 1024 * 1024,
        maximumObjectBytes: 1024 * 1024,
        fillConcurrency: 1,
      },
    });
    const { store: ownerStore } = await createStore();
    const { store: waiterStore } = await createStore();
    const scope = entryScope(ids);
    const target = "/assets/coalesced.txt";
    const body = Buffer.from("single-origin-fill");
    try {
      const ownerLease = await acquireOwner(ownerStore, scope, target);
      const waiter = waiterStore.coordinateFill(scope, target, {}, 60);
      await new Promise((resolve) => setTimeout(resolve, 150));
      await writeBody(ownerStore, scope, target, body, ownerLease);
      const coalesced = await waiter;
      assert.equal(coalesced.kind, "hit");
      assert.deepEqual(await readBody(waiterStore, scope, target), body);
      assert.equal(
        await db.proxyCacheObject.count({
          where: { organizationId: ids.organizationId, proxyApplicationId: ids.applicationId },
        }),
        1,
      );

      const blockingLease = await acquireOwner(ownerStore, scope, "/assets/blocking.txt");
      await db.proxyCacheFillLease.updateMany({
        where: {
          organizationId: ids.organizationId,
          proxyApplicationId: ids.applicationId,
          fillKey: blockingLease.fillKey,
        },
        data: { waiterCount: 64 },
      });
      const bypassedWaiter = await waiterStore.coordinateFill(
        scope,
        "/assets/blocking.txt",
        {},
        60,
      );
      assert.equal(bypassedWaiter.kind, "bypass");
      const secondTarget = await waiterStore.coordinateFill(
        scope,
        "/assets/second-fill.txt",
        {},
        60,
      );
      assert.equal(secondTarget.kind, "bypass");
      await ownerStore.releaseFillLease(blockingLease);
    } finally {
      await ownerStore.close();
      await waiterStore.close();
      await removeOrganization(ids.organizationId);
      await removeOrganization(ids.otherOrganizationId);
    }
  },
);

test(
  "concurrent publications from two applications in one tenant stay under the tier quota",
  { skip: sharedObjectStoreConfigured ? false : skipReason },
  async () => {
    const databaseUrl = getTestDatabaseUrl();
    const db = database();
    await db.$connect();
    await verifyTestDatabaseIdentity(db, databaseUrl);
    const organizationId = randomUUID();
    const firstApplicationId = randomUUID();
    const secondApplicationId = randomUUID();
    await db.organization.create({
      data: {
        id: organizationId,
        name: "M29 quota tenant",
        slug: `m29q-${randomUUID().slice(0, 12)}`,
      },
    });
    await db.proxyApplication.createMany({
      data: [
        {
          id: firstApplicationId,
          organizationId,
          name: "M29 quota app one",
          slug: `m29q1-${randomUUID().slice(0, 10)}`,
        },
        {
          id: secondApplicationId,
          organizationId,
          name: "M29 quota app two",
          slug: `m29q2-${randomUUID().slice(0, 10)}`,
        },
      ],
    });
    await db.cdnCacheTier.create({
      data: {
        organizationId,
        name: `m29-quota-${randomUUID().slice(0, 8)}`,
        status: "ACTIVE",
        priority: 10,
        maximumBytes: 2_500n,
        maximumObjectBytes: 2_000n,
        fillConcurrency: 8,
      },
    });
    const ids = { organizationId, applicationId: firstApplicationId };
    const { store } = await createStore();
    const firstScope = entryScope(ids);
    const secondScope = entryScope({
      organizationId,
      applicationId: secondApplicationId,
    });
    const body = Buffer.alloc(1_500, 3);
    try {
      const [firstLease, secondLease] = await Promise.all([
        acquireOwner(store, firstScope, "/assets/quota-one.bin"),
        acquireOwner(store, secondScope, "/assets/quota-two.bin"),
      ]);
      await Promise.all([
        writeBody(store, firstScope, "/assets/quota-one.bin", body, firstLease),
        writeBody(store, secondScope, "/assets/quota-two.bin", body, secondLease),
      ]);
      const aggregate = await db.proxyCacheObject.aggregate({
        where: { organizationId },
        _count: { _all: true },
        _sum: { bodyLength: true },
      });
      assert.equal(aggregate._count._all, 1);
      assert.ok((aggregate._sum.bodyLength ?? 0) <= 2_500);
    } finally {
      await store.close();
      await removeOrganization(organizationId);
    }
  },
);
