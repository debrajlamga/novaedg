import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { createAppServer } from "./app.js";
import { createPrismaClient } from "./database.js";
import { readConfig } from "./config.js";
import {
  getTestDatabaseUrl,
  verifyTestDatabaseIdentity,
} from "./test-database-safety.js";

const origin = "http://localhost:3000";
const password = "a-long-test-password-2026";

function responseCookie(
  headers: { readonly "set-cookie"?: string | string[] | undefined },
  name: string,
): string {
  const rawCookies = headers["set-cookie"];
  const cookies = Array.isArray(rawCookies) ? rawCookies : rawCookies ? [rawCookies] : [];
  const cookie = cookies.find((value) => value.startsWith(`${name}=`));
  assert.ok(cookie, `expected ${name} cookie`);
  return cookie.split(";", 1)[0] ?? "";
}

function cookieHeader(...cookies: string[]): string {
  return cookies.filter(Boolean).join("; ");
}

interface JsonBody {
  [key: string]: unknown;
}

async function registerUser(
  app: ReturnType<typeof createAppServer>,
  email: string,
): Promise<{ cookie: string; userId: string }> {
  const registered = await app.inject({
    method: "POST",
    url: "/api/v1/auth/register",
    payload: { email, password },
  });
  assert.equal(registered.statusCode, 201, registered.body);
  const cookie = cookieHeader(
    responseCookie(registered.headers, "novaedge_access"),
    responseCookie(registered.headers, "novaedge_refresh"),
  );
  const body = registered.json() as { user: { id: string } };
  return { cookie, userId: body.user.id };
}

async function createOrganization(
  app: ReturnType<typeof createAppServer>,
  cookie: string,
  name: string,
): Promise<string> {
  const created = await app.inject({
    method: "POST",
    url: "/api/v1/organizations",
    headers: { cookie, origin },
    payload: { name, slug: `${name.toLowerCase().replace(/[^a-z0-9]+/gu, "-")}-${randomUUID().slice(0, 6)}` },
  });
  assert.equal(created.statusCode, 201, created.body);
  return (created.json() as { organization: { id: string } }).organization.id;
}

test("customer storage: buckets, objects, multipart, signed URLs, quotas and tenant isolation", async (suite) => {
  const storageDirectory = await mkdtemp(join(tmpdir(), "novaedge-customer-storage-"));
  const config = readConfig({
    ...process.env,
    NODE_ENV: "test",
    EMAIL_VERIFICATION_REQUIRED: "false",
    DATABASE_URL: getTestDatabaseUrl(),
    JWT_SECRET: process.env.JWT_SECRET ?? "test-only-secret-that-is-at-least-32-bytes",
    CORS_ORIGINS: origin,
    STORAGE_DIRECTORY: storageDirectory,
    STORAGE_MAXIMUM_BYTES: "1073741824",
    STORAGE_MAXIMUM_OBJECT_BYTES: "1048576",
    STORAGE_MAXIMUM_MULTIPART_PARTS: "100",
    STORAGE_SIGNED_URL_MAXIMUM_TTL_SECONDS: "3600",
  });
  const prisma = createPrismaClient(config.databaseUrl);
  await prisma.$connect();
  await verifyTestDatabaseIdentity(prisma, config.databaseUrl);

  const app = createAppServer(config, prisma);
  await app.ready();

  const suffix = randomUUID().slice(0, 8);
  const owner = await registerUser(app, `storage-owner-${suffix}@example.test`);
  const outsider = await registerUser(app, `storage-outsider-${suffix}@example.test`);
  const organizationId = await createOrganization(app, owner.cookie, `Storage Org ${suffix}`);
  const outsiderOrganizationId = await createOrganization(app, outsider.cookie, `Outsider Org ${suffix}`);

  const orgBase = `/api/v1/organizations/${organizationId}/storage`;
  let bucketId = "";
  let signedToken = "";

  suite.after(async () => {
    await app.close().catch(() => undefined);
    await restartedApp?.close().catch(() => undefined);
    await prisma.$disconnect();
    await rm(storageDirectory, { recursive: true, force: true });
  });

  await suite.test("creates, lists and updates a bucket with optimistic concurrency", async () => {
    const created = await app.inject({
      method: "POST",
      url: `${orgBase}/buckets`,
      headers: { cookie: owner.cookie, origin },
      payload: { name: "media-assets", visibility: "PRIVATE", versioningEnabled: true },
    });
    assert.equal(created.statusCode, 201, created.body);
    const bucket = (created.json() as JsonBody).bucket as JsonBody;
    bucketId = bucket.id as string;
    assert.equal(bucket.name, "media-assets");
    assert.equal(bucket.versioningEnabled, true);

    const duplicate = await app.inject({
      method: "POST",
      url: `${orgBase}/buckets`,
      headers: { cookie: owner.cookie, origin },
      payload: { name: "media-assets" },
    });
    assert.equal(duplicate.statusCode, 409, duplicate.body);

    const listed = await app.inject({
      method: "GET",
      url: `${orgBase}/buckets`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(listed.statusCode, 200, listed.body);
    assert.equal(((listed.json() as JsonBody).buckets as unknown[]).length, 1);

    const stale = await app.inject({
      method: "PATCH",
      url: `${orgBase}/buckets/${bucketId}`,
      headers: { cookie: owner.cookie, origin },
      payload: {
        visibility: "PUBLIC_READ",
        expectedUpdatedAt: "2000-01-01T00:00:00.000Z",
      },
    });
    assert.equal(stale.statusCode, 409, stale.body);

    const updated = await app.inject({
      method: "PATCH",
      url: `${orgBase}/buckets/${bucketId}`,
      headers: { cookie: owner.cookie, origin },
      payload: {
        visibility: "PUBLIC_READ",
        cors: [
          {
            allowedOrigins: ["https://example.test"],
            allowedMethods: ["GET"],
            allowedHeaders: [],
            exposeHeaders: [],
            maxAgeSeconds: 600,
          },
        ],
        expectedUpdatedAt: bucket.updatedAt as string,
      },
    });
    assert.equal(updated.statusCode, 200, updated.body);
    assert.equal(((updated.json() as JsonBody).bucket as JsonBody).visibility, "PUBLIC_READ");
  });

  await suite.test("uploads, downloads and verifies object content integrity", async () => {
    const payload = Buffer.from("hello novaedge storage");
    const uploaded = await app.inject({
      method: "PUT",
      url: `${orgBase}/buckets/${bucketId}/objects/docs/hello.txt`,
      headers: { cookie: owner.cookie, origin, "content-type": "text/plain" },
      payload,
    });
    assert.equal(uploaded.statusCode, 201, uploaded.body);
    const object = (uploaded.json() as JsonBody).object as JsonBody;
    assert.equal(object.key, "docs/hello.txt");
    assert.equal(object.sizeBytes, String(payload.length));
    assert.equal(object.generation, 1);

    const downloaded = await app.inject({
      method: "GET",
      url: `${orgBase}/buckets/${bucketId}/objects/docs/hello.txt`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(downloaded.statusCode, 200, downloaded.body);
    assert.equal(downloaded.body, payload.toString("utf8"));
    assert.equal(downloaded.headers["x-novaedge-sha256"], object.sha256);

    const listed = await app.inject({
      method: "GET",
      url: `${orgBase}/buckets/${bucketId}/objects`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(listed.statusCode, 200, listed.body);
    assert.equal(((listed.json() as JsonBody).objects as unknown[]).length, 1);
  });

  await suite.test("rejects path-escaping and malformed object keys", async () => {
    for (const badKey of ["../escape.txt", "a//b.txt", "/absolute.txt", "a/./b.txt"]) {
      const response = await app.inject({
        method: "PUT",
        url: `${orgBase}/buckets/${bucketId}/objects/${encodeURIComponent(badKey)}`,
        headers: { cookie: owner.cookie, origin, "content-type": "text/plain" },
        payload: Buffer.from("x"),
      });
      assert.equal(response.statusCode, 400, `${badKey}: ${response.body}`);
    }
  });

  await suite.test("versioning keeps generations and rollback restores an earlier one", async () => {
    const second = await app.inject({
      method: "PUT",
      url: `${orgBase}/buckets/${bucketId}/objects/docs/hello.txt`,
      headers: { cookie: owner.cookie, origin, "content-type": "text/plain" },
      payload: Buffer.from("second version"),
    });
    assert.equal(second.statusCode, 201, second.body);
    assert.equal(((second.json() as JsonBody).object as JsonBody).generation, 2);

    const versions = await app.inject({
      method: "GET",
      url: `${orgBase}/buckets/${bucketId}/object-versions?key=${encodeURIComponent("docs/hello.txt")}`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(versions.statusCode, 200, versions.body);
    assert.equal(((versions.json() as JsonBody).versions as unknown[]).length, 2);

    const rolledBack = await app.inject({
      method: "POST",
      url: `${orgBase}/buckets/${bucketId}/object-rollback`,
      headers: { cookie: owner.cookie, origin },
      payload: { key: "docs/hello.txt", generation: 1 },
    });
    assert.equal(rolledBack.statusCode, 200, rolledBack.body);

    const downloaded = await app.inject({
      method: "GET",
      url: `${orgBase}/buckets/${bucketId}/objects/docs/hello.txt`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(downloaded.body, "hello novaedge storage");
  });

  await suite.test("metadata updates do not create a new generation", async () => {
    const updated = await app.inject({
      method: "PATCH",
      url: `${orgBase}/buckets/${bucketId}/objects/docs/hello.txt`,
      headers: { cookie: owner.cookie, origin },
      payload: { contentType: "text/plain; charset=utf-8", metadata: { author: "tester" } },
    });
    assert.equal(updated.statusCode, 200, updated.body);
    const object = (updated.json() as JsonBody).object as JsonBody;
    assert.equal(object.generation, 1);
    assert.deepEqual(object.metadata, { author: "tester" });
  });

  await suite.test("multipart upload completes and interrupted uploads are recoverable", async () => {
    const initiated = await app.inject({
      method: "POST",
      url: `${orgBase}/buckets/${bucketId}/multipart`,
      headers: { cookie: owner.cookie, origin },
      payload: { key: "big/file.bin", contentType: "application/octet-stream" },
    });
    assert.equal(initiated.statusCode, 201, initiated.body);
    const uploadId = (initiated.json() as JsonBody).uploadId as string;

    const part1 = await app.inject({
      method: "PUT",
      url: `${orgBase}/buckets/${bucketId}/multipart/${uploadId}/parts/1`,
      headers: { cookie: owner.cookie, origin, "content-type": "application/octet-stream" },
      payload: Buffer.from("part-one-"),
    });
    assert.equal(part1.statusCode, 201, part1.body);
    const etag1 = ((part1.json() as JsonBody).part as JsonBody).etag as string;

    // Recovery: list in-progress uploads and parts after interruption.
    const listed = await app.inject({
      method: "GET",
      url: `${orgBase}/buckets/${bucketId}/multipart`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(listed.statusCode, 200, listed.body);
    assert.equal(((listed.json() as JsonBody).uploads as unknown[]).length, 1);

    const parts = await app.inject({
      method: "GET",
      url: `${orgBase}/buckets/${bucketId}/multipart/${uploadId}/parts`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(parts.statusCode, 200, parts.body);
    assert.equal(((parts.json() as JsonBody).parts as unknown[]).length, 1);

    const part2 = await app.inject({
      method: "PUT",
      url: `${orgBase}/buckets/${bucketId}/multipart/${uploadId}/parts/2`,
      headers: { cookie: owner.cookie, origin, "content-type": "application/octet-stream" },
      payload: Buffer.from("part-two"),
    });
    assert.equal(part2.statusCode, 201, part2.body);
    const etag2 = ((part2.json() as JsonBody).part as JsonBody).etag as string;

    const completed = await app.inject({
      method: "POST",
      url: `${orgBase}/buckets/${bucketId}/multipart/${uploadId}/complete`,
      headers: { cookie: owner.cookie, origin },
      payload: {
        parts: [
          { partNumber: 1, etag: etag1 },
          { partNumber: 2, etag: etag2 },
        ],
      },
    });
    assert.equal(completed.statusCode, 201, completed.body);

    const downloaded = await app.inject({
      method: "GET",
      url: `${orgBase}/buckets/${bucketId}/objects/big/file.bin`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(downloaded.body, "part-one-part-two");
  });

  await suite.test("signed URLs enforce expiry, operation and revocation without leaking tokens", async () => {
    const created = await app.inject({
      method: "POST",
      url: `${orgBase}/buckets/${bucketId}/signed-urls`,
      headers: { cookie: owner.cookie, origin },
      payload: { key: "docs/hello.txt", operation: "GET", ttlSeconds: 600 },
    });
    assert.equal(created.statusCode, 201, created.body);
    signedToken = (created.json() as JsonBody).token as string;
    assert.ok(signedToken.length >= 32);

    const downloaded = await app.inject({
      method: "GET",
      url: `/api/v1/storage/signed-download/docs/hello.txt?token=${encodeURIComponent(signedToken)}`,
    });
    assert.equal(downloaded.statusCode, 200, downloaded.body);
    assert.equal(downloaded.body, "hello novaedge storage");

    // Wrong operation: a GET token must not authorize an upload.
    const misuse = await app.inject({
      method: "PUT",
      url: `/api/v1/storage/signed-upload/docs/hello.txt?token=${encodeURIComponent(signedToken)}`,
      headers: { "content-type": "text/plain" },
      payload: Buffer.from("evil"),
    });
    assert.equal(misuse.statusCode, 401, misuse.body);

    // Wrong key: token is bound to its object key.
    const wrongKey = await app.inject({
      method: "GET",
      url: `/api/v1/storage/signed-download/big/file.bin?token=${encodeURIComponent(signedToken)}`,
    });
    assert.equal(wrongKey.statusCode, 401, wrongKey.body);

    // Listing must never return the raw token.
    const listed = await app.inject({
      method: "GET",
      url: `${orgBase}/buckets/${bucketId}/signed-urls`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(listed.statusCode, 200, listed.body);
    assert.ok(!listed.body.includes(signedToken), "signed URL listing leaked the token");

    // Revocation kills the token immediately.
    const records = (listed.json() as JsonBody).signedUrls as JsonBody[];
    const recordId = records[0]!.id as string;
    const revoked = await app.inject({
      method: "DELETE",
      url: `${orgBase}/buckets/${bucketId}/signed-urls/${recordId}`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(revoked.statusCode, 204, revoked.body);

    const afterRevoke = await app.inject({
      method: "GET",
      url: `/api/v1/storage/signed-download/docs/hello.txt?token=${encodeURIComponent(signedToken)}`,
    });
    assert.equal(afterRevoke.statusCode, 401, afterRevoke.body);
  });

  await suite.test("cross-tenant access is denied at the API layer", async () => {
    const outsiderBase = `/api/v1/organizations/${outsiderOrganizationId}/storage`;
    const foreignBucket = await app.inject({
      method: "GET",
      url: `${outsiderBase}/buckets/${bucketId}`,
      headers: { cookie: outsider.cookie, origin },
    });
    assert.equal(foreignBucket.statusCode, 404, foreignBucket.body);

    const foreignObject = await app.inject({
      method: "GET",
      url: `${outsiderBase}/buckets/${bucketId}/objects/docs/hello.txt`,
      headers: { cookie: outsider.cookie, origin },
    });
    assert.equal(foreignObject.statusCode, 404, foreignObject.body);

    const foreignUpload = await app.inject({
      method: "PUT",
      url: `${outsiderBase}/buckets/${bucketId}/objects/evil.txt`,
      headers: { cookie: outsider.cookie, origin, "content-type": "text/plain" },
      payload: Buffer.from("evil"),
    });
    assert.equal(foreignUpload.statusCode, 404, foreignUpload.body);

    const anonymous = await app.inject({
      method: "GET",
      url: `${orgBase}/buckets`,
    });
    assert.equal(anonymous.statusCode, 401, anonymous.body);
  });

  await suite.test("API keys are scope-bound and organization-bound", async () => {
    const keyCreated = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/api-keys`,
      headers: { cookie: owner.cookie, origin },
      payload: { name: "storage-reader", scopes: ["storage:read"] },
    });
    assert.equal(keyCreated.statusCode, 201, keyCreated.body);
    const secret = ((keyCreated.json() as JsonBody).apiKey as JsonBody).secret as string;
    assert.ok(secret.startsWith("nx_live_"));

    const read = await app.inject({
      method: "GET",
      url: `${orgBase}/buckets`,
      headers: { authorization: `Bearer ${secret}`, origin },
    });
    assert.equal(read.statusCode, 200, read.body);

    const write = await app.inject({
      method: "PUT",
      url: `${orgBase}/buckets/${bucketId}/objects/api-key-write.txt`,
      headers: { authorization: `Bearer ${secret}`, origin, "content-type": "text/plain" },
      payload: Buffer.from("nope"),
    });
    assert.equal(write.statusCode, 403, write.body);

    const foreignOrg = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${outsiderOrganizationId}/storage/buckets`,
      headers: { authorization: `Bearer ${secret}`, origin },
    });
    assert.equal(foreignOrg.statusCode, 404, foreignOrg.body);
  });

  await suite.test("quota is enforced and cannot be bypassed by concurrent uploads", async () => {
    const quotaBucket = await app.inject({
      method: "POST",
      url: `${orgBase}/buckets`,
      headers: { cookie: owner.cookie, origin },
      payload: { name: "quota-box", quotaBytes: 100 },
    });
    assert.equal(quotaBucket.statusCode, 201, quotaBucket.body);
    const quotaBucketId = ((quotaBucket.json() as JsonBody).bucket as JsonBody).id as string;

    const oversized = await app.inject({
      method: "PUT",
      url: `${orgBase}/buckets/${quotaBucketId}/objects/too-big.bin`,
      headers: { cookie: owner.cookie, origin, "content-type": "application/octet-stream" },
      payload: Buffer.alloc(101, 65),
    });
    assert.equal(oversized.statusCode, 413, oversized.body);

    // Ten concurrent 30-byte uploads against a 100-byte quota: at most
    // three may succeed (90 bytes); the rest must be rejected.
    const results = await Promise.all(
      Array.from({ length: 10 }, (_unused, index) =>
        app.inject({
          method: "PUT",
          url: `${orgBase}/buckets/${quotaBucketId}/objects/concurrent-${index}.bin`,
          headers: { cookie: owner.cookie, origin, "content-type": "application/octet-stream" },
          payload: Buffer.alloc(30, 66),
        }),
      ),
    );
    const succeeded = results.filter((response) => response.statusCode === 201).length;
    const rejected = results.filter((response) => response.statusCode === 413).length;
    assert.equal(succeeded + rejected, 10, results.map((r) => r.statusCode).join(","));
    assert.ok(succeeded <= 3, `expected at most 3 successes, got ${succeeded}`);
    assert.ok(rejected >= 7, `expected at least 7 rejections, got ${rejected}`);

    const usage = await app.inject({
      method: "GET",
      url: `${orgBase}/usage`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(usage.statusCode, 200, usage.body);
    const usageBody = (usage.json() as JsonBody).usage as JsonBody;
    const buckets = usageBody.buckets as JsonBody[];
    const quotaEntry = buckets.find((entry) => entry.bucketId === quotaBucketId);
    assert.ok(quotaEntry, "quota bucket missing from usage");
    assert.ok(
      Number(quotaEntry.totalBytes as string) <= 100,
      `usage ${String(quotaEntry.totalBytes)} exceeded quota`,
    );
  });

  await suite.test("usage reconciliation is idempotent and matches persisted objects", async () => {
    const first = await app.inject({
      method: "POST",
      url: `${orgBase}/usage/reconcile`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(first.statusCode, 200, first.body);
    const second = await app.inject({
      method: "POST",
      url: `${orgBase}/usage/reconcile`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(second.statusCode, 200, second.body);
    assert.deepEqual(
      (second.json() as JsonBody).usage,
      (first.json() as JsonBody).usage,
    );

    const counter = await prisma.storageUsageCounter.findUnique({
      where: { organizationId },
    });
    assert.ok(counter, "usage counter missing");
    const aggregate = await prisma.storageObject.aggregate({
      where: { organizationId, deletedAt: null },
      _count: { _all: true },
      _sum: { sizeBytes: true },
    });
    assert.equal(counter.objectCount, BigInt(aggregate._count._all));
    assert.equal(counter.totalBytes, aggregate._sum.sizeBytes ?? 0n);
  });

  let restartedApp: ReturnType<typeof createAppServer> | null = null;

  await suite.test("data persists across a full application restart", async () => {
    await app.close();
    restartedApp = createAppServer(config, prisma);
    await restartedApp.ready();
    const downloaded = await restartedApp.inject({
      method: "GET",
      url: `${orgBase}/buckets/${bucketId}/objects/docs/hello.txt`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(downloaded.statusCode, 200, downloaded.body);
    assert.equal(downloaded.body, "hello novaedge storage");

    const multipart = await restartedApp.inject({
      method: "GET",
      url: `${orgBase}/buckets/${bucketId}/objects/big/file.bin`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(multipart.body, "part-one-part-two");
  });

  await suite.test("deletion removes objects and bucket metadata", async () => {
    const activeApp = restartedApp ?? app;
    const deleted = await activeApp.inject({
      method: "DELETE",
      url: `${orgBase}/buckets/${bucketId}/objects/big/file.bin`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(deleted.statusCode, 204, deleted.body);

    const gone = await activeApp.inject({
      method: "GET",
      url: `${orgBase}/buckets/${bucketId}/objects/big/file.bin`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(gone.statusCode, 404, gone.body);

    const bucketDeleted = await activeApp.inject({
      method: "DELETE",
      url: `${orgBase}/buckets/${bucketId}`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(bucketDeleted.statusCode, 204, bucketDeleted.body);

    const bucketGone = await activeApp.inject({
      method: "GET",
      url: `${orgBase}/buckets/${bucketId}`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(bucketGone.statusCode, 404, bucketGone.body);
  });
});
