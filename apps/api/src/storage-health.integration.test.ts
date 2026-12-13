import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash, randomUUID } from "node:crypto";
import { Readable } from "node:stream";
import test from "node:test";
import { createAppServer } from "./app.js";
import { createPrismaClient } from "./database.js";
import { readConfig } from "./config.js";
import {
  getTestDatabaseUrl,
  verifyTestDatabaseIdentity,
} from "./test-database-safety.js";
import { SupportAgentRole } from "./generated/prisma/client.js";
import {
  collectStorageHealth,
  runFullIntegrityScan,
  runIntegrityScanBatch,
  startIntegrityScan,
  storageHealthLagMinutes,
  type StorageHealthContext,
} from "./storage-health.js";
import { evaluateAlertRule, defaultSignalContext } from "./alerting.js";
import { measureSignal } from "./alerting-signals.js";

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
    headers: { origin },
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
    payload: {
      name,
      slug: `${name.toLowerCase().replace(/[^a-z0-9]+/gu, "-")}-${randomUUID().slice(0, 6)}`,
    },
  });
  assert.equal(created.statusCode, 201, created.body);
  return (created.json() as { organization: { id: string } }).organization.id;
}

test("Phase 6 Step 5 storage health, integrity scanning and staff APIs", async (suite) => {
  const storageDirectory = await mkdtemp(join(tmpdir(), "novaedge-storage-health-"));
  const config = readConfig({
    ...process.env,
    NODE_ENV: "test",
    EMAIL_VERIFICATION_REQUIRED: "false",
    DATABASE_URL: getTestDatabaseUrl(),
    JWT_SECRET: process.env.JWT_SECRET ?? "test-only-secret-that-is-at-least-32-bytes",
    CORS_ORIGINS: origin,
    STORAGE_DIRECTORY: storageDirectory,
  });
  const prisma = createPrismaClient(config.databaseUrl);
  await prisma.$connect();
  await verifyTestDatabaseIdentity(prisma, config.databaseUrl);

  const app = createAppServer(config, prisma);
  await app.ready();
  assert.ok(app.customerStorage, "expected customer storage configured");

  const suffix = randomUUID().slice(0, 8);
  const owner = await registerUser(app, `shealth-owner-${suffix}@example.test`);
  const outsider = await registerUser(app, `shealth-outsider-${suffix}@example.test`);
  const staff = await registerUser(app, `shealth-staff-${suffix}@example.test`);
  await prisma.supportAgent.create({
    data: { userId: staff.userId, role: SupportAgentRole.ADMIN },
  });
  const organizationId = await createOrganization(app, owner.cookie, `SHealth Org ${suffix}`);
  const outsiderOrganizationId = await createOrganization(app, outsider.cookie, `SHealth Outsider ${suffix}`);

  const context: StorageHealthContext = {
    prisma,
    storage: app.customerStorage,
    storageDirectory,
    storageMaximumBytes: config.storageMaximumBytes,
  };

  const bucketResponse = await app.inject({
    method: "POST",
    url: `/api/v1/organizations/${organizationId}/storage/buckets`,
    headers: { cookie: owner.cookie, origin },
    payload: { name: "health-box" },
  });
  assert.equal(bucketResponse.statusCode, 201, bucketResponse.body);
  const bucketId = ((bucketResponse.json() as JsonBody).bucket as JsonBody).id as string;

  async function putRealObject(key: string, body: string): Promise<string> {
    const view = await app.customerStorage!.putObject({
      organizationId,
      bucketId,
      key,
      body: Readable.from([Buffer.from(body)]),
      contentType: "text/plain",
      requestId: `test-${randomUUID()}`,
    });
    return view.id;
  }

  suite.after(async () => {
    await app.close().catch(() => undefined);
    await prisma.$disconnect();
    await rm(storageDirectory, { recursive: true, force: true });
  });

  await suite.test("health collection measures availability and capacity accurately", async () => {
    await putRealObject("hello.txt", "hello storage health");
    const result = await collectStorageHealth(context, { trigger: "test" });
    assert.equal(result.available, true);
    assert.ok(result.utilizationPercent !== null && result.utilizationPercent >= 0);
    assert.equal(result.replicationStatus, "NOT_WIRED_SINGLE_NODE");
    const snapshot = await prisma.storageHealthSnapshot.findUnique({
      where: { id: result.snapshotId },
    });
    assert.ok(snapshot);
    assert.equal(snapshot!.available, true);
    assert.ok(Number(snapshot!.usedBytes) > 0, "expected used bytes from real object");
    assert.ok(Number(snapshot!.dbObjectCount) >= 1);
    assert.ok(Number(snapshot!.dbTotalBytes) > 0);
    const lag = await storageHealthLagMinutes(prisma);
    assert.ok(lag !== null && lag >= 0 && lag < 5);
  });

  await suite.test("integrity scan verifies real objects end-to-end", async () => {
    const result = await runFullIntegrityScan(context, { trigger: "test", batchSize: 2 });
    assert.equal(result.status, "COMPLETED");
    assert.ok(result.scannedCount >= 1);
    assert.equal(result.verifiedCount, result.scannedCount);
    assert.equal(result.corruptCount, 0);
    assert.equal(result.missingCount, 0);
    assert.equal(result.metadataMismatchCount, 0);
  });

  await suite.test("corruption is detected without destructive repair", async () => {
    const objectId = await putRealObject("victim.txt", "original-content-for-corruption");
    const row = await prisma.storageObject.findUniqueOrThrow({ where: { id: objectId } });
    const metadata = await app.customerStorage!.store.get(
      organizationId,
      bucketId,
      row.nativeObjectId,
    );
    const bodyPath = metadata.bodyPath!;
    assert.ok(bodyPath);
    await writeFile(bodyPath, "tampered-content-that-differs");

    const result = await runFullIntegrityScan(context, { trigger: "test", batchSize: 2 });
    assert.ok(result.corruptCount >= 1, `expected corruption, got ${JSON.stringify(result)}`);
    const findings = await prisma.storageIntegrityFinding.findMany({
      where: { objectId, kind: "CORRUPT_BODY" },
    });
    assert.ok(findings.length >= 1);
    // Read-only: the tampered body is untouched (no auto-repair).
    const { readFile } = await import("node:fs/promises");
    const after = await readFile(bodyPath, "utf8");
    assert.equal(after, "tampered-content-that-differs");
  });

  await suite.test("missing native objects are detected", async () => {
    const objectId = await putRealObject("gone.txt", "will-be-deleted-natively");
    const row = await prisma.storageObject.findUniqueOrThrow({ where: { id: objectId } });
    const metadata = await app.customerStorage!.store.get(
      organizationId,
      bucketId,
      row.nativeObjectId,
    );
    await rm(metadata.bodyPath!, { force: true });
    const result = await runFullIntegrityScan(context, { trigger: "test", batchSize: 2 });
    assert.ok(result.missingCount >= 1, `expected missing, got ${JSON.stringify(result)}`);
    const findings = await prisma.storageIntegrityFinding.findMany({
      where: { objectId, kind: "MISSING_BODY" },
    });
    assert.ok(findings.length >= 1);
  });

  await suite.test("health snapshot derives missing/mismatch counts from latest scan (L5-05)", async () => {
    // The preceding subtests left a completed scan with missing >= 1
    // and mismatch >= 1 findings. A fresh health snapshot must carry
    // those authoritative counts, not the structural placeholder.
    const latestScan = await prisma.storageIntegrityScan.findFirst({
      where: { status: "COMPLETED", completedAt: { not: null } },
      orderBy: { completedAt: "desc" },
    });
    assert.ok(latestScan, "expected a completed scan from earlier subtests");
    const result = await collectStorageHealth(context, { trigger: "test" });
    assert.equal(result.missingObjectCount, latestScan!.missingCount);
    assert.equal(result.metadataMismatchCount, latestScan!.metadataMismatchCount);
    const snapshot = await prisma.storageHealthSnapshot.findUnique({
      where: { id: result.snapshotId },
    });
    assert.equal(Number(snapshot!.missingObjectCount), latestScan!.missingCount);
    assert.equal(Number(snapshot!.metadataMismatchCount), latestScan!.metadataMismatchCount);
  });

  await suite.test("orphan native bodies without DB rows are detected (L5-02)", async () => {
    // Write a native object directly, bypassing customer-storage, so
    // no StorageObject row exists for it.
    const { objectIdFor } = await import("./native-object-store.js");
    const orphanBody = Buffer.from("orphan-body-content");
    const entryHash = createHash("sha256").update(`orphan-${randomUUID()}`).digest("hex");
    const orphanNativeId = objectIdFor(organizationId, bucketId, entryHash);
    await app.customerStorage!.store.putStream(
      {
        version: 1,
        objectId: orphanNativeId,
        organizationId,
        applicationId: bucketId,
        entryHash,
        hostname: "test-host",
        requestTarget: `/v1/objects/${organizationId}/${bucketId}/${orphanNativeId}`,
        bodySha256: createHash("sha256").update(orphanBody).digest("hex"),
        bodyLength: orphanBody.length,
        generation: 1,
        fencingToken: 1,
        expiresAt: Date.now() + 3_600_000,
        state: "STORED",
      },
      Readable.from([orphanBody]),
    );
    const result = await runFullIntegrityScan(context, { trigger: "test", batchSize: 2 });
    assert.ok(result.orphanCount >= 1, `expected orphan, got ${JSON.stringify(result)}`);
    const findings = await prisma.storageIntegrityFinding.findMany({
      where: { nativeObjectId: orphanNativeId, kind: "ORPHAN_BODY" },
    });
    assert.equal(findings.length, 1);
    // Read-only: the orphan body is untouched by the scan.
    const stillThere = await app.customerStorage!.store.verify(organizationId, bucketId, orphanNativeId);
    assert.equal(stillThere.bodySha256, createHash("sha256").update(orphanBody).digest("hex"));
  });

  await suite.test("old scan findings are pruned by retention (L5-08)", async () => {
    const { pruneIntegrityFindings } = await import("./storage-health.js");
    // Synthetic old completed scan with findings (deterministic —
    // the suite's earliest real scans may legitimately have none).
    const oldScan = await prisma.storageIntegrityScan.create({
      data: {
        trigger: "test",
        status: "COMPLETED",
        scannedCount: 2,
        corruptCount: 2,
        completedAt: new Date(Date.now() - 120 * 86_400_000),
      },
    });
    for (let i = 0; i < 2; i += 1) {
      await prisma.storageIntegrityFinding.create({
        data: {
          scanId: oldScan.id,
          organizationId,
          bucketId,
          objectId: randomUUID(),
          nativeObjectId: "c".repeat(64),
          kind: "CORRUPT_BODY",
          detail: "retention test",
        },
      });
    }
    const pruned = await pruneIntegrityFindings(prisma, 90);
    assert.ok(pruned >= 2, `expected old findings pruned, got ${pruned}`);
    const remaining = await prisma.storageIntegrityFinding.count({ where: { scanId: oldScan.id } });
    assert.equal(remaining, 0);
    // Scan summary row retained as history.
    const scanStillThere = await prisma.storageIntegrityScan.findUnique({ where: { id: oldScan.id } });
    assert.ok(scanStillThere, "scan summary must be retained");
  });

  await suite.test("metadata mismatches between DB and native store are detected", async () => {
    const objectId = await putRealObject("meta.txt", "metadata-check-content");
    await prisma.storageObject.update({
      where: { id: objectId },
      data: { sha256: "0".repeat(64) },
    });
    const result = await runFullIntegrityScan(context, { trigger: "test", batchSize: 2 });
    assert.ok(
      result.metadataMismatchCount >= 1,
      `expected mismatch, got ${JSON.stringify(result)}`,
    );
  });

  await suite.test("scans are resumable across batches and restarts", async () => {
    for (let i = 0; i < 3; i += 1) {
      await putRealObject(`resume-${i}.txt`, `resume-content-${i}`);
    }
    const scanId = await startIntegrityScan(prisma, { trigger: "test", batchSize: 1 });
    const first = await runIntegrityScanBatch(context, scanId, { maxBatches: 1 });
    assert.equal(first.status, "RUNNING");
    assert.ok(first.scannedCount >= 1);
    // Simulate worker restart: resume from persisted cursor.
    const resumed = await runIntegrityScanBatch(context, scanId, { maxBatches: 100 });
    assert.equal(resumed.status, "COMPLETED");
    assert.ok(resumed.scannedCount > first.scannedCount);
    const scan = await prisma.storageIntegrityScan.findUnique({ where: { id: scanId } });
    assert.equal(scan?.status, "COMPLETED");
    assert.ok(scan?.completedAt);
  });

  await suite.test("concurrent scans do not corrupt each other's findings", async () => {
    const [a, b] = await Promise.all([
      runFullIntegrityScan(context, { trigger: "test", batchSize: 2 }),
      runFullIntegrityScan(context, { trigger: "test", batchSize: 2 }),
    ]);
    assert.equal(a.status, "COMPLETED");
    assert.equal(b.status, "COMPLETED");
    assert.equal(a.scannedCount, b.scannedCount);
  });

  await suite.test("multipart and versioning health are measured", async () => {
    // Stale INITIATED multipart (backdated) must be counted.
    await prisma.storageMultipartUpload.create({
      data: {
        organizationId,
        bucketId,
        nativeUploadId: "a".repeat(64),
        key: "stale.bin",
        status: "INITIATED",
        contentType: "application/octet-stream",
        createdAt: new Date(Date.now() - 48 * 3_600_000),
      },
    });
    const result = await collectStorageHealth(context, { trigger: "test" });
    assert.ok(result.interruptedMultipartCount >= 1);
    const snapshot = await prisma.storageHealthSnapshot.findUnique({
      where: { id: result.snapshotId },
    });
    assert.ok(Number(snapshot!.staleMultipartCount) >= 1);
    assert.ok(Number(snapshot!.versionInconsistentCount) >= 0);
  });

  await suite.test("alerting integration fires on corruption and missing objects", async () => {
    await collectStorageHealth(context, { trigger: "test" });
    const signalContext = defaultSignalContext(app);
    const missing = await measureSignal(signalContext, "storage_missing_objects", null);
    assert.equal(missing.available, true);
    if (missing.available) assert.ok(missing.value >= 1);
    const unavailable = await measureSignal(signalContext, "storage_unavailable", null);
    assert.equal(unavailable.available, true);
    if (unavailable.available) assert.equal(unavailable.value, 0);

    const rule = await prisma.alertRule.create({
      data: {
        organizationId: null,
        scope: "PLATFORM",
        name: "storage-missing-test",
        signal: "storage_missing_objects",
        comparator: "GT",
        threshold: 0,
        severity: "CRITICAL",
        notify: false,
        createdById: staff.userId,
      },
    });
    const evaluated = await evaluateAlertRule(app, rule.id, signalContext);
    assert.equal(evaluated.incidentStatus, "FIRING");
  });

  await suite.test("staff APIs enforce RBAC and hide internals from customers", async () => {
    const summary = await app.inject({
      method: "GET",
      url: "/api/v1/platform/storage-health/summary",
      headers: { cookie: staff.cookie, origin },
    });
    assert.equal(summary.statusCode, 200, summary.body);
    const body = summary.json() as JsonBody;
    assert.ok(body.snapshot, "expected snapshot");
    assert.equal((body.snapshot as JsonBody).replicationStatus, "NOT_WIRED_SINGLE_NODE");

    const customerView = await app.inject({
      method: "GET",
      url: "/api/v1/platform/storage-health/summary",
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(customerView.statusCode, 403, customerView.body);

    const anonymous = await app.inject({
      method: "GET",
      url: "/api/v1/platform/storage-health/summary",
      headers: { origin },
    });
    assert.equal(anonymous.statusCode, 401, anonymous.body);

    const collected = await app.inject({
      method: "POST",
      url: "/api/v1/platform/storage-health/collect",
      headers: { cookie: staff.cookie, origin },
      payload: {},
    });
    assert.equal(collected.statusCode, 200, collected.body);
    const audit = await prisma.auditLog.findFirst({
      where: { action: "storage_health.collection_run" },
    });
    assert.ok(audit, "collection was not audited");

    const scanned = await app.inject({
      method: "POST",
      url: "/api/v1/platform/storage-health/scans",
      headers: { cookie: staff.cookie, origin },
      payload: { batchSize: 2, maxBatches: 5 },
    });
    assert.equal(scanned.statusCode, 201, scanned.body);
    const scanAudit = await prisma.auditLog.findFirst({
      where: { action: "storage_health.integrity_scan_run" },
    });
    assert.ok(scanAudit, "scan was not audited");

    const findings = await app.inject({
      method: "GET",
      url: "/api/v1/platform/storage-health/findings?limit=50",
      headers: { cookie: staff.cookie, origin },
    });
    assert.equal(findings.statusCode, 200, findings.body);
    const findingRows = (findings.json() as JsonBody).findings as JsonBody[];
    assert.ok(findingRows.length >= 1);
    // Findings must never expose filesystem paths.
    for (const row of findingRows) {
      assert.ok(!JSON.stringify(row).includes(storageDirectory), "finding leaked a filesystem path");
    }
    void outsiderOrganizationId;
  });

  await suite.test("superseded generations are verified and tombstoned rows counted (L5-03)", async () => {
    // Two generations of one key: v1 becomes superseded (isLatest=false,
    // deletedAt=null) with its native body still STORED and
    // rollback-able. The scan must verify it and count it separately.
    // Superseded (non-tombstoned) generations only exist when bucket
    // versioning is enabled; without it the previous generation is
    // tombstoned on overwrite.
    const versionedBucketResponse = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/storage/buckets`,
      headers: { cookie: owner.cookie, origin },
      payload: { name: "health-versioned", versioningEnabled: true },
    });
    assert.equal(versionedBucketResponse.statusCode, 201, versionedBucketResponse.body);
    const versionedBucketId = ((versionedBucketResponse.json() as JsonBody).bucket as JsonBody).id as string;
    async function putVersionedObject(body: string): Promise<string> {
      const view = await app.customerStorage!.putObject({
        organizationId,
        bucketId: versionedBucketId,
        key: "versioned.txt",
        body: Readable.from([Buffer.from(body)]),
        contentType: "text/plain",
        requestId: `test-${randomUUID()}`,
      });
      return view.id;
    }
    const firstId = await putVersionedObject("generation-one-body");
    const secondId = await putVersionedObject("generation-two-body-longer");
    assert.notEqual(firstId, secondId);
    const firstRow = await prisma.storageObject.findUniqueOrThrow({ where: { id: firstId } });
    assert.equal(firstRow.isLatest, false);
    assert.equal(firstRow.deletedAt, null);

    const clean = await runFullIntegrityScan(context, { trigger: "test", batchSize: 2 });
    assert.equal(clean.status, "COMPLETED");
    assert.ok(clean.supersededScannedCount >= 1, `expected superseded scanned, got ${JSON.stringify(clean)}`);
    assert.ok(clean.supersededVerifiedCount >= 1, `expected superseded verified, got ${JSON.stringify(clean)}`);

    // Corrupt the superseded body: the next scan must flag that exact
    // generation with a superseded detail suffix (read-only, no repair).
    const firstMeta = await app.customerStorage!.store.get(
      organizationId,
      versionedBucketId,
      firstRow.nativeObjectId,
    );
    assert.ok(firstMeta.bodyPath);
    await writeFile(firstMeta.bodyPath!, "tampered-superseded-body");
    const dirty = await runFullIntegrityScan(context, { trigger: "test", batchSize: 2 });
    assert.ok(dirty.corruptCount >= 1, `expected corruption, got ${JSON.stringify(dirty)}`);
    const findings = await prisma.storageIntegrityFinding.findMany({
      where: { objectId: firstId, kind: "CORRUPT_BODY" },
    });
    assert.ok(findings.length >= 1);
    assert.ok(
      findings.some((f) => (f.detail ?? "").includes("superseded generation")),
      "expected superseded generation detail suffix",
    );

    // Deleting the key tombstones every generation: scans count them
    // as tombstoned and never body-verify them.
    await app.customerStorage!.deleteObject(organizationId, versionedBucketId, "versioned.txt");
    const afterDelete = await runFullIntegrityScan(context, { trigger: "test", batchSize: 2 });
    assert.equal(afterDelete.status, "COMPLETED");
    assert.ok(afterDelete.tombstonedCount >= 2, `expected tombstoned counted, got ${JSON.stringify(afterDelete)}`);
    const tombstonedFindings = await prisma.storageIntegrityFinding.findMany({
      where: { scanId: afterDelete.scanId, objectId: { in: [firstId, secondId] } },
    });
    assert.equal(tombstonedFindings.length, 0);
  });

  await suite.test("health and scan state persist across a full application restart", async () => {
    const before = await prisma.storageHealthSnapshot.count();
    assert.ok(before >= 1);
    await app.close();
    const restarted = createAppServer(config, prisma);
    await restarted.ready();
    try {
      const summary = await restarted.inject({
        method: "GET",
        url: "/api/v1/platform/storage-health/summary",
        headers: { cookie: staff.cookie, origin },
      });
      assert.equal(summary.statusCode, 200, summary.body);
      assert.ok((summary.json() as JsonBody).snapshot, "expected persisted snapshot after restart");
      const scans = await restarted.inject({
        method: "GET",
        url: "/api/v1/platform/storage-health/scans?limit=5",
        headers: { cookie: staff.cookie, origin },
      });
      assert.equal(scans.statusCode, 200, scans.body);
      assert.ok(((scans.json() as JsonBody).scans as unknown[]).length >= 1);
    } finally {
      await restarted.close();
    }
  });
});
