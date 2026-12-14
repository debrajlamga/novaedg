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
import {
  captureStorageSnapshots,
  periodStartFor,
  previousPeriodStart,
  rollupLagMinutes,
  runAnalyticsRollup,
} from "./analytics-rollup.js";
import { PrismaProxyAnalyticsStorage } from "./proxy-analytics.js";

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

test("Phase 6 Step 1 analytics rollups, telemetry and tenant isolation", async (suite) => {
  const storageDirectory = await mkdtemp(join(tmpdir(), "novaedge-analytics-"));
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

  const suffix = randomUUID().slice(0, 8);
  const owner = await registerUser(app, `analytics-owner-${suffix}@example.test`);
  const outsider = await registerUser(app, `analytics-outsider-${suffix}@example.test`);
  const organizationId = await createOrganization(app, owner.cookie, `Analytics Org ${suffix}`);
  const outsiderOrganizationId = await createOrganization(app, outsider.cookie, `Outsider Org ${suffix}`);

  // A proxy application for traffic rows (FK target).
  const application = await prisma.proxyApplication.create({
    data: {
      organizationId,
      name: "analytics-app",
      slug: `analytics-app-${suffix}`,
      status: "ACTIVE",
    },
  });

  const orgBase = `/api/v1/organizations/${organizationId}/analytics`;
  const currentHour = periodStartFor(new Date(), "HOUR");
  const hour1 = previousPeriodStart(currentHour, "HOUR");
  const hour2 = previousPeriodStart(hour1, "HOUR");

  async function seedMinute(
    bucketAt: Date,
    overrides: Partial<{
      requestCount: bigint;
      outgoingBytes: bigint;
      cacheStatus: string;
      statusCode: number;
    }> = {},
  ): Promise<void> {
    const requestCount = overrides.requestCount ?? 10n;
    await prisma.proxyTrafficMinute.create({
      data: {
        organizationId,
        proxyApplicationId: application.id,
        bucketAt,
        hostname: "example.test",
        method: "GET",
        statusCode: overrides.statusCode ?? 200,
        cacheStatus: overrides.cacheStatus ?? "HIT",
        requestCount,
        incomingBytes: 100n,
        outgoingBytes: overrides.outgoingBytes ?? 1000n,
        originLatencyTotalMs: 50n,
        originLatencyCount: requestCount < 5n ? requestCount : 5n,
        processingLatencyTotalMs: 20n,
        processingLatencyCount: requestCount,
      },
    });
  }

  suite.after(async () => {
    await app.close().catch(() => undefined);
    await prisma.$disconnect();
    await rm(storageDirectory, { recursive: true, force: true });
  });

  await suite.test("rollups aggregate closed hours exactly once (idempotent)", async () => {
    await seedMinute(new Date(hour2.getTime() + 5 * 60_000));
    await seedMinute(new Date(hour2.getTime() + 35 * 60_000), {
      requestCount: 5n,
      outgoingBytes: 500n,
      cacheStatus: "MISS",
    });
    await seedMinute(new Date(hour1.getTime() + 10 * 60_000), {
      requestCount: 7n,
      outgoingBytes: 700n,
      statusCode: 503,
      cacheStatus: "BYPASS",
    });

    const first = await runAnalyticsRollup(prisma, organizationId, "HOUR");
    assert.ok(first.periodsProcessed >= 2, `expected >=2 periods, got ${first.periodsProcessed}`);
    assert.ok(first.rowsUpserted >= 3, `expected >=3 rows, got ${first.rowsUpserted}`);

    const rollups = await prisma.proxyTrafficRollup.findMany({
      where: { organizationId, granularity: "HOUR" },
      orderBy: { periodStart: "asc" },
    });
    const hour2Rows = rollups.filter((row) => row.periodStart.getTime() === hour2.getTime());
    const hour2Requests = hour2Rows.reduce((sum, row) => sum + row.requestCount, 0n);
    assert.equal(hour2Requests, 15n);
    const hour2Bytes = hour2Rows.reduce((sum, row) => sum + row.outgoingBytes, 0n);
    assert.equal(hour2Bytes, 1500n);

    // Re-run: absolute-value upserts must not inflate totals.
    const second = await runAnalyticsRollup(prisma, organizationId, "HOUR");
    assert.ok(second.rowsUpserted >= 3);
    const after = await prisma.proxyTrafficRollup.findMany({
      where: { organizationId, granularity: "HOUR" },
    });
    const afterRequests = after
      .filter((row) => row.periodStart.getTime() === hour2.getTime())
      .reduce((sum, row) => sum + row.requestCount, 0n);
    assert.equal(afterRequests, 15n, "duplicate rollup inflated totals");

    // Meter events emitted exactly once per period+meter.
    const events = await prisma.billingUsageEvent.findMany({
      where: { organizationId, sourceSystem: "analytics-rollup" },
    });
    const keys = events.map((event) => event.eventKey);
    assert.equal(new Set(keys).size, keys.length, "duplicate meter events");
    assert.ok(keys.some((key) => key.endsWith(":bandwidth")));
    assert.ok(keys.some((key) => key.endsWith(":requests")));
  });

  await suite.test("concurrent rollup runs converge without duplication", async () => {
    const [a, b] = await Promise.all([
      runAnalyticsRollup(prisma, organizationId, "HOUR"),
      runAnalyticsRollup(prisma, organizationId, "HOUR"),
    ]);
    assert.ok(a.rowsUpserted >= 0 && b.rowsUpserted >= 0);
    const rollups = await prisma.proxyTrafficRollup.findMany({
      where: { organizationId, granularity: "HOUR" },
    });
    const total = rollups.reduce((sum, row) => sum + row.requestCount, 0n);
    assert.equal(total, 22n, `expected 22 total requests, got ${total}`);
  });

  await suite.test("late-arriving minute rows are picked up on re-run", async () => {
    await seedMinute(new Date(hour2.getTime() + 50 * 60_000), {
      requestCount: 3n,
      outgoingBytes: 300n,
    });
    await runAnalyticsRollup(prisma, organizationId, "HOUR");
    const rollups = await prisma.proxyTrafficRollup.findMany({
      where: { organizationId, granularity: "HOUR", periodStart: hour2 },
    });
    const total = rollups.reduce((sum, row) => sum + row.requestCount, 0n);
    assert.equal(total, 18n);
  });

  await suite.test("retention never deletes minutes without a rollup", async () => {
    const storage = new PrismaProxyAnalyticsStorage(prisma);
    // hour2/hour1 are rolled up: deletable when old enough.
    const deletedRolled = await storage.deleteExpired(new Date(), 100);
    assert.ok(deletedRolled >= 3, `expected rolled minutes deleted, got ${deletedRolled}`);

    // A fresh unrolled minute in a closed hour must survive retention.
    const unrolledHour = previousPeriodStart(hour2, "HOUR");
    await seedMinute(new Date(unrolledHour.getTime() + 15 * 60_000), { requestCount: 4n });
    const deletedUnrolled = await storage.deleteExpired(new Date(), 100);
    const surviving = await prisma.proxyTrafficMinute.count({
      where: { organizationId, bucketAt: { gte: unrolledHour, lt: hour2 } },
    });
    assert.equal(surviving, 1, "unrolled minute was deleted by retention");
    assert.ok(deletedUnrolled >= 0);
  });

  await suite.test("hourly-to-daily compaction persists daily rows and retention is guarded", async () => {
    const { compactHourlyToDaily } = await import("./analytics-rollup.js");
    // Dedicated organization so compaction data never pollutes the
    // main org totals asserted by later subtests.
    const compactOrgId = await createOrganization(app, owner.cookie, `Compaction Org ${suffix}`);
    const compactApp = await prisma.proxyApplication.create({
      data: {
        organizationId: compactOrgId,
        name: "compact-app",
        slug: `compact-app-${suffix}`,
        status: "ACTIVE",
      },
    });
    // Seed a closed day in the past (yesterday) with hourly rollups so
    // compaction has a full day to materialize.
    const yesterday = new Date(Date.now() - 86_400_000);
    const yesterdayStart = periodStartFor(yesterday, "DAY");
    for (const [offsetMinutes, requestCount] of [
      [5, 11n],
      [65, 13n],
    ] as const) {
      await prisma.proxyTrafficMinute.create({
        data: {
          organizationId: compactOrgId,
          proxyApplicationId: compactApp.id,
          bucketAt: new Date(yesterdayStart.getTime() + offsetMinutes * 60_000),
          hostname: "compact.example.test",
          method: "GET",
          statusCode: 200,
          cacheStatus: "HIT",
          requestCount,
          incomingBytes: 100n,
          outgoingBytes: 1000n,
          originLatencyTotalMs: 50n,
          originLatencyCount: 5n,
          processingLatencyTotalMs: 20n,
          processingLatencyCount: requestCount,
        },
      });
    }
    await runAnalyticsRollup(prisma, compactOrgId, "HOUR");
    // Compact with the default 90-day hourly horizon: daily rows are
    // materialized but hourly rows stay. Guarded deletion is proven
    // below with a zero horizon on a separate organization.
    const result = await compactHourlyToDaily(prisma, compactOrgId, {
      hourlyRetentionDays: 90,
      dailyRetentionDays: 400,
    });
    assert.ok(result.daysCompacted >= 1, JSON.stringify(result));
    assert.ok(result.dailyRowsUpserted >= 1, JSON.stringify(result));

    // Daily rows exist for the compacted days and reconcile with the
    // hourly totals that were present before deletion.
    const dailyRows = await prisma.proxyTrafficRollup.findMany({
      where: { organizationId: compactOrgId, granularity: "DAY" },
    });
    assert.ok(dailyRows.length >= 1);
    const dailyTotal = dailyRows.reduce((sum, row) => sum + row.requestCount, 0n);
    assert.ok(dailyTotal >= 24n, `expected daily total >= 24, got ${dailyTotal}`);

    // Re-running compaction is idempotent (no double-count).
    const again = await compactHourlyToDaily(prisma, compactOrgId, {
      hourlyRetentionDays: 90,
      dailyRetentionDays: 400,
    });
    const dailyAfter = await prisma.proxyTrafficRollup.findMany({
      where: { organizationId: compactOrgId, granularity: "DAY" },
    });
    const dailyTotalAfter = dailyAfter.reduce((sum, row) => sum + row.requestCount, 0n);
    assert.equal(dailyTotalAfter, dailyTotal);
    void again;

    // Guarded retention on a separate organization: confirmed hours
    // are deleted, unconfirmed hours (no daily row) survive.
    const guardOrgId = await createOrganization(app, owner.cookie, `Guard Org ${suffix}`);
    const guardApp = await prisma.proxyApplication.create({
      data: {
        organizationId: guardOrgId,
        name: "guard-app",
        slug: `guard-app-${suffix}`,
        status: "ACTIVE",
      },
    });
    await prisma.proxyTrafficMinute.create({
      data: {
        organizationId: guardOrgId,
        proxyApplicationId: guardApp.id,
        bucketAt: new Date(yesterdayStart.getTime() + 5 * 60_000),
        hostname: "guard.example.test",
        method: "GET",
        statusCode: 200,
        cacheStatus: "HIT",
        requestCount: 9n,
        incomingBytes: 100n,
        outgoingBytes: 900n,
        originLatencyTotalMs: 10n,
        originLatencyCount: 9n,
        processingLatencyTotalMs: 5n,
        processingLatencyCount: 9n,
      },
    });
    await runAnalyticsRollup(prisma, guardOrgId, "HOUR");
    const guardResult = await compactHourlyToDaily(prisma, guardOrgId, {
      hourlyRetentionDays: 0,
      dailyRetentionDays: 400,
    });
    assert.ok(guardResult.hourlyRowsDeleted >= 1, JSON.stringify(guardResult));
    const remainingHourly = await prisma.proxyTrafficRollup.count({
      where: { organizationId: guardOrgId, granularity: "HOUR" },
    });
    assert.equal(remainingHourly, 0, "confirmed hourly rows should be deleted after daily compaction");
  });

  await suite.test("latency percentiles estimated from merged buckets; null without data", async () => {
    const { estimateLatencyPercentiles } = await import("./latency-histogram.js");
    // Dedicated org with a known processing-latency distribution:
    // 50 samples at 8ms (bucket <=10), 45 at 80ms (bucket <=100),
    // 5 at 800ms (bucket <=1000). p50=10, p95=100, p99=1000 expected.
    const pctOrgId = await createOrganization(app, owner.cookie, `Percentile Org ${suffix}`);
    const pctApp = await prisma.proxyApplication.create({
      data: {
        organizationId: pctOrgId,
        name: "pct-app",
        slug: `pct-app-${suffix}`,
        status: "ACTIVE",
      },
    });
    const pctHour = previousPeriodStart(periodStartFor(new Date(), "HOUR"), "HOUR");
    const buckets = new Array<bigint>(16).fill(0n);
    buckets[3] = 50n;
    buckets[6] = 45n;
    buckets[9] = 5n;
    await prisma.proxyTrafficMinute.create({
      data: {
        organizationId: pctOrgId,
        proxyApplicationId: pctApp.id,
        bucketAt: new Date(pctHour.getTime() + 5 * 60_000),
        hostname: "pct.example.test",
        method: "GET",
        statusCode: 200,
        cacheStatus: "HIT",
        requestCount: 100n,
        incomingBytes: 100n,
        outgoingBytes: 1000n,
        originLatencyTotalMs: 0n,
        originLatencyCount: 0n,
        processingLatencyTotalMs: 50n * 8n + 45n * 80n + 5n * 800n,
        processingLatencyCount: 100n,
        processingLatencyBuckets: buckets,
      },
    });
    await runAnalyticsRollup(prisma, pctOrgId, "HOUR");

    const rollup = await prisma.proxyTrafficRollup.findFirst({
      where: { organizationId: pctOrgId, granularity: "HOUR" },
    });
    assert.ok(rollup);
    assert.equal(rollup.processingLatencyBuckets.length, 16);
    assert.equal(rollup.processingLatencyBuckets[3], 50n);
    assert.equal(rollup.processingLatencyBuckets[6], 45n);
    assert.equal(rollup.processingLatencyBuckets[9], 5n);
    const estimated = estimateLatencyPercentiles(
      rollup.processingLatencyBuckets.map(Number),
    );
    assert.equal(estimated.p50Ms, 10);
    assert.equal(estimated.p95Ms, 100);
    assert.equal(estimated.p99Ms, 1000);

    // Summary API exposes the same estimates for the range.
    const summary = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${pctOrgId}/analytics/summary?days=1`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(summary.statusCode, 200, summary.body);
    const latency = (summary.json() as JsonBody).traffic as JsonBody;
    const processing = latency.processingLatency as JsonBody;
    assert.equal(processing.p50Ms, 10);
    assert.equal(processing.p95Ms, 100);
    assert.equal(processing.p99Ms, 1000);
    assert.equal(processing.sampleCount, 100);
    assert.equal(processing.estimated, true);

    // Main org rows were seeded without buckets (pre-feature shape):
    // percentiles must be null, never faked zeros.
    const mainSummary = await app.inject({
      method: "GET",
      url: `${orgBase}/summary?days=1`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(mainSummary.statusCode, 200, mainSummary.body);
    const mainLatency = ((mainSummary.json() as JsonBody).traffic as JsonBody)
      .processingLatency as JsonBody;
    assert.equal(mainLatency.p50Ms, null);
    assert.equal(mainLatency.p95Ms, null);
    assert.equal(mainLatency.p99Ms, null);
    assert.equal(mainLatency.sampleCount, 0);
  });

  await suite.test("DNS telemetry writer persists zone/type/rcode counts", async () => {
    const writer = app.dnsAnalyticsWriter;
    writer.record({
      organizationId,
      zoneName: "example.test",
      queryType: "A",
      rcode: "NOERROR",
      timestampMs: Date.now(),
    });
    writer.record({
      organizationId,
      zoneName: "example.test",
      queryType: "AAAA",
      rcode: "SERVFAIL",
      timestampMs: Date.now(),
    });
    writer.record({
      organizationId,
      zoneName: "example.test",
      queryType: "A",
      rcode: "NOERROR",
      timestampMs: Date.now(),
    });
    assert.equal(await writer.flush(), true);

    const rows = await prisma.dnsQueryMinute.findMany({ where: { organizationId } });
    const total = rows.reduce((sum, row) => sum + row.queryCount, 0n);
    assert.equal(total, 3n);
    assert.ok(rows.some((row) => row.queryType === "AAAA" && row.rcode === "SERVFAIL"));
  });

  await suite.test("API usage writer records authenticated requests", async () => {
    // The onResponse hook attributes session requests via the org resolved
    // in onRequest. Make a couple of authenticated calls, then flush.
    const summary = await app.inject({
      method: "GET",
      url: `${orgBase}/summary?days=1`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(summary.statusCode, 200, summary.body);
    assert.equal(await app.apiUsageWriter.flush(), true);
    const rows = await prisma.apiUsageMinute.findMany({ where: { organizationId } });
    assert.ok(rows.length >= 1, "expected API usage rows");
    assert.ok(rows.every((row) => row.requestCount >= 1n));
  });

  await suite.test("storage snapshots and transfers are captured", async () => {
    const bucket = await prisma.storageBucket.create({
      data: { organizationId, name: "analytics-bucket", createdById: owner.userId },
    });
    await prisma.storageObject.create({
      data: {
        organizationId,
        bucketId: bucket.id,
        key: "a.txt",
        nativeObjectId: "a".repeat(64),
        generation: 1,
        fencingToken: 1,
        sizeBytes: 123n,
        sha256: "b".repeat(64),
        etag: "\"b\"",
        isLatest: true,
      },
    });
    const capturedAt = periodStartFor(new Date(), "HOUR");
    const captured = await captureStorageSnapshots(prisma, organizationId, capturedAt);
    assert.ok(captured >= 1);
    // Idempotent re-capture.
    await captureStorageSnapshots(prisma, organizationId, capturedAt);
    const snapshots = await prisma.storageUsageSnapshot.findMany({
      where: { organizationId, bucketId: bucket.id, capturedAt },
    });
    assert.equal(snapshots.length, 1);
    assert.equal(snapshots[0]!.totalBytes, 123n);

    app.storageTransferWriter.record({
      organizationId,
      bucketId: bucket.id,
      operation: "PUT",
      bytes: 456,
      timestampMs: Date.now(),
    });
    assert.equal(await app.storageTransferWriter.flush(), true);
    const transfers = await prisma.storageTransferMinute.findMany({
      where: { organizationId, bucketId: bucket.id },
    });
    assert.equal(transfers.length, 1);
    assert.equal(transfers[0]!.bytesTotal, 456n);
  });

  await suite.test("analytics APIs serve rollup-backed history and CSV", async () => {
    const summary = await app.inject({
      method: "GET",
      url: `${orgBase}/summary?days=1`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(summary.statusCode, 200, summary.body);
    const summaryBody = (summary.json() as JsonBody).traffic as JsonBody;
    // hour2: 10 HIT + 5 MISS + 3 HIT (late) = 18; hour1: 7 BYPASS. Total 25.
    assert.equal(summaryBody.requests, "25");
    assert.equal(summaryBody.cacheHits, "13");
    assert.equal(summaryBody.cacheMisses, "5");

    const traffic = await app.inject({
      method: "GET",
      url: `${orgBase}/traffic?days=1&granularity=HOUR`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(traffic.statusCode, 200, traffic.body);
    const series = ((traffic.json() as JsonBody).series as JsonBody[]);
    assert.ok(series.length >= 2);

    const csv = await app.inject({
      method: "GET",
      url: `${orgBase}/traffic.csv?days=1`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(csv.statusCode, 200, csv.body);
    assert.ok(csv.headers["content-type"]?.includes("text/csv"));
    assert.ok(csv.body.startsWith("periodStart,requests,"));
    assert.ok(csv.body.includes(hour2.toISOString()));

    const dns = await app.inject({
      method: "GET",
      url: `${orgBase}/dns?days=1`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(dns.statusCode, 200, dns.body);
    const byZone = ((dns.json() as JsonBody).byZone as JsonBody[]);
    assert.equal(byZone[0]?.zoneName, "example.test");
    assert.equal(byZone[0]?.queries, "3");
  });

  await suite.test("tenant isolation and RBAC on analytics APIs", async () => {
    const foreign = await app.inject({
      method: "GET",
      url: `${orgBase}/summary?days=1`,
      headers: { cookie: outsider.cookie, origin },
    });
    assert.equal(foreign.statusCode, 404, foreign.body);

    const anonymous = await app.inject({
      method: "GET",
      url: `${orgBase}/summary?days=1`,
      headers: { origin },
    });
    assert.equal(anonymous.statusCode, 401, anonymous.body);

    const foreignOrgSummary = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${outsiderOrganizationId}/analytics/summary?days=1`,
      headers: { cookie: outsider.cookie, origin },
    });
    assert.equal(foreignOrgSummary.statusCode, 200, foreignOrgSummary.body);
    const foreignTraffic = (foreignOrgSummary.json() as JsonBody).traffic as JsonBody;
    assert.equal(foreignTraffic.requests, "0", "cross-tenant data leaked");

    // Rollup trigger requires elevated role: outsider is not a member.
    const foreignRollup = await app.inject({
      method: "POST",
      url: `${orgBase}/rollup`,
      headers: { cookie: outsider.cookie, origin },
      payload: { granularity: "HOUR" },
    });
    assert.equal(foreignRollup.statusCode, 404, foreignRollup.body);

    // Owner can trigger; audit entry written.
    const triggered = await app.inject({
      method: "POST",
      url: `${orgBase}/rollup`,
      headers: { cookie: owner.cookie, origin },
      payload: { granularity: "HOUR" },
    });
    assert.equal(triggered.statusCode, 200, triggered.body);
    const audit = await prisma.auditLog.findFirst({
      where: { organizationId, action: "analytics.rollup.run" },
    });
    assert.ok(audit, "rollup trigger was not audited");
  });

  await suite.test("range validation rejects unbounded and inverted ranges", async () => {
    const inverted = await app.inject({
      method: "GET",
      url: `${orgBase}/summary?from=2026-12-18T00:00:00.000Z&to=2026-12-17T00:00:00.000Z`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(inverted.statusCode, 400, inverted.body);

    const tooWide = await app.inject({
      method: "GET",
      url: `${orgBase}/summary?from=2026-01-01T00:00:00.000Z&to=2026-12-18T00:00:00.000Z`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(tooWide.statusCode, 400, tooWide.body);

    const future = await app.inject({
      method: "GET",
      url: `${orgBase}/summary?from=2026-12-18T00:00:00.000Z&to=2999-01-01T00:00:00.000Z`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(future.statusCode, 400, future.body);
  });

  await suite.test("rollup lag is reported and clears after processing", async () => {
    const lagBefore = await rollupLagMinutes(prisma, organizationId);
    assert.ok(lagBefore === null || lagBefore >= 0);
    await runAnalyticsRollup(prisma, organizationId, "HOUR");
    const lagAfter = await rollupLagMinutes(prisma, organizationId);
    // After processing all closed hours, lag is 0 (current hour excluded).
    assert.equal(lagAfter, 0);
  });

  await suite.test("data persists across a full application restart", async () => {
    await app.close();
    const restarted = createAppServer(config, prisma);
    await restarted.ready();
    try {
      const summary = await restarted.inject({
        method: "GET",
        url: `${orgBase}/summary?days=1`,
        headers: { cookie: owner.cookie, origin },
      });
      assert.equal(summary.statusCode, 200, summary.body);
      const traffic = (summary.json() as JsonBody).traffic as JsonBody;
      // 25 (hours 1–2) + 4 (retention-guard seed, rolled up by the lag
      // subtest) = 29 persisted requests survive the restart.
      assert.equal(traffic.requests, "29");
    } finally {
      await restarted.close();
    }
  });
});
