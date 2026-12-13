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
  periodStartFor,
  previousPeriodStart,
  runAnalyticsRollup,
} from "./analytics-rollup.js";
import {
  BILLING_METER_SOURCE_SYSTEM,
  meterEventKey,
  meterLagMinutes,
  syncBillingMetersForOrganization,
  syncStorageConsumptionMeter,
} from "./billing-meter-sync.js";
import { reconcileOrganizationUsage } from "./billing-reconciliation.js";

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

test("Phase 6 Step 2 billing-meter writers, reconciliation and tenant isolation", async (suite) => {
  const storageDirectory = await mkdtemp(join(tmpdir(), "novaedge-billing-meters-"));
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
  const owner = await registerUser(app, `meters-owner-${suffix}@example.test`);
  const outsider = await registerUser(app, `meters-outsider-${suffix}@example.test`);
  const organizationId = await createOrganization(app, owner.cookie, `Meters Org ${suffix}`);
  const outsiderOrganizationId = await createOrganization(app, outsider.cookie, `Meters Outsider ${suffix}`);

  const application = await prisma.proxyApplication.create({
    data: {
      organizationId,
      name: "meters-app",
      slug: `meters-app-${suffix}`,
      status: "ACTIVE",
    },
  });
  const bucket = await prisma.storageBucket.create({
    data: { organizationId, name: "meters-bucket", createdById: owner.userId },
  });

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

  async function seedTelemetry(): Promise<void> {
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
    await runAnalyticsRollup(prisma, organizationId, "HOUR");

    await prisma.dnsQueryMinute.createMany({
      data: [
        {
          organizationId,
          zoneName: "example.test",
          bucketAt: new Date(hour2.getTime() + 2 * 60_000),
          queryType: "A",
          rcode: "NOERROR",
          queryCount: 2n,
        },
        {
          organizationId,
          zoneName: "example.test",
          bucketAt: new Date(hour2.getTime() + 3 * 60_000),
          queryType: "AAAA",
          rcode: "SERVFAIL",
          queryCount: 1n,
        },
      ],
    });
    await prisma.apiUsageMinute.create({
      data: {
        organizationId,
        bucketAt: new Date(hour2.getTime() + 4 * 60_000),
        routeGroup: "api.v1.organizations",
        method: "GET",
        statusClass: "2xx",
        requestCount: 4n,
        latencyTotalMs: 40n,
        latencyCount: 4n,
      },
    });
    await prisma.storageTransferMinute.createMany({
      data: [
        {
          organizationId,
          bucketId: bucket.id,
          bucketAt: new Date(hour2.getTime() + 6 * 60_000),
          operation: "PUT",
          requestCount: 1n,
          bytesTotal: 456n,
        },
        {
          organizationId,
          bucketId: bucket.id,
          bucketAt: new Date(hour2.getTime() + 7 * 60_000),
          operation: "GET",
          requestCount: 2n,
          bytesTotal: 900n,
        },
        {
          organizationId,
          bucketId: bucket.id,
          bucketAt: new Date(hour2.getTime() + 8 * 60_000),
          operation: "DELETE",
          requestCount: 1n,
          bytesTotal: 111n,
        },
      ],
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
  }

  async function managedEvents(): Promise<Array<{ meter: string; eventKey: string; quantity: { toString(): string } }>> {
    return prisma.billingUsageEvent.findMany({
      where: { organizationId, sourceSystem: BILLING_METER_SOURCE_SYSTEM },
      select: { meter: true, eventKey: true, quantity: true },
      orderBy: { eventKey: "asc" },
    });
  }

  suite.after(async () => {
    await app.close().catch(() => undefined);
    await prisma.$disconnect();
    await rm(storageDirectory, { recursive: true, force: true });
  });

  await suite.test("all supported categories emit exact meter quantities", async () => {
    await seedTelemetry();
    const result = await syncBillingMetersForOrganization(prisma, organizationId, {
      trigger: "test",
    });
    assert.ok(result.periodsProcessed >= 2, `expected >=2 periods, got ${result.periodsProcessed}`);
    assert.ok(result.eventsCreated >= 8, `expected >=8 events, got ${result.eventsCreated}`);

    const events = await managedEvents();
    const byKey = new Map(events.map((event) => [event.eventKey, event]));
    const expectQty = (key: string, quantity: string): void => {
      const event = byKey.get(key);
      assert.ok(event, `missing event ${key}`);
      assert.equal(event.quantity.toString(), quantity, `wrong quantity for ${key}`);
    };
    expectQty(meterEventKey("HOUR", hour2, "bandwidth"), "1500");
    expectQty(meterEventKey("HOUR", hour2, "requests"), "15");
    expectQty(meterEventKey("HOUR", hour1, "bandwidth"), "700");
    expectQty(meterEventKey("HOUR", hour1, "requests"), "7");
    expectQty(meterEventKey("HOUR", hour2, "dns-queries"), "3");
    expectQty(meterEventKey("HOUR", hour2, "api-requests"), "4");
    expectQty(meterEventKey("HOUR", hour2, "storage-upload"), "456");
    expectQty(meterEventKey("HOUR", hour2, "storage-download"), "900");
    // DELETE bytes are not upload/download bandwidth and must not appear.
    assert.equal(
      events.some((event) => event.quantity.toString() === "111"),
      false,
      "DELETE bytes leaked into transfer meters",
    );
    const run = await prisma.billingMeterSyncRun.findUnique({ where: { id: result.runId } });
    assert.equal(run?.status, "SUCCEEDED");
  });

  await suite.test("duplicate processing cannot inflate usage", async () => {
    const before = await managedEvents();
    const again = await syncBillingMetersForOrganization(prisma, organizationId, {
      trigger: "test",
    });
    assert.equal(again.eventsCreated, 0);
    assert.equal(again.eventsUpdated, 0);
    assert.ok(again.eventsUnchanged >= 8);
    const after = await managedEvents();
    assert.equal(after.length, before.length);
    assert.deepEqual(
      after.map((event) => `${event.eventKey}=${event.quantity.toString()}`),
      before.map((event) => `${event.eventKey}=${event.quantity.toString()}`),
    );
    // The unique (organizationId, eventKey) constraint rejects duplicates.
    const first = after[0]!;
    await assert.rejects(
      prisma.billingUsageEvent.create({
        data: {
          organizationId,
          meter: "CDN_BANDWIDTH",
          eventKey: first.eventKey,
          quantity: 999,
          unit: "bytes",
          occurredAt: hour2,
          sourceSystem: BILLING_METER_SOURCE_SYSTEM,
        },
      }),
    );
  });

  await suite.test("concurrent workers converge without duplication", async () => {
    const [a, b] = await Promise.all([
      syncBillingMetersForOrganization(prisma, organizationId, { trigger: "test" }),
      syncBillingMetersForOrganization(prisma, organizationId, { trigger: "test" }),
    ]);
    assert.ok(a.periodsProcessed >= 2 && b.periodsProcessed >= 2);
    const events = await managedEvents();
    const keys = events.map((event) => event.eventKey);
    assert.equal(new Set(keys).size, keys.length, "concurrent runs duplicated events");
    const bandwidth = events.find(
      (event) => event.eventKey === meterEventKey("HOUR", hour2, "bandwidth"),
    );
    assert.equal(bandwidth?.quantity.toString(), "1500");
  });

  await suite.test("late telemetry updates the existing event in place", async () => {
    await seedMinute(new Date(hour2.getTime() + 50 * 60_000), {
      requestCount: 3n,
      outgoingBytes: 300n,
    });
    await runAnalyticsRollup(prisma, organizationId, "HOUR");
    const result = await syncBillingMetersForOrganization(prisma, organizationId, {
      trigger: "test",
    });
    assert.ok(result.eventsUpdated >= 2, `expected updates, got ${JSON.stringify(result)}`);
    const events = await managedEvents();
    const byKey = new Map(events.map((event) => [event.eventKey, event.quantity.toString()]));
    assert.equal(byKey.get(meterEventKey("HOUR", hour2, "bandwidth")), "1800");
    assert.equal(byKey.get(meterEventKey("HOUR", hour2, "requests")), "18");
    // Still exactly one event per key.
    assert.equal(new Set(events.map((event) => event.eventKey)).size, events.length);
  });

  await suite.test("storage consumption meter tracks current object bytes", async () => {
    const capturedAt = new Date(hour1.getTime() + 30 * 60_000);
    const first = await syncStorageConsumptionMeter(prisma, organizationId, capturedAt);
    assert.equal(first.created, true);
    const again = await syncStorageConsumptionMeter(prisma, organizationId, capturedAt);
    assert.equal(again.created, false);
    const events = await prisma.billingUsageEvent.findMany({
      where: {
        organizationId,
        meter: "STORAGE",
        sourceSystem: BILLING_METER_SOURCE_SYSTEM,
      },
    });
    assert.equal(events.length, 1);
    assert.equal(events[0]!.quantity.toString(), "123");
  });

  await suite.test("reconciliation repairs missing and mismatched events", async () => {
    // Corrupt one managed quantity and delete another managed event.
    const bandwidthKey = meterEventKey("HOUR", hour2, "bandwidth");
    await prisma.billingUsageEvent.updateMany({
      where: { organizationId, eventKey: bandwidthKey },
      data: { quantity: 999999 },
    });
    await prisma.billingUsageEvent.deleteMany({
      where: { organizationId, eventKey: meterEventKey("HOUR", hour2, "dns-queries") },
    });
    // An unmanaged historical event must survive reconciliation untouched.
    const historical = await prisma.billingUsageEvent.create({
      data: {
        organizationId,
        meter: "OTHER",
        eventKey: `historical-${suffix}`,
        quantity: 42,
        unit: "units",
        occurredAt: hour2,
        sourceSystem: "manual-import",
      },
    });

    const result = await reconcileOrganizationUsage(prisma, organizationId, {
      trigger: "test",
    });
    assert.ok(result.discrepancies >= 2, `expected discrepancies, got ${JSON.stringify(result.details)}`);
    assert.ok(result.eventsRepaired >= 2);
    assert.ok(result.details.some((detail) => detail.kind === "quantity_mismatch"));
    assert.ok(result.details.some((detail) => detail.kind === "missing_event"));

    const repaired = await prisma.billingUsageEvent.findUnique({
      where: { organizationId_eventKey: { organizationId, eventKey: bandwidthKey } },
    });
    assert.equal(repaired?.quantity.toString(), "1800");
    const dns = await prisma.billingUsageEvent.findUnique({
      where: {
        organizationId_eventKey: {
          organizationId,
          eventKey: meterEventKey("HOUR", hour2, "dns-queries"),
        },
      },
    });
    assert.equal(dns?.quantity.toString(), "3");
    const surviving = await prisma.billingUsageEvent.findUnique({
      where: { id: historical.id },
    });
    assert.equal(surviving?.quantity.toString(), "42", "historical event was modified");

    // Second run is clean.
    const clean = await reconcileOrganizationUsage(prisma, organizationId, {
      trigger: "test",
    });
    assert.equal(clean.discrepancies, 0, JSON.stringify(clean.details));
    assert.equal(clean.eventsRepaired, 0);
  });

  await suite.test("reconciliation repairs stale aggregates and reports orphan aggregates", async () => {
    const periodStart = hour2;
    const periodEnd = hour1;
    const stale = await prisma.billingUsageAggregate.create({
      data: {
        organizationId,
        meter: "CDN_BANDWIDTH",
        periodStart,
        periodEnd,
        quantity: 1,
        unit: "bytes",
      },
    });
    const orphan = await prisma.billingUsageAggregate.create({
      data: {
        organizationId,
        meter: "DNS_QUERIES",
        periodStart: new Date(hour2.getTime() - 7 * 86_400_000),
        periodEnd: new Date(hour1.getTime() - 7 * 86_400_000),
        quantity: 77,
        unit: "queries",
      },
    });
    const result = await reconcileOrganizationUsage(prisma, organizationId, {
      trigger: "test",
    });
    assert.ok(result.aggregatesChecked >= 2);
    assert.ok(result.aggregatesRepaired >= 1);
    assert.ok(result.details.some((detail) => detail.kind === "aggregate_mismatch"));
    assert.ok(result.details.some((detail) => detail.kind === "aggregate_missing_events"));
    const repaired = await prisma.billingUsageAggregate.findUnique({
      where: { id: stale.id },
    });
    // Events in [hour2, hour1): bandwidth 1800 (managed) — legacy rollup
    // events for the same period were superseded in place by sync, so the
    // event sum equals the managed quantity.
    assert.equal(repaired?.quantity.toString(), "1800");
    const orphanAfter = await prisma.billingUsageAggregate.findUnique({
      where: { id: orphan.id },
    });
    assert.equal(orphanAfter?.quantity.toString(), "77", "orphan aggregate must not be zeroed");
  });

  await suite.test("meter APIs enforce tenant isolation and RBAC", async () => {
    const base = `/api/v1/organizations/${organizationId}/billing/meters`;
    const summary = await app.inject({
      method: "GET",
      url: `${base}/summary?days=1`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(summary.statusCode, 200, summary.body);
    const meters = ((summary.json() as JsonBody).meters as JsonBody[]);
    const bandwidth = meters.find((meter) => meter.meter === "CDN_BANDWIDTH");
    assert.ok(bandwidth, "expected CDN_BANDWIDTH in summary");
    assert.equal(typeof bandwidth.quantity, "string");

    const foreign = await app.inject({
      method: "GET",
      url: `${base}/summary?days=1`,
      headers: { cookie: outsider.cookie, origin },
    });
    assert.equal(foreign.statusCode, 404, foreign.body);

    const anonymous = await app.inject({
      method: "GET",
      url: `${base}/summary?days=1`,
      headers: { origin },
    });
    assert.equal(anonymous.statusCode, 401, anonymous.body);

    const foreignOrg = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${outsiderOrganizationId}/billing/meters/summary?days=1`,
      headers: { cookie: outsider.cookie, origin },
    });
    assert.equal(foreignOrg.statusCode, 200, foreignOrg.body);
    const foreignMeters = ((foreignOrg.json() as JsonBody).meters as JsonBody[]);
    assert.equal(foreignMeters.length, 0, "cross-tenant meter data leaked");

    const foreignSync = await app.inject({
      method: "POST",
      url: `${base}/sync`,
      headers: { cookie: outsider.cookie, origin },
      payload: { granularity: "HOUR" },
    });
    assert.equal(foreignSync.statusCode, 404, foreignSync.body);

    const synced = await app.inject({
      method: "POST",
      url: `${base}/sync`,
      headers: { cookie: owner.cookie, origin },
      payload: { granularity: "HOUR" },
    });
    assert.equal(synced.statusCode, 200, synced.body);
    const audit = await prisma.auditLog.findFirst({
      where: { organizationId, action: "billing_meter.sync.run" },
    });
    assert.ok(audit, "meter sync was not audited");

    const reconciled = await app.inject({
      method: "POST",
      url: `${base}/reconcile`,
      headers: { cookie: owner.cookie, origin },
      payload: { granularity: "HOUR", repair: true },
    });
    assert.equal(reconciled.statusCode, 200, reconciled.body);
    const reconAudit = await prisma.auditLog.findFirst({
      where: { organizationId, action: "billing_meter.reconciliation.run" },
    });
    assert.ok(reconAudit, "reconciliation was not audited");

    const runs = await app.inject({
      method: "GET",
      url: `${base}/runs?limit=5`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(runs.statusCode, 200, runs.body);
    assert.ok(((runs.json() as JsonBody).syncRuns as JsonBody[]).length >= 1);
  });

  await suite.test("meter lag is reported and clears after sync", async () => {
    const lag = await meterLagMinutes(prisma, organizationId);
    assert.ok(lag === null || lag >= 0);
    await syncBillingMetersForOrganization(prisma, organizationId, { trigger: "test" });
    const after = await meterLagMinutes(prisma, organizationId);
    assert.equal(after, 0);
  });

  await suite.test("data persists across a full application restart", async () => {
    await app.close();
    const restarted = createAppServer(config, prisma);
    await restarted.ready();
    try {
      const summary = await restarted.inject({
        method: "GET",
        url: `/api/v1/organizations/${organizationId}/billing/meters/summary?days=1`,
        headers: { cookie: owner.cookie, origin },
      });
      assert.equal(summary.statusCode, 200, summary.body);
      const meters = ((summary.json() as JsonBody).meters as JsonBody[]);
      const bandwidth = meters.find((meter) => meter.meter === "CDN_BANDWIDTH");
      assert.ok(bandwidth, "expected persisted CDN_BANDWIDTH after restart");
      // hour2 1800 + hour1 700 = 2500 managed bytes (legacy rollup events
      // for the same periods are superseded by managed events).
      assert.equal(Number(bandwidth.quantity), 2500);
    } finally {
      await restarted.close();
    }
  });
});
