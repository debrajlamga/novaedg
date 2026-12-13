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
import { SupportAgentRole } from "./generated/prisma/client.js";
import {
  collectHostMetrics,
  defaultHostCollectorContext,
  hostCollectionLagMinutes,
  pruneHostMetricSamples,
  resetHostCollectorStateForTests,
  rollupHostMetricSamples,
  type HostCollectorContext,
} from "./host-metrics.js";
import { evaluateAlertRule } from "./alerting.js";
import { defaultSignalContext } from "./alerting.js";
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

test("Phase 6 Step 4 host metrics collection, scopes and staff APIs", async (suite) => {
  const storageDirectory = await mkdtemp(join(tmpdir(), "novaedge-host-metrics-"));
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
  const staff = await registerUser(app, `host-staff-${suffix}@example.test`);
  const customer = await registerUser(app, `host-customer-${suffix}@example.test`);
  await prisma.supportAgent.create({
    data: { userId: staff.userId, role: SupportAgentRole.ADMIN },
  });

  const context: HostCollectorContext = defaultHostCollectorContext({
    storageDirectory,
    processLabel: "api",
    instanceId: config.instanceId,
  });

  suite.after(async () => {
    await app.close().catch(() => undefined);
    await prisma.$disconnect();
    await rm(storageDirectory, { recursive: true, force: true });
  });

  await suite.test("collection persists host/container/process samples with distinct scopes", async () => {
    resetHostCollectorStateForTests();
    const first = await collectHostMetrics(prisma, context, { trigger: "test" });
    assert.ok(first.samplesWritten >= 10, `expected >=10 samples, got ${first.samplesWritten}`);
    const run = await prisma.hostCollectionRun.findUnique({ where: { id: first.runId } });
    assert.ok(run?.status === "SUCCEEDED" || run?.status === "PARTIAL");

    const samples = await prisma.hostMetricSample.findMany({
      where: { collectedAt: first.collectedAt },
    });
    const scopes = new Set(samples.map((s) => s.scope));
    assert.ok(scopes.has("HOST"), "expected HOST scope samples");
    assert.ok(scopes.has("PROCESS"), "expected PROCESS scope samples");
    const metrics = new Set(samples.map((s) => s.metric));
    for (const expected of [
      "memory_total_bytes",
      "memory_utilization_percent",
      "disk_total_bytes",
      "disk_utilization_percent",
      "network_receive_bytes_total",
      "process_memory_rss_bytes",
      "process_uptime_seconds",
    ]) {
      assert.ok(metrics.has(expected), `missing metric ${expected}`);
    }
    // Host memory total must be the physical host total, never a container limit.
    const hostTotal = samples.find((s) => s.metric === "memory_total_bytes");
    assert.ok(hostTotal && Number(hostTotal.value) > 0);
    const containerSamples = samples.filter((s) => s.scope === "CONTAINER");
    for (const row of containerSamples) {
      assert.notEqual(row.metric, "memory_total_bytes", "container scope must not masquerade as host total");
    }
    // Second collection yields CPU% (delta-based) and process CPU%.
    const second = await collectHostMetrics(prisma, context, { trigger: "test" });
    const secondSamples = await prisma.hostMetricSample.findMany({
      where: { collectedAt: second.collectedAt },
    });
    const secondMetrics = new Set(secondSamples.map((s) => s.metric));
    assert.ok(secondMetrics.has("cpu_utilization_percent"), "expected delta CPU% on second sample");
    assert.ok(secondMetrics.has("process_cpu_percent"), "expected process CPU% on second sample");
    const cpu = secondSamples.find((s) => s.metric === "cpu_utilization_percent");
    assert.ok(cpu && Number(cpu.value) >= 0 && Number(cpu.value) <= 100);
  });

  await suite.test("unavailable collectors are recorded, never fabricated", async () => {
    const broken: HostCollectorContext = {
      ...context,
      procRoot: "/nonexistent-proc",
      cgroupRoot: "/nonexistent-cgroup",
      storageDirectory: null,
      // Distinct collectedAt second so assertions don't see subtest 1 rows.
      now: () => new Date(Date.now() + 5_000),
    };
    const result = await collectHostMetrics(prisma, broken, { trigger: "test" });
    // Process scope still measures via resourceUsage (no /proc needed),
    // so the run is PARTIAL with only PROCESS samples — host/container/
    // disk collectors record explicit failures instead of fabricating.
    assert.equal(result.status, "PARTIAL");
    assert.ok(result.samplesWritten >= 1, "expected process samples only");
    assert.ok(result.failures.cpu, "expected cpu failure recorded");
    assert.ok(result.failures.disk, "expected disk failure recorded");
    assert.ok(result.failures.container, "expected container failure recorded");
    // Memory falls back to os.totalmem/freemem (real measurement), so it
    // is present without a failure entry.
    assert.equal(result.failures.memory, undefined);
    const run = await prisma.hostCollectionRun.findUnique({ where: { id: result.runId } });
    assert.equal(run?.status, "PARTIAL");
    const samples = await prisma.hostMetricSample.findMany({
      where: { collectedAt: result.collectedAt },
    });
    assert.ok(
      samples.every((s) => s.scope === "PROCESS" || s.metric.startsWith("memory_")),
      "broken collectors must not fabricate host samples",
    );
    assert.ok(
      samples.some((s) => s.metric === "memory_total_bytes"),
      "expected os-fallback memory measurement",
    );
  });

  await suite.test("concurrent collectors converge without duplicates", async () => {
    const [a, b] = await Promise.all([
      collectHostMetrics(prisma, context, { trigger: "test" }),
      collectHostMetrics(prisma, context, { trigger: "test" }),
    ]);
    assert.equal(a.collectedAt.getTime(), b.collectedAt.getTime());
    const samples = await prisma.hostMetricSample.findMany({
      where: { collectedAt: a.collectedAt },
    });
    const keys = samples.map((s) => `${s.scope}:${s.subject}:${s.metric}`);
    assert.equal(new Set(keys).size, keys.length, "duplicate samples from concurrent collectors");
  });

  await suite.test("collection lag and retention pruning work", async () => {
    const lag = await hostCollectionLagMinutes(prisma);
    assert.ok(lag !== null && lag >= 0);
    const old = new Date(Date.now() - 40 * 86_400_000);
    await prisma.hostMetricSample.create({
      data: {
        scope: "HOST",
        subject: "host",
        metric: "memory_total_bytes",
        value: 1,
        unit: "bytes",
        collectedAt: old,
      },
    });
    const pruned = await pruneHostMetricSamples(prisma, 30);
    assert.ok(pruned >= 1);
    const surviving = await prisma.hostMetricSample.count({ where: { collectedAt: old } });
    assert.equal(surviving, 0);
  });

  await suite.test("per-core CPU and derived counter rates persist (L4-01/L4-02)", async () => {
    // Two collections establish baselines; the second must emit
    // per-core utilization and per-second rates from real counters.
    await collectHostMetrics(prisma, context, { trigger: "test" });
    await collectHostMetrics(prisma, context, { trigger: "test" });
    const perCore = await prisma.hostMetricSample.findMany({
      where: { scope: "HOST", metric: "cpu_utilization_percent", subject: { startsWith: "core" } },
      take: 64,
    });
    assert.ok(perCore.length >= 1, "expected per-core CPU samples");
    for (const row of perCore) {
      const v = Number(row.value);
      assert.ok(v >= 0 && v <= 100, `per-core value out of range: ${v}`);
    }
    const rates = await prisma.hostMetricSample.findMany({
      where: {
        scope: "HOST",
        subject: "host",
        metric: { in: ["disk_read_bytes_per_sec", "network_receive_bytes_per_sec"] },
      },
      take: 16,
    });
    assert.ok(rates.length >= 1, "expected derived rate samples");
    for (const row of rates) assert.ok(Number(row.value) >= 0);
  });

  await suite.test("hourly rollup compaction aggregates old raw samples (L4-08)", async () => {
    const hourStart = new Date(Date.now() - 30 * 3_600_000);
    hourStart.setUTCMinutes(0, 0, 0);
    for (let i = 0; i < 3; i += 1) {
      await prisma.hostMetricSample.create({
        data: {
          scope: "HOST",
          subject: "host",
          metric: "memory_used_bytes",
          value: 100 * (i + 1),
          unit: "bytes",
          collectedAt: new Date(hourStart.getTime() + i * 60_000),
        },
      });
    }
    const result = await rollupHostMetricSamples(prisma, new Date());
    assert.ok(result.rolledUp >= 1, JSON.stringify(result));
    const hourly = await prisma.hostMetricSample.findFirst({
      where: { metric: "memory_used_bytes_hourly_avg", collectedAt: hourStart },
    });
    assert.ok(hourly, "expected hourly average row");
    assert.equal(Number(hourly!.value), 200); // avg of 100/200/300
  });

  await suite.test("alerting integration reads persisted host samples", async () => {
    await collectHostMetrics(prisma, context, { trigger: "test" });
    const signalContext = defaultSignalContext(app);
    const memory = await measureSignal(signalContext, "host_memory_percent", null);
    assert.equal(memory.available, true);
    if (memory.available) {
      assert.ok(memory.value >= 0 && memory.value <= 100);
    }
    const disk = await measureSignal(signalContext, "host_disk_percent", null);
    assert.equal(disk.available, true);
    const stale = await measureSignal(signalContext, "host_metrics_stale_minutes", null);
    assert.equal(stale.available, true);
    if (stale.available) assert.ok(stale.value < 5);

    // A rule on persisted memory fires when threshold is below observed.
    const rule = await prisma.alertRule.create({
      data: {
        organizationId: null,
        scope: "PLATFORM",
        name: "host-memory-test",
        signal: "host_memory_percent",
        comparator: "GT",
        threshold: -1,
        severity: "WARNING",
        notify: false,
        createdById: staff.userId,
      },
    });
    const evaluated = await evaluateAlertRule(app, rule.id, signalContext);
    assert.equal(evaluated.incidentStatus, "FIRING");
  });

  await suite.test("staff APIs enforce RBAC and protect host data from customers", async () => {
    const summary = await app.inject({
      method: "GET",
      url: "/api/v1/platform/host-metrics/summary",
      headers: { cookie: staff.cookie, origin },
    });
    assert.equal(summary.statusCode, 200, summary.body);
    const body = summary.json() as JsonBody;
    assert.ok(Array.isArray(body.latest));
    assert.ok((body.latest as unknown[]).length >= 10);

    const customerView = await app.inject({
      method: "GET",
      url: "/api/v1/platform/host-metrics/summary",
      headers: { cookie: customer.cookie, origin },
    });
    assert.equal(customerView.statusCode, 403, customerView.body);

    const anonymous = await app.inject({
      method: "GET",
      url: "/api/v1/platform/host-metrics/summary",
      headers: { origin },
    });
    assert.equal(anonymous.statusCode, 401, anonymous.body);

    const collected = await app.inject({
      method: "POST",
      url: "/api/v1/platform/host-metrics/collect",
      headers: { cookie: staff.cookie, origin },
      payload: {},
    });
    assert.equal(collected.statusCode, 200, collected.body);
    const audit = await prisma.auditLog.findFirst({
      where: { action: "host_metrics.collection_run" },
    });
    assert.ok(audit, "collection was not audited");

    const history = await app.inject({
      method: "GET",
      url: "/api/v1/platform/host-metrics/history?hours=1&limit=50",
      headers: { cookie: staff.cookie, origin },
    });
    assert.equal(history.statusCode, 200, history.body);
    assert.ok(((history.json() as JsonBody).samples as unknown[]).length >= 1);

    const runs = await app.inject({
      method: "GET",
      url: "/api/v1/platform/host-metrics/runs?limit=5",
      headers: { cookie: staff.cookie, origin },
    });
    assert.equal(runs.statusCode, 200, runs.body);
  });

  await suite.test("samples persist across a full application restart", async () => {
    const before = await prisma.hostMetricSample.count();
    assert.ok(before >= 20);
    await app.close();
    const restarted = createAppServer(config, prisma);
    await restarted.ready();
    try {
      const summary = await restarted.inject({
        method: "GET",
        url: "/api/v1/platform/host-metrics/summary",
        headers: { cookie: staff.cookie, origin },
      });
      assert.equal(summary.statusCode, 200, summary.body);
      const latest = ((summary.json() as JsonBody).latest as unknown[]);
      assert.ok(latest.length >= 10, "expected persisted samples after restart");
    } finally {
      await restarted.close();
    }
  });
});
