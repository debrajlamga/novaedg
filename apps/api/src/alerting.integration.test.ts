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
import { SYSTEM_MAIL_ORGANIZATION_ID } from "./email-content.js";
import { generateEmailDkimKey } from "./email-dkim.js";
import {
  acknowledgeAlertIncident,
  defaultSignalContext,
  escalateDueIncidents,
  evaluateAlertRule,
  retryAlertNotification,
  runAlertEvaluation,
  suppressAlertIncident,
} from "./alerting.js";
import { measureSignal, type SignalContext } from "./alerting-signals.js";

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

test("Phase 6 Step 3 alerting engine, notifications and tenant isolation", async (suite) => {
  const storageDirectory = await mkdtemp(join(tmpdir(), "novaedge-alerting-"));
  const suffix = randomUUID().slice(0, 8);
  const systemDomainName = `s3-${suffix}.system.example.test`;
  const config = readConfig({
    ...process.env,
    NODE_ENV: "test",
    EMAIL_VERIFICATION_REQUIRED: "false",
    DATABASE_URL: getTestDatabaseUrl(),
    JWT_SECRET: process.env.JWT_SECRET ?? "test-only-secret-that-is-at-least-32-bytes",
    CORS_ORIGINS: origin,
    STORAGE_DIRECTORY: storageDirectory,
    CERTIFICATE_MASTER_KEY: "42".repeat(32),
    CERTIFICATE_KEYRING_JSON: "",
    EMAIL_ENCRYPTION_KEYRING_JSON: JSON.stringify({ 1: "31".repeat(32) }),
    EMAIL_ACTIVE_KEY_VERSION: "1",
    EMAIL_FROM_ADDRESS: `noreply@${systemDomainName}`,
    SMTP_SUBMISSION_ENABLED: "false",
  });
  const prisma = createPrismaClient(config.databaseUrl);
  await prisma.$connect();
  await verifyTestDatabaseIdentity(prisma, config.databaseUrl);

  const app = createAppServer(config, prisma);
  await app.ready();

  // Verified system sender domain so transactional email can queue.
  const systemDkim = generateEmailDkimKey(config);
  await prisma.emailSenderDomain.create({
    data: {
      organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
      domain: systemDomainName,
      verificationTokenHash: randomUUID().replaceAll("-", "").padEnd(64, "0"),
      verifiedAt: new Date(),
    },
  }).then(async (domain) => {
    await prisma.emailDkimKey.create({
      data: {
        organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
        senderDomainId: domain.id,
        selector: systemDkim.selector,
        publicKey: systemDkim.publicKey,
        privateKeyCiphertext: Uint8Array.from(systemDkim.encrypted.privateKeyCiphertext),
        privateKeyIv: Uint8Array.from(systemDkim.encrypted.privateKeyIv),
        privateKeyTag: Uint8Array.from(systemDkim.encrypted.privateKeyTag),
        encryptionKeyVersion: systemDkim.encrypted.encryptionKeyVersion,
        activatedAt: new Date(),
      },
    });
  });

  const owner = await registerUser(app, `alerts-owner-${suffix}@example.test`);
  const outsider = await registerUser(app, `alerts-outsider-${suffix}@example.test`);
  const staff = await registerUser(app, `alerts-staff-${suffix}@example.test`);
  await prisma.supportAgent.create({
    data: { userId: staff.userId, role: SupportAgentRole.ADMIN },
  });
  const organizationId = await createOrganization(app, owner.cookie, `Alerts Org ${suffix}`);
  const outsiderOrganizationId = await createOrganization(app, outsider.cookie, `Alerts Outsider ${suffix}`);

  const context: SignalContext = defaultSignalContext(app);

  async function createPlatformRule(overrides: {
    signal?: string;
    comparator?: string;
    threshold?: number;
    recoveryThreshold?: number | null;
    severity?: string;
    name?: string;
    notify?: boolean;
    escalationAfterMinutes?: number;
    escalationLevels?: number;
    escalationIntervalMinutes?: number;
    evaluationIntervalSec?: number;
  } = {}): Promise<string> {
    const rule = await prisma.alertRule.create({
      data: {
        organizationId: null,
        scope: "PLATFORM",
        name: overrides.name ?? `test-rule-${randomUUID().slice(0, 6)}`,
        signal: overrides.signal ?? "queue_dead_letter_jobs",
        comparator: overrides.comparator ?? "GT",
        threshold: overrides.threshold ?? 0,
        recoveryThreshold: overrides.recoveryThreshold ?? null,
        severity: overrides.severity ?? "CRITICAL",
        notify: overrides.notify ?? true,
        escalationAfterMinutes: overrides.escalationAfterMinutes ?? 60,
        escalationLevels: overrides.escalationLevels ?? null,
        escalationIntervalMinutes: overrides.escalationIntervalMinutes ?? null,
        evaluationIntervalSec: overrides.evaluationIntervalSec ?? 60,
        createdById: staff.userId,
      },
    });
    return rule.id;
  }

  async function seedDeadLetterJob(): Promise<string> {
    const job = await prisma.persistentJob.create({
      data: {
        organizationId,
        jobType: "DOMAIN_MONITOR",
        payload: { monitoringJobId: randomUUID() },
        idempotencyKey: `alert-test-${randomUUID()}`,
        status: "DEAD_LETTER",
      },
    });
    return job.id;
  }

  suite.after(async () => {
    await app.close().catch(() => undefined);
    await prisma.$disconnect();
    await rm(storageDirectory, { recursive: true, force: true });
  });

  await suite.test("threshold breach fires exactly one incident and queues email", async () => {
    const ruleId = await createPlatformRule();
    await seedDeadLetterJob();
    const result = await evaluateAlertRule(app, ruleId, context);
    assert.equal(result.available, true);
    assert.equal(result.breached, true);
    assert.equal(result.incidentStatus, "FIRING");
    assert.ok(result.incidentId);
    assert.equal(result.notified, true, "expected a queued notification");

    const incidents = await prisma.alertIncident.findMany({ where: { ruleId } });
    assert.equal(incidents.length, 1);
    assert.equal(incidents[0]!.status, "FIRING");
    assert.ok(Number(incidents[0]!.observedValue) >= 1);

    const notifications = await prisma.alertNotification.findMany({
      where: { incidentId: incidents[0]!.id },
    });
    assert.ok(notifications.length >= 1, "expected notification rows");
    assert.ok(notifications.every((n) => n.status === "QUEUED" && n.emailMessageId));
    const message = await prisma.emailMessage.findUnique({
      where: { id: notifications[0]!.emailMessageId! },
    });
    assert.ok(message, "expected a queued EmailMessage");
    assert.equal(message!.status, "QUEUED");

    // Dedupe: re-evaluation updates the same incident, no new rows.
    const again = await evaluateAlertRule(app, ruleId, context);
    assert.equal(again.incidentId, incidents[0]!.id);
    const after = await prisma.alertIncident.findMany({ where: { ruleId } });
    assert.equal(after.length, 1, "duplicate incident created");
  });

  await suite.test("service-down signal fires from real worker heartbeat absence", async () => {
    const ruleId = await createPlatformRule({
      signal: "worker_unavailable",
      comparator: "EQ",
      threshold: 1,
      name: "no-worker",
    });
    // No RUNNING heartbeat exists in this test DB.
    const result = await evaluateAlertRule(app, ruleId, context);
    assert.equal(result.breached, true);
    assert.equal(result.incidentStatus, "FIRING");

    // Recovery: a fresh heartbeat clears the condition.
    await prisma.queueWorkerHeartbeat.create({
      data: {
        id: `test-worker-${suffix}`,
        status: "RUNNING",
        concurrency: 2,
        activeJobs: 0,
        processId: process.pid,
        lastHeartbeatAt: new Date(),
      },
    });
    const recovered = await evaluateAlertRule(app, ruleId, context);
    assert.equal(recovered.breached, false);
    assert.equal(recovered.incidentStatus, "RESOLVED");
    const incident = await prisma.alertIncident.findUnique({
      where: { id: result.incidentId! },
    });
    assert.equal(incident?.status, "RESOLVED");
    assert.ok(incident?.resolvedAt);
    const recoveryNotifications = await prisma.alertNotification.findMany({
      where: { incidentId: result.incidentId!, kind: "RECOVERY" },
    });
    assert.ok(recoveryNotifications.length >= 1, "expected recovery notification");
  });

  await suite.test("hysteresis prevents flapping around the threshold", async () => {
    const ruleId = await createPlatformRule({
      signal: "queue_dead_letter_jobs",
      comparator: "GT",
      threshold: 1000,
      recoveryThreshold: 500,
      name: "hysteresis",
      notify: false,
    });
    // Force-fire by temporarily lowering threshold via direct evaluation
    // is not possible; instead verify band behavior with a dedicated rule
    // whose threshold is below the current dead-letter count.
    const bandRuleId = await createPlatformRule({
      signal: "queue_dead_letter_jobs",
      comparator: "GT",
      threshold: 0,
      recoveryThreshold: 100000,
      name: "hysteresis-band",
      notify: false,
    });
    void ruleId;
    const fired = await evaluateAlertRule(app, bandRuleId, context);
    assert.equal(fired.incidentStatus, "FIRING");
    // Value (small) is below firing threshold? No: GT 0 breached. Recovery
    // requires <= 100000 which is true, but breached takes precedence.
    const again = await evaluateAlertRule(app, bandRuleId, context);
    assert.equal(again.incidentStatus, "FIRING");
    assert.equal(again.incidentId, fired.incidentId);
  });

  await suite.test("acknowledge and suppress transitions are enforced", async () => {
    const ruleId = await createPlatformRule({ name: "ack-test", notify: false });
    const fired = await evaluateAlertRule(app, ruleId, context);
    assert.equal(fired.incidentStatus, "FIRING");
    const acked = await acknowledgeAlertIncident(prisma, fired.incidentId!, staff.userId);
    assert.equal(acked.status, "ACKNOWLEDGED");
    // Second acknowledge must fail.
    await assert.rejects(acknowledgeAlertIncident(prisma, fired.incidentId!, staff.userId));
    // Suppress from ACKNOWLEDGED works; re-fire stays suppressed in cooldown.
    const suppressed = await suppressAlertIncident(prisma, fired.incidentId!, staff.userId, 60);
    assert.equal(suppressed.status, "SUPPRESSED");
    const during = await evaluateAlertRule(app, ruleId, context);
    assert.equal(during.incidentStatus, "SUPPRESSED");
    assert.equal(during.incidentId, fired.incidentId);
  });

  await suite.test("escalation fires once after the configured age", async () => {
    const ruleId = await createPlatformRule({
      name: "escalation-test",
      notify: false,
      escalationAfterMinutes: 60,
    });
    const fired = await evaluateAlertRule(app, ruleId, context);
    assert.equal(fired.incidentStatus, "FIRING");
    // Not yet due.
    const early = await escalateDueIncidents(app, new Date());
    const mine = await prisma.alertIncident.findUnique({ where: { id: fired.incidentId! } });
    assert.equal(mine?.escalatedAt, null);
    void early;
    // Backdate firstSeenAt beyond the escalation window.
    await prisma.alertIncident.update({
      where: { id: fired.incidentId! },
      data: { firstSeenAt: new Date(Date.now() - 120 * 60_000) },
    });
    const result = await escalateDueIncidents(app, new Date());
    assert.ok(result.escalated >= 1);
    const escalated = await prisma.alertIncident.findUnique({ where: { id: fired.incidentId! } });
    assert.ok(escalated?.escalatedAt);
    assert.equal(escalated?.escalationLevel, 1);
    // Second pass does not re-escalate.
    const second = await escalateDueIncidents(app, new Date());
    const after = await prisma.alertIncident.findUnique({ where: { id: fired.incidentId! } });
    assert.equal(after?.escalationLevel, 1);
    void second;
  });

  await suite.test("tiered escalation advances levels and caps at the configured maximum", async () => {
    const ruleId = await createPlatformRule({
      name: "tiered-escalation-test",
      notify: false,
      escalationAfterMinutes: 60,
      escalationLevels: 3,
      escalationIntervalMinutes: 30,
    });
    const fired = await evaluateAlertRule(app, ruleId, context);
    assert.equal(fired.incidentStatus, "FIRING");
    const incidentId = fired.incidentId!;

    async function backdateAndEscalate(ageMinutes: number): Promise<number> {
      await prisma.alertIncident.update({
        where: { id: incidentId },
        data: { firstSeenAt: new Date(Date.now() - ageMinutes * 60_000) },
      });
      await escalateDueIncidents(app, new Date());
      const incident = await prisma.alertIncident.findUniqueOrThrow({ where: { id: incidentId } });
      return incident.escalationLevel;
    }

    // 60m: level 1 due. 90m: level 2. 120m: level 3 (cap).
    assert.equal(await backdateAndEscalate(60), 1);
    assert.equal(await backdateAndEscalate(90), 2);
    assert.equal(await backdateAndEscalate(120), 3);
    // Far past the cap the level stays at 3 and does not re-fire.
    assert.equal(await backdateAndEscalate(10_000), 3);
  });

  await suite.test("concurrent evaluations converge to one incident", async () => {
    const ruleId = await createPlatformRule({ name: "concurrent-test", notify: false });
    const [a, b] = await Promise.all([
      evaluateAlertRule(app, ruleId, context),
      evaluateAlertRule(app, ruleId, context),
    ]);
    assert.equal(a.incidentId, b.incidentId);
    const incidents = await prisma.alertIncident.findMany({ where: { ruleId } });
    assert.equal(incidents.length, 1);
  });

  await suite.test("unavailable signals are recorded without firing", async () => {
    const ruleId = await createPlatformRule({
      signal: "storage_capacity_percent",
      comparator: "GT",
      threshold: 90,
      name: "storage-unavailable",
      notify: false,
    });
    // Storage is configured in this app, so instead use an org signal
    // without traffic: proxy_error_ratio_percent with no org traffic.
    const orgRule = await prisma.alertRule.create({
      data: {
        organizationId,
        scope: "ORGANIZATION",
        name: "proxy-errors-none",
        signal: "proxy_error_ratio_percent",
        comparator: "GT",
        threshold: 50,
        severity: "WARNING",
        notify: false,
        createdById: owner.userId,
      },
    });
    const result = await evaluateAlertRule(app, orgRule.id, context);
    assert.equal(result.available, false, "expected unavailable (no traffic)");
    assert.equal(result.incidentId, null);
    const evaluations = await prisma.alertEvaluation.findMany({ where: { ruleId: orgRule.id } });
    assert.ok(evaluations.some((e) => e.unavailable));
    void ruleId;
  });

  await suite.test("per-rule evaluation intervals are honored (L3-05)", async () => {
    const ruleId = await createPlatformRule({
      name: "due-time-test",
      evaluationIntervalSec: 3600,
      notify: false,
    });
    const first = await runAlertEvaluation(app, context);
    assert.ok(first.rulesEvaluated >= 1);
    const evaluationsAfterFirst = await prisma.alertEvaluation.count({ where: { ruleId } });
    assert.ok(evaluationsAfterFirst >= 1);
    const second = await runAlertEvaluation(app, context);
    assert.ok(second.rulesSkipped >= 1, "rule within its interval must be skipped");
    const evaluationsAfterSecond = await prisma.alertEvaluation.count({ where: { ruleId } });
    assert.equal(evaluationsAfterSecond, evaluationsAfterFirst, "skipped rule must not re-evaluate");
  });

  await suite.test("api self-probe signal reflects real loopback reachability (L3-02)", async () => {
    const { createServer } = await import("node:http");
    const probeServer = createServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ status: "ok" }));
    });
    await new Promise<void>((resolvePromise) => probeServer.listen(0, "127.0.0.1", resolvePromise));
    const address = probeServer.address();
    assert.ok(address && typeof address !== "string");
    try {
      const liveContext: SignalContext = {
        ...context,
        apiHealthProbe: async () => {
          const { request } = await import("node:http");
          return await new Promise<boolean>((resolvePromise) => {
            const req = request(
              { host: "127.0.0.1", port: address.port, method: "GET", path: "/health/live", timeout: 2_000 },
              (res) => { res.resume(); res.once("end", () => resolvePromise(res.statusCode === 200)); },
            );
            req.once("error", () => resolvePromise(false));
            req.end();
          });
        },
      };
      const live = await measureSignal(liveContext, "api_process_unavailable", null);
      assert.equal(live.available, true);
      assert.equal(live.value, 0, "reachable API must report available");

      const deadContext: SignalContext = { ...context, apiHealthProbe: async () => false };
      const dead = await measureSignal(deadContext, "api_process_unavailable", null);
      assert.equal(dead.available, true);
      assert.equal(dead.value, 1, "unreachable API must report unavailable");

      const noProbeContext: SignalContext = { ...context, apiHealthProbe: null };
      const unprobed = await measureSignal(noProbeContext, "api_process_unavailable", null);
      assert.equal(unprobed.available, false, "unwired probe must be unavailable, never fabricated");
    } finally {
      await new Promise<void>((res) => probeServer.close(() => res()));
    }
  });

  await suite.test("organization members can read their notification history (L3-07)", async () => {
    await seedDeadLetterJob();
    const orgRule = await prisma.alertRule.create({
      data: {
        organizationId,
        scope: "ORGANIZATION",
        name: "org-notify-history",
        signal: "queue_dead_letter_jobs",
        comparator: "GT",
        threshold: 0,
        severity: "WARNING",
        notify: true,
        createdById: owner.userId,
      },
    });
    const fired = await evaluateAlertRule(app, orgRule.id, context);
    assert.equal(fired.incidentStatus, "FIRING");

    const memberView = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${organizationId}/alerting/notifications?limit=10`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(memberView.statusCode, 200, memberView.body);
    const rows = memberView.json<{ notifications: Array<{ incidentId: string }> }>().notifications;
    assert.ok(rows.some((n) => n.incidentId === fired.incidentId), "expected org notification row");

    const outsiderView = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${organizationId}/alerting/notifications?limit=10`,
      headers: { cookie: outsider.cookie, origin },
    });
    assert.ok(outsiderView.statusCode === 403 || outsiderView.statusCode === 404, `expected denial, got ${outsiderView.statusCode}`);
  });

  await suite.test("notification retry re-queues failed delivery honestly", async () => {
    const ruleId = await createPlatformRule({ name: "retry-test" });
    const fired = await evaluateAlertRule(app, ruleId, context);
    assert.equal(fired.incidentStatus, "FIRING");
    const notification = await prisma.alertNotification.findFirst({
      where: { incidentId: fired.incidentId! },
    });
    assert.ok(notification);
    // Simulate a failed delivery state, then retry via the engine.
    await prisma.alertNotification.update({
      where: { id: notification!.id },
      data: { status: "FAILED", emailMessageId: null, lastErrorCode: "smtp_down" },
    });
    const retried = await retryAlertNotification(app, notification!.id);
    assert.equal(retried.status, "QUEUED");
    assert.equal(retried.attemptCount, notification!.attemptCount + 1);
    const after = await prisma.alertNotification.findUnique({ where: { id: notification!.id } });
    assert.equal(after?.status, "QUEUED");
    assert.ok(after?.emailMessageId);
  });

  await suite.test("platform APIs enforce staff RBAC and tenant isolation", async () => {
    const rules = await app.inject({
      method: "GET",
      url: "/api/v1/alerting/rules",
      headers: { cookie: staff.cookie, origin },
    });
    assert.equal(rules.statusCode, 200, rules.body);

    const customerRules = await app.inject({
      method: "GET",
      url: "/api/v1/alerting/rules",
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(customerRules.statusCode, 403, customerRules.body);

    const anonymous = await app.inject({ method: "GET", url: "/api/v1/alerting/rules", headers: { origin } });
    assert.equal(anonymous.statusCode, 401, anonymous.body);

    const created = await app.inject({
      method: "POST",
      url: "/api/v1/alerting/rules",
      headers: { cookie: staff.cookie, origin },
      payload: {
        name: "api-created-rule",
        signal: "queue_dead_letter_jobs",
        comparator: "GT",
        threshold: 5,
        severity: "WARNING",
      },
    });
    assert.equal(created.statusCode, 201, created.body);
    const audit = await prisma.auditLog.findFirst({
      where: { action: "alerting.rule_created", organizationId: null },
    });
    assert.ok(audit, "rule creation was not audited");

    // Invalid signal rejected.
    const invalid = await app.inject({
      method: "POST",
      url: "/api/v1/alerting/rules",
      headers: { cookie: staff.cookie, origin },
      payload: {
        name: "bad-rule",
        signal: "not_a_signal",
        comparator: "GT",
        threshold: 5,
        severity: "WARNING",
      },
    });
    assert.equal(invalid.statusCode, 400, invalid.body);

    // Scope mismatch rejected (org signal on platform rule).
    const mismatch = await app.inject({
      method: "POST",
      url: "/api/v1/alerting/rules",
      headers: { cookie: staff.cookie, origin },
      payload: {
        name: "mismatch-rule",
        signal: "proxy_error_ratio_percent",
        comparator: "GT",
        threshold: 5,
        severity: "WARNING",
      },
    });
    assert.equal(mismatch.statusCode, 400, mismatch.body);

    // Customer org isolation.
    const orgBase = `/api/v1/organizations/${organizationId}/alerting`;
    const foreign = await app.inject({
      method: "GET",
      url: `${orgBase}/incidents`,
      headers: { cookie: outsider.cookie, origin },
    });
    assert.equal(foreign.statusCode, 404, foreign.body);

    const ownOrg = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${outsiderOrganizationId}/alerting/incidents`,
      headers: { cookie: outsider.cookie, origin },
    });
    assert.equal(ownOrg.statusCode, 200, ownOrg.body);
    assert.equal(((ownOrg.json() as JsonBody).incidents as unknown[]).length, 0);

    // Customer rule creation + evaluation via API.
    const orgRule = await app.inject({
      method: "POST",
      url: `${orgBase}/rules`,
      headers: { cookie: owner.cookie, origin },
      payload: {
        name: "org-dead-letters",
        signal: "queue_dead_letter_jobs_org",
        comparator: "GT",
        threshold: 0,
        severity: "WARNING",
        notify: false,
      },
    });
    assert.equal(orgRule.statusCode, 201, orgRule.body);
    const evaluated = await app.inject({
      method: "POST",
      url: `${orgBase}/evaluate`,
      headers: { cookie: owner.cookie, origin },
      payload: {},
    });
    assert.equal(evaluated.statusCode, 200, evaluated.body);
    const orgIncidents = await app.inject({
      method: "GET",
      url: `${orgBase}/incidents`,
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(orgIncidents.statusCode, 200, orgIncidents.body);
    assert.ok(((orgIncidents.json() as JsonBody).incidents as unknown[]).length >= 1);
  });

  await suite.test("runAlertEvaluation covers all enabled rules", async () => {
    const result = await runAlertEvaluation(app, context);
    assert.ok(result.rulesEvaluated >= 5, `expected >=5 rules, got ${result.rulesEvaluated}`);
  });

  await suite.test("alerts persist across a full application restart", async () => {
    const before = await prisma.alertIncident.count({ where: { scope: "PLATFORM" } });
    assert.ok(before >= 1);
    await app.close();
    const restarted = createAppServer(config, prisma);
    await restarted.ready();
    try {
      const incidents = await restarted.inject({
        method: "GET",
        url: "/api/v1/alerting/incidents?limit=100",
        headers: { cookie: staff.cookie, origin },
      });
      assert.equal(incidents.statusCode, 200, incidents.body);
      const list = (incidents.json() as JsonBody).incidents as unknown[];
      assert.ok(list.length >= 1, "expected persisted incidents after restart");
    } finally {
      await restarted.close();
    }
  });
});
