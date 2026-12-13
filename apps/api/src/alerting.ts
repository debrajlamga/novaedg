import type { FastifyInstance } from "fastify";
import type { PrismaClient } from "./generated/prisma/client.js";
import { Prisma } from "./generated/prisma/client.js";
import {
  compareSignal,
  measureSignal,
  recoverySatisfied,
  signalById,
  type AlertComparator,
  type AlertScope,
  type AlertSeverity,
  type SignalContext,
} from "./alerting-signals.js";
import { queueTransactionalEmail, TransactionalEmailUnavailableError } from "./email-outbox.js";
import {
  deliverAlertWebhook,
  type AlertWebhookPayload,
} from "./alert-webhook.js";
import { SYSTEM_MAIL_ORGANIZATION_ID } from "./email-content.js";

/**
 * Phase 6 Step 3 — alerting engine.
 *
 * Rules evaluate typed signals from `alerting-signals.ts` against real
 * telemetry. State transitions (FIRING → ACKNOWLEDGED → RESOLVED, plus
 * SUPPRESSED cooldown and escalation) run in transactions guarded by a
 * per-rule advisory lock; a partial unique index on the fingerprint
 * guarantees at most one active incident per rule+scope+org. Duplicate
 * evaluations update `lastSeenAt` instead of creating incidents.
 * Notifications go through the existing transactional email outbox;
 * when email is not configured they are recorded as UNAVAILABLE —
 * delivery is never faked. When an operator webhook endpoint is
 * configured (ALERT_WEBHOOK_URL/SECRET), a signed WEBHOOK notification
 * is delivered alongside email; failures are recorded honestly.
 */

export type AlertIncidentStatus = "FIRING" | "ACKNOWLEDGED" | "RESOLVED" | "SUPPRESSED";
export type AlertNotificationKind = "FIRING" | "RECOVERY" | "ESCALATION" | "ACKNOWLEDGEMENT";

export interface AlertEvaluationResult {
  readonly ruleId: string;
  readonly signal: string;
  readonly available: boolean;
  readonly breached: boolean;
  readonly incidentId: string | null;
  readonly incidentStatus: string | null;
  readonly notified: boolean;
}

export interface AlertEvaluationRunResult {
  readonly rulesEvaluated: number;
  readonly rulesSkipped: number;
  readonly incidentsFired: number;
  readonly incidentsResolved: number;
  readonly incidentsEscalated: number;
  readonly notificationsQueued: number;
  readonly unavailableSignals: number;
}

export function alertFingerprint(
  ruleId: string,
  scope: AlertScope,
  organizationId: string | null,
): string {
  return `${ruleId}:${scope}:${organizationId ?? "platform"}`.slice(0, 160);
}

export function alertTitle(ruleName: string, severity: AlertSeverity): string {
  return `${severity === "CRITICAL" ? "[CRITICAL]" : "[WARNING]"} ${ruleName}`.slice(0, 200);
}

function ruleLockKey(ruleId: string): string {
  return `alert-rule:${ruleId}`;
}

async function resolveRecipients(
  prisma: PrismaClient,
  scope: AlertScope,
  organizationId: string | null,
): Promise<string[]> {
  if (scope === "PLATFORM") {
    const admins = await prisma.supportAgent.findMany({
      where: { active: true, role: "ADMIN" },
      select: { user: { select: { email: true } } },
      take: 20,
    });
    return admins.map((agent) => agent.user.email);
  }
  if (!organizationId) return [];
  const members = await prisma.organizationMember.findMany({
    where: { organizationId, role: { in: ["OWNER", "ADMIN"] } },
    select: { user: { select: { email: true } } },
    take: 20,
  });
  return members.map((member) => member.user.email);
}

async function queueWebhookNotification(
  server: FastifyInstance,
  input: {
    readonly incidentId: string;
    readonly kind: AlertNotificationKind;
    readonly title: string;
    readonly details: string;
  },
): Promise<{ readonly queued: number; readonly unavailable: number }> {
  const webhookUrl = server.appConfig.alertWebhookUrl;
  const webhookSecret = server.appConfig.alertWebhookSecret;
  if (!webhookUrl || !webhookSecret) return { queued: 0, unavailable: 0 };
  const incident = await server.prisma.alertIncident.findUnique({
    where: { id: input.incidentId },
    select: {
      scope: true, organizationId: true, severity: true, signal: true,
      status: true, escalationLevel: true, firstSeenAt: true,
    },
  });
  if (!incident) return { queued: 0, unavailable: 0 };
  const notification = await server.prisma.alertNotification.create({
    data: {
      incidentId: input.incidentId,
      kind: input.kind,
      channel: "WEBHOOK",
      recipient: webhookUrl,
      status: "PENDING",
    },
  });
  const payload: AlertWebhookPayload = {
    notificationId: notification.id,
    incidentId: input.incidentId,
    kind: input.kind,
    title: input.title,
    details: input.details.slice(0, 900),
    scope: incident.scope,
    organizationId: incident.organizationId,
    severity: incident.severity,
    signal: incident.signal,
    status: incident.status,
    escalationLevel: incident.escalationLevel,
    occurredAt: incident.firstSeenAt.toISOString(),
  };
  try {
    const result = await deliverAlertWebhook(
      { url: webhookUrl, secret: webhookSecret },
      payload,
      { allowLocal: server.appConfig.nodeEnv === "test" },
    );
    const delivered = result.statusCode >= 200 && result.statusCode < 300;
    await server.prisma.alertNotification.update({
      where: { id: notification.id },
      data: {
        status: delivered ? "QUEUED" : "FAILED",
        attemptCount: 1,
        lastErrorCode: delivered ? null : `webhook_http_${result.statusCode}`,
      },
    });
    return delivered ? { queued: 1, unavailable: 0 } : { queued: 0, unavailable: 1 };
  } catch (error) {
    const code = (error instanceof Error ? error.message : "UnknownError").slice(0, 80);
    await server.prisma.alertNotification.update({
      where: { id: notification.id },
      data: { status: "FAILED", attemptCount: 1, lastErrorCode: code },
    });
    return { queued: 0, unavailable: 1 };
  }
}

export async function queueAlertNotification(
  server: FastifyInstance,
  input: {
    readonly incidentId: string;
    readonly kind: AlertNotificationKind;
    readonly title: string;
    readonly details: string;
  },
): Promise<{ readonly queued: number; readonly unavailable: number }> {
  const incident = await server.prisma.alertIncident.findUnique({
    where: { id: input.incidentId },
    select: { scope: true, organizationId: true },
  });
  if (!incident) return { queued: 0, unavailable: 0 };
  const recipients = await resolveRecipients(
    server.prisma,
    incident.scope as AlertScope,
    incident.organizationId,
  );
  let queued = 0;
  let unavailable = 0;
  for (const recipient of recipients.slice(0, 5)) {
    const notification = await server.prisma.alertNotification.create({
      data: {
        incidentId: input.incidentId,
        kind: input.kind,
        channel: "EMAIL",
        recipient,
        status: "PENDING",
      },
    });
    try {
      const result = await server.prisma.$transaction(async (tx) =>
        queueTransactionalEmail(server, tx, {
          recipient,
          templateId: "alert_notification",
          values: { details: `${input.title}\n${input.details}`.slice(0, 900) },
          idempotencyKey: `alert-notif:${notification.id}`,
          organizationId:
            incident.scope === "ORGANIZATION" && incident.organizationId
              ? incident.organizationId
              : SYSTEM_MAIL_ORGANIZATION_ID,
        }),
      );
      await server.prisma.alertNotification.update({
        where: { id: notification.id },
        data: { status: "QUEUED", attemptCount: 1, emailMessageId: result.id },
      });
      queued += 1;
    } catch (error) {
      const code =
        error instanceof TransactionalEmailUnavailableError
          ? "email_unavailable"
          : (error instanceof Error ? error.name : "UnknownError").slice(0, 80);
      await server.prisma.alertNotification.update({
        where: { id: notification.id },
        data: {
          status: code === "email_unavailable" ? "UNAVAILABLE" : "FAILED",
          attemptCount: 1,
          lastErrorCode: code,
        },
      });
      unavailable += 1;
    }
  }
  const webhook = await queueWebhookNotification(server, input);
  return { queued: queued + webhook.queued, unavailable: unavailable + webhook.unavailable };
}

export async function retryAlertNotification(
  server: FastifyInstance,
  notificationId: string,
): Promise<{ readonly status: string; readonly attemptCount: number }> {
  const notification = await server.prisma.alertNotification.findUnique({
    where: { id: notificationId },
    include: { incident: { select: { scope: true, organizationId: true, title: true } } },
  });
  if (!notification) throw new Error("alert_notification_not_found");
  if (notification.status === "QUEUED") {
    return { status: notification.status, attemptCount: notification.attemptCount };
  }
  if (notification.channel === "WEBHOOK") {
    const webhookUrl = server.appConfig.alertWebhookUrl;
    const webhookSecret = server.appConfig.alertWebhookSecret;
    if (!webhookUrl || !webhookSecret) {
      const updated = await server.prisma.alertNotification.update({
        where: { id: notification.id },
        data: {
          status: "UNAVAILABLE",
          attemptCount: notification.attemptCount + 1,
          lastErrorCode: "webhook_unavailable",
        },
      });
      return { status: updated.status, attemptCount: updated.attemptCount };
    }
    const incident = await server.prisma.alertIncident.findUnique({
      where: { id: notification.incidentId },
      select: {
        scope: true, organizationId: true, severity: true, signal: true,
        status: true, escalationLevel: true, firstSeenAt: true, title: true,
      },
    });
    if (!incident) throw new Error("alert_notification_not_found");
    const payload: AlertWebhookPayload = {
      notificationId: notification.id,
      incidentId: notification.incidentId,
      kind: notification.kind,
      title: incident.title,
      details: `Retry of ${notification.kind} notification.`,
      scope: incident.scope,
      organizationId: incident.organizationId,
      severity: incident.severity,
      signal: incident.signal,
      status: incident.status,
      escalationLevel: incident.escalationLevel,
      occurredAt: incident.firstSeenAt.toISOString(),
    };
    try {
      const result = await deliverAlertWebhook(
        { url: webhookUrl, secret: webhookSecret },
        payload,
        { allowLocal: server.appConfig.nodeEnv === "test" },
      );
      const delivered = result.statusCode >= 200 && result.statusCode < 300;
      const updated = await server.prisma.alertNotification.update({
        where: { id: notification.id },
        data: {
          status: delivered ? "QUEUED" : "FAILED",
          attemptCount: notification.attemptCount + 1,
          lastErrorCode: delivered ? null : `webhook_http_${result.statusCode}`,
        },
      });
      return { status: updated.status, attemptCount: updated.attemptCount };
    } catch (error) {
      const code = (error instanceof Error ? error.message : "UnknownError").slice(0, 80);
      const updated = await server.prisma.alertNotification.update({
        where: { id: notification.id },
        data: {
          status: "FAILED",
          attemptCount: notification.attemptCount + 1,
          lastErrorCode: code,
        },
      });
      return { status: updated.status, attemptCount: updated.attemptCount };
    }
  }
  try {
    const result = await server.prisma.$transaction(async (tx) =>
      queueTransactionalEmail(server, tx, {
        recipient: notification.recipient,
        templateId: "alert_notification",
        values: {
          details: `${notification.incident.title}\nRetry of ${notification.kind} notification.`.slice(0, 900),
        },
        idempotencyKey: `alert-notif-retry:${notification.id}:${notification.attemptCount + 1}`,
        organizationId:
          notification.incident.scope === "ORGANIZATION" && notification.incident.organizationId
            ? notification.incident.organizationId
            : SYSTEM_MAIL_ORGANIZATION_ID,
      }),
    );
    const updated = await server.prisma.alertNotification.update({
      where: { id: notification.id },
      data: {
        status: "QUEUED",
        attemptCount: notification.attemptCount + 1,
        emailMessageId: result.id,
        lastErrorCode: null,
      },
    });
    return { status: updated.status, attemptCount: updated.attemptCount };
  } catch (error) {
    const code =
      error instanceof TransactionalEmailUnavailableError
        ? "email_unavailable"
        : (error instanceof Error ? error.name : "UnknownError").slice(0, 80);
    const updated = await server.prisma.alertNotification.update({
      where: { id: notification.id },
      data: {
        status: code === "email_unavailable" ? "UNAVAILABLE" : "FAILED",
        attemptCount: notification.attemptCount + 1,
        lastErrorCode: code,
      },
    });
    return { status: updated.status, attemptCount: updated.attemptCount };
  }
}

export async function evaluateAlertRule(
  server: FastifyInstance,
  ruleId: string,
  context: SignalContext,
  now = new Date(),
): Promise<AlertEvaluationResult> {
  const rule = await server.prisma.alertRule.findUnique({ where: { id: ruleId } });
  if (!rule || !rule.enabled) {
    return { ruleId, signal: rule?.signal ?? "unknown", available: false, breached: false, incidentId: null, incidentStatus: null, notified: false };
  }
  const definition = signalById.get(rule.signal);
  const measured = definition
    ? await measureSignal(context, rule.signal, rule.organizationId)
    : { available: false as const, reason: "unknown_signal" };
  const threshold = Number(rule.threshold);
  const recoveryThreshold = rule.recoveryThreshold === null ? null : Number(rule.recoveryThreshold);
  const comparator = rule.comparator as AlertComparator;

  if (!measured.available) {
    await server.prisma.alertEvaluation.create({
      data: {
        ruleId: rule.id,
        organizationId: rule.organizationId,
        scope: rule.scope,
        signal: rule.signal,
        observedValue: null,
        threshold: rule.threshold,
        breached: false,
        unavailable: true,
      },
    });
    return { ruleId, signal: rule.signal, available: false, breached: false, incidentId: null, incidentStatus: null, notified: false };
  }

  const breached = compareSignal(measured.value, comparator, threshold);
  const recovered = !breached && recoverySatisfied(measured.value, comparator, threshold, recoveryThreshold);
  const fingerprint = alertFingerprint(rule.id, rule.scope as AlertScope, rule.organizationId);

  let incidentId: string | null = null;
  let incidentStatus: string | null = null;
  let notified = false;
  let notifyKind: AlertNotificationKind | null = null;
  let notifyTitle = "";
  let notifyDetails = "";

  await server.prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${ruleLockKey(rule.id)}))`;
    const active = await tx.alertIncident.findFirst({
      where: { fingerprint, status: { in: ["FIRING", "ACKNOWLEDGED", "SUPPRESSED"] } },
      orderBy: { firstSeenAt: "desc" },
    });

    if (breached) {
      if (!active) {
        const created = await tx.alertIncident.create({
          data: {
            ruleId: rule.id,
            organizationId: rule.organizationId,
            scope: rule.scope,
            fingerprint,
            status: "FIRING",
            severity: rule.severity,
            title: alertTitle(rule.name, rule.severity as AlertSeverity),
            observedValue: measured.value,
            threshold: rule.threshold,
            signal: rule.signal,
            firstSeenAt: now,
            lastSeenAt: now,
          },
        });
        incidentId = created.id;
        incidentStatus = created.status;
        if (rule.notify) {
          notifyKind = "FIRING";
          notifyTitle = created.title;
          notifyDetails = `Signal ${rule.signal} observed ${measured.value} (threshold ${comparator} ${threshold}).`;
        }
      } else {
        const suppressed = active.status === "SUPPRESSED" && active.suppressedUntil !== null && active.suppressedUntil > now;
        const updated = await tx.alertIncident.update({
          where: { id: active.id },
          data: {
            lastSeenAt: now,
            observedValue: measured.value,
            status: suppressed ? "SUPPRESSED" : active.status === "SUPPRESSED" ? "FIRING" : active.status,
            ...(active.status === "SUPPRESSED" && !suppressed ? { suppressedUntil: null } : {}),
          },
        });
        incidentId = updated.id;
        incidentStatus = updated.status;
        // Re-fire after suppression expiry notifies again (cooldown end).
        if (rule.notify && active.status === "SUPPRESSED" && !suppressed) {
          notifyKind = "FIRING";
          notifyTitle = updated.title;
          notifyDetails = `Signal ${rule.signal} still breached after cooldown: observed ${measured.value} (threshold ${comparator} ${threshold}).`;
        }
      }
    } else if (active && recovered) {
      const updated = await tx.alertIncident.update({
        where: { id: active.id },
        data: { status: "RESOLVED", resolvedAt: now, lastSeenAt: now, observedValue: measured.value },
      });
      incidentId = updated.id;
      incidentStatus = updated.status;
      if (rule.notify) {
        notifyKind = "RECOVERY";
        notifyTitle = updated.title;
        notifyDetails = `Signal ${rule.signal} recovered: observed ${measured.value}.`;
      }
    } else if (active) {
      // Hysteresis band: neither breached nor recovered — keep state.
      const updated = await tx.alertIncident.update({
        where: { id: active.id },
        data: { lastSeenAt: now, observedValue: measured.value },
      });
      incidentId = updated.id;
      incidentStatus = updated.status;
    }

    await tx.alertEvaluation.create({
      data: {
        ruleId: rule.id,
        organizationId: rule.organizationId,
        scope: rule.scope,
        signal: rule.signal,
        observedValue: measured.value,
        threshold: rule.threshold,
        breached,
        unavailable: false,
        incidentId,
      },
    });
  });

  if (notifyKind && incidentId) {
    const result = await queueAlertNotification(server, {
      incidentId,
      kind: notifyKind,
      title: notifyTitle,
      details: notifyDetails,
    });
    notified = result.queued > 0;
  }

  return {
    ruleId,
    signal: rule.signal,
    available: true,
    breached,
    incidentId,
    incidentStatus,
    notified,
  };
}

export interface EscalationTierInput {
  readonly escalationAfterMinutes: number;
  readonly escalationLevels: number | null;
  readonly escalationIntervalMinutes: number | null;
}

/**
 * L3-06 multi-level escalation: level 1 fires after
 * `escalationAfterMinutes`; each further level fires one
 * `escalationIntervalMinutes` later (default: same as the first
 * delay) up to `escalationLevels` total levels (default: 1, the
 * legacy single-level behavior). Returns the highest due level for
 * an incident age, or 0 when no tier is due yet.
 */
export function dueEscalationLevel(
  input: EscalationTierInput,
  ageMinutes: number,
): number {
  const maxLevels = input.escalationLevels ?? 1;
  if (ageMinutes < input.escalationAfterMinutes) return 0;
  const interval = input.escalationIntervalMinutes ?? input.escalationAfterMinutes;
  if (interval <= 0) return maxLevels;
  const steps = 1 + Math.floor((ageMinutes - input.escalationAfterMinutes) / interval);
  return Math.min(steps, maxLevels);
}

export async function escalateDueIncidents(
  server: FastifyInstance,
  now = new Date(),
  limit = 100,
): Promise<{ readonly escalated: number; readonly notificationsQueued: number }> {
  const due = await server.prisma.alertIncident.findMany({
    where: {
      status: { in: ["FIRING", "ACKNOWLEDGED"] },
      resolvedAt: null,
    },
    include: {
      rule: {
        select: {
          escalationAfterMinutes: true,
          escalationLevels: true,
          escalationIntervalMinutes: true,
          notify: true,
        },
      },
    },
    orderBy: { firstSeenAt: "asc" },
    take: limit,
  });
  let escalated = 0;
  let notificationsQueued = 0;
  for (const incident of due) {
    const ageMinutes = (now.getTime() - incident.firstSeenAt.getTime()) / 60_000;
    const dueLevel = dueEscalationLevel(incident.rule, ageMinutes);
    if (dueLevel <= incident.escalationLevel) continue;
    const updated = await server.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${ruleLockKey(incident.ruleId)}))`;
      const current = await tx.alertIncident.findUnique({ where: { id: incident.id } });
      if (!current || current.status === "RESOLVED") return null;
      if (dueLevel <= current.escalationLevel) return null;
      return tx.alertIncident.update({
        where: { id: current.id },
        data: { escalatedAt: now, escalationLevel: dueLevel },
      });
    });
    if (!updated) continue;
    escalated += 1;
    if (incident.rule.notify) {
      const result = await queueAlertNotification(server, {
        incidentId: updated.id,
        kind: "ESCALATION",
        title: updated.title,
        details: `Incident unacknowledged/unresolved for ${Math.round(ageMinutes)} minutes; escalated to level ${updated.escalationLevel}.`,
      });
      notificationsQueued += result.queued;
    }
  }
  return { escalated, notificationsQueued };
}

export async function runAlertEvaluation(
  server: FastifyInstance,
  context: SignalContext,
  options: { readonly limit?: number; readonly now?: Date } = {},
): Promise<AlertEvaluationRunResult> {
  const limit = options.limit ?? 200;
  const now = options.now ?? new Date();
  const rules = await server.prisma.alertRule.findMany({
    where: { enabled: true },
    orderBy: [{ scope: "asc" }, { createdAt: "asc" }],
    take: limit,
    select: { id: true, evaluationIntervalSec: true },
  });
  let incidentsFired = 0;
  let incidentsResolved = 0;
  let notificationsQueued = 0;
  let unavailableSignals = 0;
  let rulesSkipped = 0;
  for (const rule of rules) {
    // L3-05 per-rule due time: skip rules whose last evaluation is
    // younger than their configured interval (sweep runs per-minute,
    // so intervals ≤60s are always due).
    if (rule.evaluationIntervalSec > 60) {
      const last = await server.prisma.alertEvaluation.findFirst({
        where: { ruleId: rule.id },
        orderBy: { evaluatedAt: "desc" },
        select: { evaluatedAt: true },
      });
      if (last && now.getTime() - last.evaluatedAt.getTime() < rule.evaluationIntervalSec * 1_000) {
        rulesSkipped += 1;
        continue;
      }
    }
    const before = await server.prisma.alertIncident.count({
      where: { ruleId: rule.id, status: { in: ["FIRING", "ACKNOWLEDGED", "SUPPRESSED"] } },
    });
    const result = await evaluateAlertRule(server, rule.id, context, now);
    if (!result.available) unavailableSignals += 1;
    if (result.incidentStatus === "RESOLVED") incidentsResolved += 1;
    else if (result.incidentId && before === 0 && result.incidentStatus === "FIRING") incidentsFired += 1;
    if (result.notified) notificationsQueued += 1;
  }
  const escalation = await escalateDueIncidents(server, now);
  return {
    rulesEvaluated: rules.length - rulesSkipped,
    rulesSkipped,
    incidentsFired,
    incidentsResolved,
    incidentsEscalated: escalation.escalated,
    notificationsQueued: notificationsQueued + escalation.notificationsQueued,
    unavailableSignals,
  };
}

export async function acknowledgeAlertIncident(
  prisma: PrismaClient,
  incidentId: string,
  actorId: string,
  now = new Date(),
): Promise<{ readonly id: string; readonly status: string }> {
  return prisma.$transaction(async (tx) => {
    const incident = await tx.alertIncident.findUnique({ where: { id: incidentId } });
    if (!incident) throw new Error("alert_incident_not_found");
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${ruleLockKey(incident.ruleId)}))`;
    const current = await tx.alertIncident.findUnique({ where: { id: incidentId } });
    if (!current) throw new Error("alert_incident_not_found");
    if (current.status !== "FIRING" && current.status !== "SUPPRESSED") {
      throw new Error("alert_incident_not_acknowledgeable");
    }
    const updated = await tx.alertIncident.update({
      where: { id: current.id },
      data: {
        status: "ACKNOWLEDGED",
        acknowledgedAt: now,
        acknowledgedById: actorId,
        suppressedUntil: null,
      },
    });
    return { id: updated.id, status: updated.status };
  });
}

export async function suppressAlertIncident(
  prisma: PrismaClient,
  incidentId: string,
  actorId: string,
  minutes: number,
  now = new Date(),
): Promise<{ readonly id: string; readonly status: string; readonly suppressedUntil: Date }> {
  void actorId;
  return prisma.$transaction(async (tx) => {
    const incident = await tx.alertIncident.findUnique({ where: { id: incidentId } });
    if (!incident) throw new Error("alert_incident_not_found");
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${ruleLockKey(incident.ruleId)}))`;
    const current = await tx.alertIncident.findUnique({ where: { id: incidentId } });
    if (!current) throw new Error("alert_incident_not_found");
    if (current.status === "RESOLVED") throw new Error("alert_incident_resolved");
    const suppressedUntil = new Date(now.getTime() + minutes * 60_000);
    const updated = await tx.alertIncident.update({
      where: { id: current.id },
      data: { status: "SUPPRESSED", suppressedUntil },
    });
    return { id: updated.id, status: updated.status, suppressedUntil };
  });
}

export function defaultSignalContext(
  server: FastifyInstance,
): SignalContext {
  const apiPort = server.appConfig.port;
  return {
    prisma: server.prisma,
    storageDirectory: server.appConfig.storageDirectory,
    storageMaximumBytes: server.appConfig.storageMaximumBytes,
    storageStatistics: server.customerStorage
      ? async () => {
          const stats = await server.customerStorage!.store.statistics();
          return stats;
        }
      : null,
    // L3-02: real loopback liveness probe of the API process. In
    // split deployments the worker probes its configured API port on
    // loopback; connection failure is a genuine unavailable signal.
    apiHealthProbe: async () => {
      try {
        const { request } = await import("node:http");
        return await new Promise<boolean>((resolvePromise) => {
          const req = request(
            {
              host: "127.0.0.1",
              port: apiPort,
              method: "GET",
              path: "/health/live",
              timeout: 2_000,
            },
            (res) => {
              res.resume();
              res.once("end", () => resolvePromise(res.statusCode === 200));
            },
          );
          req.once("error", () => resolvePromise(false));
          req.once("timeout", () => {
            req.destroy();
            resolvePromise(false);
          });
          req.end();
        });
      } catch {
        return false;
      }
    },
  };
}

export { Prisma };
