import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { requireSession } from "./auth.js";
import {
  elevatedOrganizationRoles,
  requireOrganizationMember,
} from "./authorization.js";
import { createRateLimit, recordAudit, sendApiError } from "./common.js";
import { requireSupportAgent } from "./support-routes.js";
import { SupportAgentRole } from "./generated/prisma/client.js";
import {
  ALERT_SIGNALS,
  signalById,
  type AlertScope,
  type AlertSeverity,
} from "./alerting-signals.js";
import {
  acknowledgeAlertIncident,
  defaultSignalContext,
  evaluateAlertRule,
  retryAlertNotification,
  runAlertEvaluation,
  suppressAlertIncident,
} from "./alerting.js";

/**
 * Phase 6 Step 3 — alerting APIs.
 *
 * Platform rules/incidents are staff-gated (support ADMIN). Customer
 * rules/incidents are organization-scoped (session + membership;
 * elevated role for writes). Every mutation is audited. All data comes
 * from persisted alert tables — no simulated counts.
 */

const orgParamsSchema = z.object({ organizationId: z.uuid() });
const incidentParamsSchema = z.object({ incidentId: z.uuid() });
const ruleParamsSchema = z.object({ ruleId: z.uuid() });

const severitySchema = z.enum(["WARNING", "CRITICAL"]);
const comparatorSchema = z.enum(["GT", "GTE", "LT", "LTE", "EQ", "NEQ"]);

const ruleBodySchema = z.object({
  name: z.string().trim().min(1).max(120),
  signal: z.string().trim().min(1).max(48),
  comparator: comparatorSchema,
  threshold: z.number().finite(),
  recoveryThreshold: z.number().finite().nullable().optional(),
  severity: severitySchema,
  windowMinutes: z.number().int().min(1).max(1440).default(5),
  evaluationIntervalSec: z.number().int().min(10).max(3600).default(60),
  cooldownMinutes: z.number().int().min(0).max(10080).default(15),
  escalationAfterMinutes: z.number().int().min(1).max(10080).default(60),
  escalationLevels: z.number().int().min(1).max(10).nullable().optional(),
  escalationIntervalMinutes: z.number().int().min(1).max(10080).nullable().optional(),
  notify: z.boolean().default(true),
  enabled: z.boolean().default(true),
}).strict();

function validateRuleBody(
  body: z.infer<typeof ruleBodySchema>,
  scope: AlertScope,
): string | null {
  const definition = signalById.get(body.signal);
  if (!definition) return "unknown_signal";
  if (definition.scope !== scope) return "signal_scope_mismatch";
  return null;
}

function serializeRule(rule: {
  id: string;
  organizationId: string | null;
  scope: string;
  name: string;
  signal: string;
  comparator: string;
  threshold: { toString(): string };
  recoveryThreshold: { toString(): string } | null;
  severity: string;
  windowMinutes: number;
  evaluationIntervalSec: number;
  cooldownMinutes: number;
  escalationAfterMinutes: number;
  escalationLevels: number | null;
  escalationIntervalMinutes: number | null;
  notify: boolean;
  enabled: boolean;
  createdAt: Date;
  updatedAt: Date;
}) {
  return {
    ...rule,
    threshold: rule.threshold.toString(),
    recoveryThreshold: rule.recoveryThreshold?.toString() ?? null,
    createdAt: rule.createdAt.toISOString(),
    updatedAt: rule.updatedAt.toISOString(),
  };
}

function serializeIncident(incident: {
  id: string;
  ruleId: string;
  organizationId: string | null;
  scope: string;
  status: string;
  severity: string;
  title: string;
  observedValue: { toString(): string } | null;
  threshold: { toString(): string };
  signal: string;
  firstSeenAt: Date;
  lastSeenAt: Date;
  acknowledgedAt: Date | null;
  resolvedAt: Date | null;
  escalatedAt: Date | null;
  escalationLevel: number;
  suppressedUntil: Date | null;
}) {
  return {
    id: incident.id,
    ruleId: incident.ruleId,
    organizationId: incident.organizationId,
    scope: incident.scope,
    status: incident.status,
    severity: incident.severity,
    title: incident.title,
    observedValue: incident.observedValue?.toString() ?? null,
    threshold: incident.threshold.toString(),
    signal: incident.signal,
    firstSeenAt: incident.firstSeenAt.toISOString(),
    lastSeenAt: incident.lastSeenAt.toISOString(),
    acknowledgedAt: incident.acknowledgedAt?.toISOString() ?? null,
    resolvedAt: incident.resolvedAt?.toISOString() ?? null,
    escalatedAt: incident.escalatedAt?.toISOString() ?? null,
    escalationLevel: incident.escalationLevel,
    suppressedUntil: incident.suppressedUntil?.toISOString() ?? null,
  };
}

export async function registerAlertingRoutes(server: FastifyInstance): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();
  const readPreHandler = [requireSession, createRateLimit(60, 60_000)];
  const writePreHandler = [requireSession, createRateLimit(20, 60_000)];

  // ------------------------------------------------------------- signals

  app.get(
    "/alerting/signals",
    {
      preHandler: readPreHandler,
      schema: { tags: ["Alerting"], summary: "Alert signal catalog (real telemetry only)" },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      return reply.send({ signals: ALERT_SIGNALS });
    },
  );

  // ------------------------------------------------------- platform rules

  app.get(
    "/alerting/rules",
    {
      preHandler: readPreHandler,
      schema: { tags: ["Alerting"], summary: "Platform alert rules (staff ADMIN)" },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const rules = await server.prisma.alertRule.findMany({
        where: { scope: "PLATFORM" },
        orderBy: { createdAt: "asc" },
        take: 200,
      });
      return reply.send({ rules: rules.map(serializeRule) });
    },
  );

  app.post(
    "/alerting/rules",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Alerting"],
        summary: "Create a platform alert rule (staff ADMIN, audited)",
        body: ruleBodySchema,
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const invalid = validateRuleBody(request.body, "PLATFORM");
      if (invalid) return sendApiError(reply, request.id, 400, invalid, "Alert rule is invalid");
      const rule = await server.prisma.alertRule.create({
        data: {
          organizationId: null,
          scope: "PLATFORM",
          name: request.body.name,
          signal: request.body.signal,
          comparator: request.body.comparator,
          threshold: request.body.threshold,
          recoveryThreshold: request.body.recoveryThreshold ?? null,
          severity: request.body.severity as AlertSeverity,
          windowMinutes: request.body.windowMinutes,
          evaluationIntervalSec: request.body.evaluationIntervalSec,
          cooldownMinutes: request.body.cooldownMinutes,
          escalationAfterMinutes: request.body.escalationAfterMinutes,
          escalationLevels: request.body.escalationLevels ?? null,
          escalationIntervalMinutes: request.body.escalationIntervalMinutes ?? null,
          notify: request.body.notify,
          enabled: request.body.enabled,
          createdById: agent.userId,
        },
      });
      await recordAudit(server.prisma, {
        actorId: agent.userId,
        organizationId: null,
        action: "alerting.rule_created",
        resourceType: "AlertRule",
        resourceId: rule.id,
        requestId: request.id,
        metadata: { scope: "PLATFORM", signal: rule.signal, severity: rule.severity },
      });
      return reply.code(201).send({ rule: serializeRule(rule) });
    },
  );

  app.patch(
    "/alerting/rules/:ruleId",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Alerting"],
        summary: "Update a platform alert rule (staff ADMIN, audited)",
        params: ruleParamsSchema,
        body: ruleBodySchema.partial(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const existing = await server.prisma.alertRule.findFirst({
        where: { id: request.params.ruleId, scope: "PLATFORM" },
      });
      if (!existing) return sendApiError(reply, request.id, 404, "not_found", "Alert rule not found");
      if (request.body.signal) {
        const invalid = validateRuleBody(
          { ...existing, ...request.body, threshold: Number(existing.threshold) } as z.infer<typeof ruleBodySchema>,
          "PLATFORM",
        );
        if (invalid) return sendApiError(reply, request.id, 400, invalid, "Alert rule is invalid");
      }
      const rule = await server.prisma.alertRule.update({
        where: { id: existing.id },
        data: {
          ...(request.body.name !== undefined ? { name: request.body.name } : {}),
          ...(request.body.signal !== undefined ? { signal: request.body.signal } : {}),
          ...(request.body.comparator !== undefined ? { comparator: request.body.comparator } : {}),
          ...(request.body.threshold !== undefined ? { threshold: request.body.threshold } : {}),
          ...(request.body.recoveryThreshold !== undefined ? { recoveryThreshold: request.body.recoveryThreshold } : {}),
          ...(request.body.severity !== undefined ? { severity: request.body.severity } : {}),
          ...(request.body.windowMinutes !== undefined ? { windowMinutes: request.body.windowMinutes } : {}),
          ...(request.body.evaluationIntervalSec !== undefined ? { evaluationIntervalSec: request.body.evaluationIntervalSec } : {}),
          ...(request.body.cooldownMinutes !== undefined ? { cooldownMinutes: request.body.cooldownMinutes } : {}),
          ...(request.body.escalationAfterMinutes !== undefined ? { escalationAfterMinutes: request.body.escalationAfterMinutes } : {}),
          ...(request.body.escalationLevels !== undefined ? { escalationLevels: request.body.escalationLevels } : {}),
          ...(request.body.escalationIntervalMinutes !== undefined ? { escalationIntervalMinutes: request.body.escalationIntervalMinutes } : {}),
          ...(request.body.notify !== undefined ? { notify: request.body.notify } : {}),
          ...(request.body.enabled !== undefined ? { enabled: request.body.enabled } : {}),
        },
      });
      await recordAudit(server.prisma, {
        actorId: agent.userId,
        organizationId: null,
        action: "alerting.rule_updated",
        resourceType: "AlertRule",
        resourceId: rule.id,
        requestId: request.id,
        metadata: { scope: "PLATFORM" },
      });
      return reply.send({ rule: serializeRule(rule) });
    },
  );

  // ---------------------------------------------------- platform incidents

  app.get(
    "/alerting/incidents",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Alerting"],
        summary: "Platform alert incidents (staff ADMIN)",
        querystring: z.object({
          status: z.enum(["FIRING", "ACKNOWLEDGED", "RESOLVED", "SUPPRESSED"]).optional(),
          limit: z.coerce.number().int().min(1).max(200).default(100),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const incidents = await server.prisma.alertIncident.findMany({
        where: {
          scope: "PLATFORM",
          ...(request.query.status ? { status: request.query.status } : {}),
        },
        orderBy: { lastSeenAt: "desc" },
        take: request.query.limit,
      });
      return reply.send({ incidents: incidents.map(serializeIncident) });
    },
  );

  app.post(
    "/alerting/incidents/:incidentId/acknowledge",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Alerting"],
        summary: "Acknowledge a platform incident (staff ADMIN, audited)",
        params: incidentParamsSchema,
        body: z.object({}).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const incident = await server.prisma.alertIncident.findFirst({
        where: { id: request.params.incidentId, scope: "PLATFORM" },
        select: { id: true },
      });
      if (!incident) return sendApiError(reply, request.id, 404, "not_found", "Alert incident not found");
      try {
        const result = await acknowledgeAlertIncident(server.prisma, incident.id, agent.userId);
        await recordAudit(server.prisma, {
          actorId: agent.userId,
          organizationId: null,
          action: "alerting.incident_acknowledged",
          resourceType: "AlertIncident",
          resourceId: incident.id,
          requestId: request.id,
          metadata: { scope: "PLATFORM" },
        });
        return reply.send({ incident: result });
      } catch {
        return sendApiError(reply, request.id, 409, "alert_incident_not_acknowledgeable", "Incident cannot be acknowledged in its current state");
      }
    },
  );

  app.post(
    "/alerting/incidents/:incidentId/suppress",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Alerting"],
        summary: "Suppress a platform incident for a cooldown period (staff ADMIN, audited)",
        params: incidentParamsSchema,
        body: z.object({ minutes: z.number().int().min(1).max(10080) }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const incident = await server.prisma.alertIncident.findFirst({
        where: { id: request.params.incidentId, scope: "PLATFORM" },
        select: { id: true },
      });
      if (!incident) return sendApiError(reply, request.id, 404, "not_found", "Alert incident not found");
      try {
        const result = await suppressAlertIncident(server.prisma, incident.id, agent.userId, request.body.minutes);
        await recordAudit(server.prisma, {
          actorId: agent.userId,
          organizationId: null,
          action: "alerting.incident_suppressed",
          resourceType: "AlertIncident",
          resourceId: incident.id,
          requestId: request.id,
          metadata: { scope: "PLATFORM", minutes: request.body.minutes },
        });
        return reply.send({
          incident: { id: result.id, status: result.status, suppressedUntil: result.suppressedUntil.toISOString() },
        });
      } catch {
        return sendApiError(reply, request.id, 409, "alert_incident_not_suppressible", "Incident cannot be suppressed in its current state");
      }
    },
  );

  app.get(
    "/alerting/notifications",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Alerting"],
        summary: "Platform alert notification history (staff ADMIN)",
        querystring: z.object({
          limit: z.coerce.number().int().min(1).max(200).default(100),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const notifications = await server.prisma.alertNotification.findMany({
        where: { incident: { scope: "PLATFORM" } },
        orderBy: { createdAt: "desc" },
        take: request.query.limit,
        select: {
          id: true, incidentId: true, kind: true, channel: true, recipient: true,
          status: true, attemptCount: true, emailMessageId: true, lastErrorCode: true,
          createdAt: true, updatedAt: true,
        },
      });
      return reply.send({
        notifications: notifications.map((n) => ({
          ...n,
          createdAt: n.createdAt.toISOString(),
          updatedAt: n.updatedAt.toISOString(),
        })),
      });
    },
  );

  app.post(
    "/alerting/notifications/:notificationId/retry",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Alerting"],
        summary: "Retry a platform alert notification (staff ADMIN, audited)",
        params: z.object({ notificationId: z.uuid() }),
        body: z.object({}).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const notification = await server.prisma.alertNotification.findFirst({
        where: { id: request.params.notificationId, incident: { scope: "PLATFORM" } },
        select: { id: true },
      });
      if (!notification) return sendApiError(reply, request.id, 404, "not_found", "Alert notification not found");
      const result = await retryAlertNotification(server, notification.id);
      await recordAudit(server.prisma, {
        actorId: agent.userId,
        organizationId: null,
        action: "alerting.notification_retried",
        resourceType: "AlertNotification",
        resourceId: notification.id,
        requestId: request.id,
        metadata: { scope: "PLATFORM", status: result.status, attemptCount: result.attemptCount },
      });
      return reply.send({ notification: result });
    },
  );

  app.post(
    "/alerting/evaluate",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Alerting"],
        summary: "Evaluate all enabled alert rules now (staff ADMIN, audited)",
        body: z.object({}).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const result = await runAlertEvaluation(server, defaultSignalContext(server));
      await recordAudit(server.prisma, {
        actorId: agent.userId,
        organizationId: null,
        action: "alerting.evaluation_run",
        resourceType: "AlertEvaluation",
        resourceId: null,
        requestId: request.id,
        metadata: { ...result },
      });
      return reply.send({ evaluation: result });
    },
  );

  // ------------------------------------------------------ customer rules

  app.get(
    "/organizations/:organizationId/alerting/rules",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Alerting"],
        summary: "Organization alert rules (members)",
        params: orgParamsSchema,
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      const member = await requireOrganizationMember(request, reply, organizationId);
      if (!member) return;
      const rules = await server.prisma.alertRule.findMany({
        where: { organizationId, scope: "ORGANIZATION" },
        orderBy: { createdAt: "asc" },
        take: 200,
      });
      return reply.send({ rules: rules.map(serializeRule) });
    },
  );

  app.post(
    "/organizations/:organizationId/alerting/rules",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Alerting"],
        summary: "Create an organization alert rule (elevated role, audited)",
        params: orgParamsSchema,
        body: ruleBodySchema,
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      const member = await requireOrganizationMember(request, reply, organizationId, elevatedOrganizationRoles);
      if (!member) return;
      const invalid = validateRuleBody(request.body, "ORGANIZATION");
      if (invalid) return sendApiError(reply, request.id, 400, invalid, "Alert rule is invalid");
      const rule = await server.prisma.alertRule.create({
        data: {
          organizationId,
          scope: "ORGANIZATION",
          name: request.body.name,
          signal: request.body.signal,
          comparator: request.body.comparator,
          threshold: request.body.threshold,
          recoveryThreshold: request.body.recoveryThreshold ?? null,
          severity: request.body.severity as AlertSeverity,
          windowMinutes: request.body.windowMinutes,
          evaluationIntervalSec: request.body.evaluationIntervalSec,
          cooldownMinutes: request.body.cooldownMinutes,
          escalationAfterMinutes: request.body.escalationAfterMinutes,
          escalationLevels: request.body.escalationLevels ?? null,
          escalationIntervalMinutes: request.body.escalationIntervalMinutes ?? null,
          notify: request.body.notify,
          enabled: request.body.enabled,
          createdById: member.userId,
        },
      });
      await recordAudit(server.prisma, {
        actorId: member.userId,
        organizationId,
        action: "alerting.rule_created",
        resourceType: "AlertRule",
        resourceId: rule.id,
        requestId: request.id,
        metadata: { scope: "ORGANIZATION", signal: rule.signal, severity: rule.severity },
      });
      return reply.code(201).send({ rule: serializeRule(rule) });
    },
  );

  app.get(
    "/organizations/:organizationId/alerting/incidents",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Alerting"],
        summary: "Organization alert incidents (members)",
        params: orgParamsSchema,
        querystring: z.object({
          status: z.enum(["FIRING", "ACKNOWLEDGED", "RESOLVED", "SUPPRESSED"]).optional(),
          limit: z.coerce.number().int().min(1).max(200).default(100),
        }).strict(),
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      const member = await requireOrganizationMember(request, reply, organizationId);
      if (!member) return;
      const incidents = await server.prisma.alertIncident.findMany({
        where: {
          organizationId,
          scope: "ORGANIZATION",
          ...(request.query.status ? { status: request.query.status } : {}),
        },
        orderBy: { lastSeenAt: "desc" },
        take: request.query.limit,
      });
      return reply.send({ incidents: incidents.map(serializeIncident) });
    },
  );

  app.get(
    "/organizations/:organizationId/alerting/notifications",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Alerting"],
        summary: "Organization alert notification history (members)",
        params: orgParamsSchema,
        querystring: z.object({
          limit: z.coerce.number().int().min(1).max(200).default(100),
        }).strict(),
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      const member = await requireOrganizationMember(request, reply, organizationId);
      if (!member) return;
      const notifications = await server.prisma.alertNotification.findMany({
        where: { incident: { organizationId, scope: "ORGANIZATION" } },
        orderBy: { createdAt: "desc" },
        take: request.query.limit,
        select: {
          id: true, incidentId: true, kind: true, channel: true, recipient: true,
          status: true, attemptCount: true, emailMessageId: true, lastErrorCode: true,
          createdAt: true, updatedAt: true,
        },
      });
      return reply.send({
        notifications: notifications.map((n) => ({
          ...n,
          createdAt: n.createdAt.toISOString(),
          updatedAt: n.updatedAt.toISOString(),
        })),
      });
    },
  );

  app.post(
    "/organizations/:organizationId/alerting/incidents/:incidentId/acknowledge",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Alerting"],
        summary: "Acknowledge an organization incident (elevated role, audited)",
        params: orgParamsSchema.extend({ incidentId: z.uuid() }),
        body: z.object({}).strict(),
      },
    },
    async (request, reply) => {
      const { organizationId, incidentId } = request.params;
      const member = await requireOrganizationMember(request, reply, organizationId, elevatedOrganizationRoles);
      if (!member) return;
      const incident = await server.prisma.alertIncident.findFirst({
        where: { id: incidentId, organizationId, scope: "ORGANIZATION" },
        select: { id: true },
      });
      if (!incident) return sendApiError(reply, request.id, 404, "not_found", "Alert incident not found");
      try {
        const result = await acknowledgeAlertIncident(server.prisma, incident.id, member.userId);
        await recordAudit(server.prisma, {
          actorId: member.userId,
          organizationId,
          action: "alerting.incident_acknowledged",
          resourceType: "AlertIncident",
          resourceId: incident.id,
          requestId: request.id,
          metadata: { scope: "ORGANIZATION" },
        });
        return reply.send({ incident: result });
      } catch {
        return sendApiError(reply, request.id, 409, "alert_incident_not_acknowledgeable", "Incident cannot be acknowledged in its current state");
      }
    },
  );

  app.post(
    "/organizations/:organizationId/alerting/evaluate",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Alerting"],
        summary: "Evaluate organization alert rules now (elevated role, audited)",
        params: orgParamsSchema,
        body: z.object({}).strict(),
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      const member = await requireOrganizationMember(request, reply, organizationId, elevatedOrganizationRoles);
      if (!member) return;
      const context = defaultSignalContext(server);
      const rules = await server.prisma.alertRule.findMany({
        where: { organizationId, scope: "ORGANIZATION", enabled: true },
        select: { id: true },
        take: 200,
      });
      let fired = 0;
      for (const rule of rules) {
        const result = await evaluateAlertRule(server, rule.id, context);
        if (result.incidentStatus === "FIRING") fired += 1;
      }
      await recordAudit(server.prisma, {
        actorId: member.userId,
        organizationId,
        action: "alerting.evaluation_run",
        resourceType: "AlertEvaluation",
        resourceId: null,
        requestId: request.id,
        metadata: { scope: "ORGANIZATION", rulesEvaluated: rules.length, firing: fired },
      });
      return reply.send({ evaluation: { rulesEvaluated: rules.length, firing: fired } });
    },
  );

}
