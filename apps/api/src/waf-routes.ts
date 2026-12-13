import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { requireSession } from "./auth.js";
import { elevatedOrganizationRoles, requireOrganizationMember } from "./authorization.js";
import { createRateLimit, recordAudit, sendApiError } from "./common.js";
import {
  activateProxyConfigurationVersion,
  createProxyConfigurationVersion,
  ProxyControlError,
} from "./proxy-control.js";
import { normalizeProxyHostname } from "./proxy-config.js";

const appParamsSchema = z.object({ applicationId: z.uuid() });
const policyParamsSchema = z.object({ applicationId: z.uuid(), policyId: z.uuid() });
const customParamsSchema = z.object({ applicationId: z.uuid(), ruleId: z.uuid() });

const policyUpdateSchema = z.object({
  enabled: z.boolean().optional(),
  hostname: z.string().trim().min(1).max(253).nullable().optional(),
  maxInspectionBodyBytes: z.number().int().min(1024).max(262144).optional(),
  managedSensitivity: z.enum(["LOW", "STANDARD", "STRICT"]).optional(),
}).refine((value) => Object.keys(value).length > 0);

const customRuleSchema = z.object({
  name: z.string().trim().min(2).max(120),
  category: z.enum(["SQLI","XSS","PATH_TRAVERSAL","COMMAND_INJECTION","LFI","RFI","MALICIOUS_HEADER","PROTOCOL_ANOMALY","SUSPICIOUS_METHOD","MALFORMED_ENCODING"]),
  action: z.enum(["BLOCK","ALLOW","LOG"], {
    error: "WAF action must be BLOCK, ALLOW or LOG; CHALLENGE is not supported by the proxy runtime",
  }),
  priority: z.number().int().min(0).max(100000),
  enabled: z.boolean().default(true),
  literal: z.string().trim().min(1).max(512)
    .refine((value) => !/[(?{\\*+|^$]/.test(value), "Custom rules accept literal text only"),
}).strict();

// PATCH must distinguish "enabled omitted" from "enabled: true": the create
// schema's .default(true) would otherwise silently re-enable a disabled rule
// on any partial update that omits the field.
const customRuleUpdateSchema = z.object({
  name: z.string().trim().min(2).max(120).optional(),
  category: z.enum(["SQLI","XSS","PATH_TRAVERSAL","COMMAND_INJECTION","LFI","RFI","MALICIOUS_HEADER","PROTOCOL_ANOMALY","SUSPICIOUS_METHOD","MALFORMED_ENCODING"]).optional(),
  action: z.enum(["BLOCK","ALLOW","LOG"], {
    error: "WAF action must be BLOCK, ALLOW or LOG; CHALLENGE is not supported by the proxy runtime",
  }).optional(),
  priority: z.number().int().min(0).max(100000).optional(),
  enabled: z.boolean().optional(),
  literal: z.string().trim().min(1).max(512)
    .refine((value) => !/[(?{\\*+|^$]/.test(value), "Custom rules accept literal text only")
    .optional(),
}).strict().refine((value) => Object.keys(value).length > 0, {
  message: "At least one field must be provided",
});

async function findApplication(server: FastifyInstance, organizationId: string, applicationId: string) {
  return server.prisma.proxyApplication.findFirst({
    where: { id: applicationId, organizationId, archivedAt: null },
  });
}

export async function registerWafRoutes(server: FastifyInstance): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.get("/waf/managed-rules", {
    preHandler: requireSession,
    schema: { tags: ["WAF"], querystring: z.object({ organizationId: z.uuid() }) },
  }, async (request, reply) => {
    const member = await requireOrganizationMember(request, reply, request.query.organizationId);
    if (!member) return;
    const rules = await server.prisma.wafManagedRule.findMany({
      where: { enabled: true, deletedAt: null },
      orderBy: [{ priority: "asc" }, { id: "asc" }],
    });
    return reply.send({
      rules: rules.map((rule) => ({
        id: rule.id,
        name: rule.name,
        description: rule.description,
        category: rule.category,
        action: rule.action,
        priority: rule.priority,
        sensitivity: rule.sensitivity,
        version: rule.version,
      })),
    });
  });

  app.get("/proxy-applications/:applicationId/waf", {
    preHandler: requireSession,
    schema: { tags: ["WAF"], params: appParamsSchema, querystring: z.object({ organizationId: z.uuid() }) },
  }, async (request, reply) => {
    const application = await findApplication(server, request.query.organizationId, request.params.applicationId);
    if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    const member = await requireOrganizationMember(request, reply, application.organizationId);
    if (!member) return;
    const policies = await server.prisma.wafPolicy.findMany({
      where: { organizationId: application.organizationId, proxyApplicationId: application.id },
      include: { customRules: { where: { deletedAt: null }, orderBy: [{ priority: "asc" }, { name: "asc" }] } },
      orderBy: [{ hostname: "asc" }, { createdAt: "asc" }],
    });
    return reply.send({
      policies: policies.map((policy) => ({
        id: policy.id,
        hostname: policy.hostname,
        enabled: policy.enabled,
        status: policy.status,
        maxInspectionBodyBytes: policy.maxInspectionBodyBytes,
        managedSensitivity: policy.managedSensitivity,
        desiredHash: policy.desiredHash,
        runtimeHash: policy.runtimeHash,
        runtimeGeneration: policy.runtimeGeneration,
        failureCode: policy.failureCode,
        activatedAt: policy.activatedAt,
        customRules: policy.customRules.map((rule) => ({
          id: rule.id, name: rule.name, category: rule.category, action: rule.action,
          priority: rule.priority, enabled: rule.enabled, literal: rule.literal, version: rule.version,
        })),
        unsupportedRules: policy.customRules
          .filter((rule) => rule.action === "CHALLENGE")
          .map((rule) => ({
            id: rule.id, name: rule.name, category: rule.category, action: rule.action,
            reason: "challenge_actions_require_a_separate_secure_challenge_flow",
          })),
      })),
      challenge: { supported: false, reason: "challenge_actions_require_a_separate_secure_challenge_flow" },
    });
  });

  app.put("/proxy-applications/:applicationId/waf", {
    preHandler: [requireSession, createRateLimit(20, 60_000)],
    schema: { tags: ["WAF"], params: appParamsSchema, querystring: z.object({ organizationId: z.uuid() }), body: policyUpdateSchema },
  }, async (request, reply) => {
    const application = await findApplication(server, request.query.organizationId, request.params.applicationId);
    if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    const member = await requireOrganizationMember(request, reply, application.organizationId, elevatedOrganizationRoles);
    if (!member) return;
    let hostname: string | null = request.body.hostname ?? null;
    if (hostname) {
      try {
        hostname = normalizeProxyHostname(hostname);
      } catch {
        return sendApiError(reply, request.id, 400, "invalid_hostname", "WAF hostname is invalid");
      }
    }
    if (hostname) {
      const valid = await server.prisma.proxyHostname.findFirst({
        where: { organizationId: application.organizationId, proxyApplicationId: application.id, hostname, removedAt: null },
      });
      if (!valid) return sendApiError(reply, request.id, 404, "hostname_not_found", "Hostname is not assigned to this application");
    }
    const existingPolicy = await server.prisma.wafPolicy.findFirst({
      where: hostname === null
        ? { organizationId: application.organizationId, proxyApplicationId: application.id, hostname: null }
        : { organizationId: application.organizationId, proxyApplicationId: application.id, hostname },
    });
    const policy = existingPolicy
      ? await server.prisma.wafPolicy.update({
        where: { id: existingPolicy.id },
        data: {
          ...(request.body.enabled !== undefined ? { enabled: request.body.enabled } : {}),
          ...(request.body.maxInspectionBodyBytes !== undefined ? { maxInspectionBodyBytes: request.body.maxInspectionBodyBytes } : {}),
          ...(request.body.managedSensitivity !== undefined ? { managedSensitivity: request.body.managedSensitivity } : {}),
          status: "PENDING",
          failureCode: null,
        },
      })
      : await server.prisma.wafPolicy.create({
        data: {
          organizationId: application.organizationId,
          proxyApplicationId: application.id,
          hostname,
          enabled: request.body.enabled ?? false,
          status: "PENDING",
          maxInspectionBodyBytes: request.body.maxInspectionBodyBytes ?? 65536,
          managedSensitivity: request.body.managedSensitivity ?? "STANDARD",
        },
      });
    await recordAudit(server.prisma as never, {
      actorId: request.auth?.kind === "session" ? request.auth.userId : null,
      organizationId: application.organizationId,
      action: "waf.policy_updated",
      resourceType: "waf_policy",
      resourceId: policy.id,
      requestId: request.id,
      metadata: { enabled: policy.enabled, hostname, maxInspectionBodyBytes: policy.maxInspectionBodyBytes },
    }).catch(() => undefined);
    return reply.send({ policy: { id: policy.id, hostname: policy.hostname, enabled: policy.enabled, status: policy.status } });
  });

  app.post("/proxy-applications/:applicationId/waf/policies/:policyId/custom-rules", {
    preHandler: [requireSession, createRateLimit(20, 60_000)],
    schema: { tags: ["WAF"], params: policyParamsSchema, querystring: z.object({ organizationId: z.uuid() }), body: customRuleSchema },
  }, async (request, reply) => {
    const application = await findApplication(server, request.query.organizationId, request.params.applicationId);
    if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    const member = await requireOrganizationMember(request, reply, application.organizationId, elevatedOrganizationRoles);
    if (!member) return;
    const policy = await server.prisma.wafPolicy.findFirst({
      where: { id: request.params.policyId, organizationId: application.organizationId, proxyApplicationId: application.id },
    });
    if (!policy) return sendApiError(reply, request.id, 404, "not_found", "WAF policy not found");
    const rule = await server.prisma.wafCustomRule.create({
      data: {
        organizationId: application.organizationId,
        policyId: policy.id,
        name: request.body.name,
        category: request.body.category,
        action: request.body.action,
        priority: request.body.priority,
        enabled: request.body.enabled,
        literal: request.body.literal,
      },
    });
    await server.prisma.wafPolicy.update({
      where: { id: rule.policyId },
      data: { status: "PENDING", failureCode: null },
    });
    await recordAudit(server.prisma as never, {
      actorId: request.auth?.kind === "session" ? request.auth.userId : null,
      organizationId: application.organizationId,
      action: "waf.custom_rule_created",
      resourceType: "waf_custom_rule",
      resourceId: rule.id,
      requestId: request.id,
      metadata: { category: rule.category, action: rule.action, priority: rule.priority },
    }).catch(() => undefined);
    return reply.code(201).send({ rule: { id: rule.id, name: rule.name, category: rule.category, action: rule.action, priority: rule.priority, enabled: rule.enabled, literal: rule.literal, version: rule.version } });
  });

  app.patch("/proxy-applications/:applicationId/waf/rules/:ruleId", {
    preHandler: [requireSession, createRateLimit(20, 60_000)],
    schema: { tags: ["WAF"], params: customParamsSchema, querystring: z.object({ organizationId: z.uuid() }), body: customRuleUpdateSchema },
  }, async (request, reply) => {
    const application = await findApplication(server, request.query.organizationId, request.params.applicationId);
    if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    const member = await requireOrganizationMember(request, reply, application.organizationId, elevatedOrganizationRoles);
    if (!member) return;
    const existing = await server.prisma.wafCustomRule.findFirst({
      where: { id: request.params.ruleId, organizationId: application.organizationId, deletedAt: null },
    });
    if (!existing) return sendApiError(reply, request.id, 404, "not_found", "WAF custom rule not found");
    const rule = await server.prisma.wafCustomRule.update({
      where: { id: existing.id },
      data: {
        ...(request.body.name !== undefined ? { name: request.body.name } : {}),
        ...(request.body.category !== undefined ? { category: request.body.category } : {}),
        ...(request.body.action !== undefined ? { action: request.body.action } : {}),
        ...(request.body.priority !== undefined ? { priority: request.body.priority } : {}),
        ...(request.body.enabled !== undefined ? { enabled: request.body.enabled } : {}),
        ...(request.body.literal !== undefined ? { literal: request.body.literal } : {}),
        version: { increment: 1 },
      },
    });
    await server.prisma.wafPolicy.update({
      where: { id: existing.policyId },
      data: { status: "PENDING", failureCode: null },
    });
    await recordAudit(server.prisma as never, {
      actorId: request.auth?.kind === "session" ? request.auth.userId : null,
      organizationId: application.organizationId,
      action: "waf.custom_rule_updated",
      resourceType: "waf_custom_rule",
      resourceId: rule.id,
      requestId: request.id,
      metadata: { category: rule.category, action: rule.action, priority: rule.priority, enabled: rule.enabled, version: rule.version },
    }).catch(() => undefined);
    return reply.send({ rule: { id: rule.id, name: rule.name, category: rule.category, action: rule.action, priority: rule.priority, enabled: rule.enabled, literal: rule.literal, version: rule.version } });
  });

  app.delete("/proxy-applications/:applicationId/waf/rules/:ruleId", {
    preHandler: [requireSession, createRateLimit(20, 60_000)],
    schema: { tags: ["WAF"], params: customParamsSchema, querystring: z.object({ organizationId: z.uuid() }) },
  }, async (request, reply) => {
    const application = await findApplication(server, request.query.organizationId, request.params.applicationId);
    if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    const member = await requireOrganizationMember(request, reply, application.organizationId, elevatedOrganizationRoles);
    if (!member) return;
    const existing = await server.prisma.wafCustomRule.findFirst({
      where: { id: request.params.ruleId, organizationId: application.organizationId, deletedAt: null },
    });
    if (!existing) return sendApiError(reply, request.id, 404, "not_found", "WAF custom rule not found");
    await server.prisma.wafCustomRule.update({
      where: { id: existing.id },
      data: { deletedAt: new Date(), enabled: false },
    });
    await server.prisma.wafPolicy.update({
      where: { id: existing.policyId },
      data: { status: "PENDING", failureCode: null },
    });
    await recordAudit(server.prisma as never, {
      actorId: request.auth?.kind === "session" ? request.auth.userId : null,
      organizationId: application.organizationId,
      action: "waf.custom_rule_deleted",
      resourceType: "waf_custom_rule",
      resourceId: existing.id,
      requestId: request.id,
    }).catch(() => undefined);
    return reply.code(204).send();
  });

  app.post("/proxy-applications/:applicationId/waf/activate", {
    preHandler: [requireSession, createRateLimit(10, 60_000)],
    schema: { tags: ["WAF"], params: appParamsSchema, querystring: z.object({ organizationId: z.uuid() }) },
  }, async (request, reply) => {
    const application = await findApplication(server, request.query.organizationId, request.params.applicationId);
    if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    const member = await requireOrganizationMember(request, reply, application.organizationId, elevatedOrganizationRoles);
    if (!member) return;
    try {
      const result = await server.prisma.$transaction(async (transaction) => {
        const created = await createProxyConfigurationVersion(
          transaction, application.organizationId, application.id,
          request.auth?.kind === "session" ? request.auth.userId : "",
          { localDevelopmentOriginAddresses: server.appConfig.proxyLocalDevelopmentOriginAddresses },
        );
        const activation = await activateProxyConfigurationVersion(
          transaction, application.organizationId, application.id,
          created.id,
          request.auth?.kind === "session" ? request.auth.userId : "",
          request.id,
        );
        await transaction.wafPolicy.updateMany({
          where: { organizationId: application.organizationId, proxyApplicationId: application.id },
          data: { status: "PENDING", desiredHash: created.snapshotHash, failureCode: null },
        });
        return { created, activation };
      });
      await recordAudit(server.prisma as never, {
        actorId: request.auth?.kind === "session" ? request.auth.userId : null,
        organizationId: application.organizationId,
        action: "waf.configuration_activated",
        resourceType: "waf_policy",
        resourceId: application.id,
        requestId: request.id,
        metadata: { configurationVersion: result.created.version, snapshotHash: result.created.snapshotHash },
      }).catch(() => undefined);
      return reply.send({
        status: "PENDING",
        configurationVersion: result.created.version,
        snapshotHash: result.created.snapshotHash,
        activation: result.activation.status,
      });
    } catch (error) {
      if (error instanceof ProxyControlError) {
        return sendApiError(reply, request.id, 400, error.code, error.message);
      }
      throw error;
    }
  });

  app.get("/proxy-applications/:applicationId/waf/events", {
    preHandler: requireSession,
    schema: {
      tags: ["WAF"], params: appParamsSchema,
      querystring: z.object({
        organizationId: z.uuid(), action: z.enum(["BLOCK","ALLOW","LOG"]).optional(),
        category: z.enum(["SQLI","XSS","PATH_TRAVERSAL","COMMAND_INJECTION","LFI","RFI","MALICIOUS_HEADER","PROTOCOL_ANOMALY","SUSPICIOUS_METHOD","MALFORMED_ENCODING"]).optional(),
        hostname: z.string().trim().max(253).optional(),
        cursor: z.uuid().optional(), limit: z.coerce.number().int().min(1).max(100).default(50),
      }),
    },
  }, async (request, reply) => {
    const application = await findApplication(server, request.query.organizationId, request.params.applicationId);
    if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    const member = await requireOrganizationMember(request, reply, application.organizationId);
    if (!member) return;
    const events = await server.prisma.wafSecurityEvent.findMany({
      where: {
        organizationId: application.organizationId,
        proxyApplicationId: application.id,
        ...(request.query.action ? { action: request.query.action } : {}),
        ...(request.query.category ? { category: request.query.category } : {}),
        ...(request.query.hostname ? { hostname: request.query.hostname } : {}),
      },
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      take: request.query.limit + 1,
      ...(request.query.cursor ? { cursor: { id: request.query.cursor }, skip: 1 } : {}),
    });
    const page = events.slice(0, request.query.limit);
    return reply.send({
      events: page.map((event) => ({
        id: event.id, hostname: event.hostname, ruleId: event.ruleId,
        ruleVersion: event.ruleVersion, category: event.category, action: event.action,
        method: event.method, normalizedPath: event.normalizedPath,
        correlationId: event.correlationId, createdAt: event.createdAt,
        sourceIp: event.sourceIpHash ? "hashed" : null,
      })),
      nextCursor: events.length > request.query.limit ? page.at(-1)?.id ?? null : null,
    });
  });

  app.get("/proxy-applications/:applicationId/waf/analytics", {
    preHandler: requireSession,
    schema: { tags: ["WAF"], params: appParamsSchema, querystring: z.object({ organizationId: z.uuid(), hours: z.coerce.number().int().min(1).max(168).default(24) }) },
  }, async (request, reply) => {
    const application = await findApplication(server, request.query.organizationId, request.params.applicationId);
    if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    const member = await requireOrganizationMember(request, reply, application.organizationId);
    if (!member) return;
    const since = new Date(Date.now() - request.query.hours * 60 * 60 * 1000);
    const events = await server.prisma.wafSecurityEvent.findMany({
      where: { organizationId: application.organizationId, proxyApplicationId: application.id, createdAt: { gte: since } },
      select: { action: true, category: true, ruleId: true },
    });
    const counts = new Map<string, number>();
    for (const event of events) {
      counts.set(event.action, (counts.get(event.action) ?? 0) + 1);
      if (event.category) counts.set(`category:${event.category}`, (counts.get(`category:${event.category}`) ?? 0) + 1);
      if (event.ruleId) counts.set(`rule:${event.ruleId}`, (counts.get(`rule:${event.ruleId}`) ?? 0) + 1);
    }
    return reply.send({
      since,
      detections: events.filter((event) => event.action === "BLOCK" || event.action === "LOG").length,
      blocked: counts.get("BLOCK") ?? 0,
      logged: counts.get("LOG") ?? 0,
      allowed: counts.get("ALLOW") ?? 0,
      categories: Object.fromEntries([...counts].filter(([key]) => key.startsWith("category:")).map(([key, value]) => [key.slice(9), value])),
      rules: Object.fromEntries([...counts].filter(([key]) => key.startsWith("rule:")).map(([key, value]) => [key.slice(5), value])),
    });
  });

  app.post("/proxy-applications/:applicationId/waf/events/retention", {
    preHandler: [requireSession, createRateLimit(2, 60_000)],
    schema: { tags: ["WAF"], params: appParamsSchema, querystring: z.object({ organizationId: z.uuid() }), body: z.object({ retentionDays: z.number().int().min(1).max(365) }) },
  }, async (request, reply) => {
    const application = await findApplication(server, request.query.organizationId, request.params.applicationId);
    if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    const member = await requireOrganizationMember(request, reply, application.organizationId, elevatedOrganizationRoles);
    if (!member) return;
    const cutoff = new Date(Date.now() - request.body.retentionDays * 24 * 60 * 60 * 1000);
    const deleted = await server.prisma.wafSecurityEvent.deleteMany({
      where: { organizationId: application.organizationId, proxyApplicationId: application.id, createdAt: { lt: cutoff } },
    });
    await recordAudit(server.prisma as never, {
      actorId: request.auth?.kind === "session" ? request.auth.userId : null,
      organizationId: application.organizationId,
      action: "waf.events_retention_applied",
      resourceType: "waf_security_events",
      resourceId: application.id,
      requestId: request.id,
      metadata: { retentionDays: request.body.retentionDays, deletedCount: deleted.count },
    }).catch(() => undefined);
    return reply.send({ deleted: deleted.count, cutoff });
  });
}
