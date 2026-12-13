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

const policyParams = z.object({ policyId: z.uuid() });
const appParams = z.object({ applicationId: z.uuid() });
const scopes = ["SOURCE_IP", "USER", "API_KEY", "ORGANIZATION", "APPLICATION", "HOSTNAME", "ENDPOINT"] as const;
const policyShape = {
  proxyApplicationId: z.uuid().nullable().optional(),
  hostname: z.string().trim().min(1).max(253).nullable().optional(),
  endpointPattern: z.string().trim().min(1).max(512).nullable().optional()
    .refine((value) => value == null || (value.startsWith("/") && !/[?*#\r\n]/.test(value))),
  methods: z.array(z.string().regex(/^[A-Z]{3,16}$/)).max(16).default([]),
  scopeTypes: z.array(z.enum(scopes)).min(1).max(scopes.length),
  algorithm: z.enum(["SLIDING_WINDOW", "TOKEN_BUCKET"]),
  action: z.enum(["BLOCK", "LOG"]),
  enabled: z.boolean().default(true),
  priority: z.number().int().min(0).max(100_000).default(100),
  requestLimit: z.number().int().min(1).max(10_000).optional(),
  windowMs: z.number().int().min(1_000).max(86_400_000).optional(),
  bucketCapacity: z.number().int().min(1).max(10_000).optional(),
  refillPerSecond: z.number().min(0.0001).max(100_000).optional(),
};

const policySchema = z.object(policyShape).strict().superRefine((policy, context) => {
  if (new Set(policy.scopeTypes).size !== policy.scopeTypes.length) {
    context.addIssue({ code: "custom", path: ["scopeTypes"], message: "Scopes must be unique" });
  }
  if (policy.algorithm === "SLIDING_WINDOW" && (policy.requestLimit === undefined || policy.windowMs === undefined)) {
    context.addIssue({ code: "custom", path: ["algorithm"], message: "Sliding-window policies require a request limit and window" });
  }
  if (policy.algorithm === "TOKEN_BUCKET" && (policy.bucketCapacity === undefined || policy.refillPerSecond === undefined)) {
    context.addIssue({ code: "custom", path: ["algorithm"], message: "Token-bucket policies require capacity and refill rate" });
  }
});

const policyPatchSchema = z.object({
  expectedVersion: z.number().int().positive().optional(),
  algorithm: z.enum(["SLIDING_WINDOW", "TOKEN_BUCKET"]).optional(),
  enabled: z.boolean().optional(),
  action: z.enum(["BLOCK", "LOG"]).optional(),
  scopeTypes: z.array(z.enum(scopes)).min(1).max(scopes.length).optional(),
  priority: z.number().int().min(0).max(100_000).optional(),
  requestLimit: z.number().int().min(1).max(10_000).nullable().optional(),
  windowMs: z.number().int().min(1_000).max(86_400_000).optional(),
  bucketCapacity: z.number().int().min(1).max(10_000).nullable().optional(),
  refillPerSecond: z.number().min(0.0001).max(100_000).optional(),
  endpointPattern: policyShape.endpointPattern,
  methods: policyShape.methods.optional(),
  hostname: policyShape.hostname,
}).strict().refine((value) => Object.keys(value).length > 0);

async function findPolicy(server: FastifyInstance, policyId: string, organizationId: string) {
  return server.prisma.rateLimitPolicy.findFirst({ where: { id: policyId, organizationId } });
}

export async function registerRateLimitRoutes(server: FastifyInstance): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.get("/rate-limits/policies", {
    preHandler: requireSession,
    schema: { tags: ["Rate Limiting"], querystring: z.object({ organizationId: z.uuid() }) },
  }, async (request, reply) => {
    const member = await requireOrganizationMember(request, reply, request.query.organizationId);
    if (!member) return;
    const policies = await server.prisma.rateLimitPolicy.findMany({
      where: { organizationId: member.organizationId },
      orderBy: [{ priority: "asc" }, { createdAt: "asc" }],
    });
    return reply.send({ policies });
  });

  app.post("/rate-limits/policies", {
    preHandler: [requireSession, createRateLimit(20, 60_000)],
    schema: { tags: ["Rate Limiting"], querystring: z.object({ organizationId: z.uuid() }), body: policySchema },
  }, async (request, reply) => {
    const member = await requireOrganizationMember(request, reply, request.query.organizationId, elevatedOrganizationRoles);
    if (!member) return;
    const input = request.body;
    if (input.scopeTypes.includes("APPLICATION") && !input.proxyApplicationId) {
      return sendApiError(reply, request.id, 400, "application_scope_required", "Application scope requires a proxy application");
    }
    if (input.scopeTypes.includes("HOSTNAME") && !input.hostname) {
      return sendApiError(reply, request.id, 400, "hostname_scope_required", "Hostname scope requires a hostname");
    }
    if (input.scopeTypes.includes("ENDPOINT") && !input.endpointPattern) {
      return sendApiError(reply, request.id, 400, "endpoint_scope_required", "Endpoint scope requires an exact path pattern");
    }
    if (input.proxyApplicationId && input.scopeTypes.some((scope) => scope === "USER" || scope === "API_KEY")) {
      return sendApiError(reply, request.id, 400, "proxy_identity_unsupported", "Proxy policies cannot resolve user or API-key identities");
    }
    let hostname: string | null = input.hostname ?? null;
    if (hostname) {
      try {
        hostname = normalizeProxyHostname(hostname);
      } catch {
        return sendApiError(reply, request.id, 400, "invalid_hostname", "Rate-limit hostname is invalid");
      }
    }
    if (input.proxyApplicationId) {
      const application = await server.prisma.proxyApplication.findFirst({
        where: { id: input.proxyApplicationId, organizationId: member.organizationId, archivedAt: null },
        select: { id: true },
      });
      if (!application) return sendApiError(reply, request.id, 404, "application_not_found", "Proxy application not found");
    } else if (hostname) {
      return sendApiError(reply, request.id, 400, "hostname_requires_application", "Hostname scope requires an application");
    }
    if (hostname && input.proxyApplicationId) {
      const hostnameRecord = await server.prisma.proxyHostname.findFirst({
        where: { organizationId: member.organizationId, proxyApplicationId: input.proxyApplicationId, hostname, removedAt: null },
      });
      if (!hostnameRecord) return sendApiError(reply, request.id, 404, "hostname_not_found", "Hostname is not assigned to this application");
    }
    const versioned = input.proxyApplicationId !== undefined && input.proxyApplicationId !== null;
    const policy = await server.prisma.$transaction(async (transaction) => {
      await transaction.$queryRaw<Array<{ locked: string }>>`
        SELECT pg_advisory_xact_lock(hashtextextended(${"rate-limit-org:" + member.organizationId}, 0))::text AS "locked"
      `;
      const count = await transaction.rateLimitPolicy.count({
        where: { organizationId: member.organizationId },
      });
      if (count >= 500) return null;
      const created = await transaction.rateLimitPolicy.create({
        data: {
          organizationId: member.organizationId,
          proxyApplicationId: input.proxyApplicationId ?? null,
          hostname,
          endpointPattern: input.endpointPattern ?? null,
          methods: input.methods,
          scopeTypes: input.scopeTypes,
          algorithm: input.algorithm,
          action: input.action,
          enabled: input.enabled,
          priority: input.priority,
          requestLimit: input.algorithm === "SLIDING_WINDOW" ? input.requestLimit ?? null : null,
          windowMs: input.algorithm === "SLIDING_WINDOW" ? input.windowMs ?? null : null,
          bucketCapacity: input.algorithm === "TOKEN_BUCKET" ? input.bucketCapacity ?? null : null,
          refillPerSecond: input.algorithm === "TOKEN_BUCKET" ? input.refillPerSecond ?? null : null,
          activationStatus: versioned ? "PENDING" : "ACTIVE",
          activeVersion: versioned ? null : 1,
        },
      });
      await recordAudit(transaction, {
        actorId: request.auth?.kind === "session" ? request.auth.userId : null,
        organizationId: member.organizationId,
        action: "rate_limit.policy_created",
        resourceType: "rate_limit_policy",
        resourceId: created.id,
        requestId: request.id,
        metadata: { version: created.version, applicationId: created.proxyApplicationId },
      });
      return created;
    });
    if (!policy) {
      return sendApiError(reply, request.id, 409, "policy_limit_reached", "An organization may configure at most 500 rate-limit policies");
    }
    return reply.code(201).send({ policy });
  });

  app.patch("/rate-limits/policies/:policyId", {
    preHandler: [requireSession, createRateLimit(30, 60_000)],
    schema: { tags: ["Rate Limiting"], params: policyParams, querystring: z.object({ organizationId: z.uuid() }), body: policyPatchSchema },
  }, async (request, reply) => {
    const current = await findPolicy(server, request.params.policyId, request.query.organizationId);
    if (!current) return sendApiError(reply, request.id, 404, "not_found", "Rate-limit policy not found");
    const member = await requireOrganizationMember(request, reply, current.organizationId, elevatedOrganizationRoles);
    if (!member) return;
    const patch = request.body;
    const algorithm = patch.algorithm ?? current.algorithm;
    const scopeTypes = patch.scopeTypes ?? current.scopeTypes;
    const requestLimit = patch.requestLimit === undefined ? current.requestLimit : patch.requestLimit;
    const windowMs = patch.windowMs ?? current.windowMs;
    const bucketCapacity = patch.bucketCapacity === undefined ? current.bucketCapacity : patch.bucketCapacity;
    const refillPerSecond = patch.refillPerSecond ?? (current.refillPerSecond === null ? null : Number(current.refillPerSecond));
    if (
      (algorithm === "SLIDING_WINDOW" && (requestLimit === null || windowMs === null)) ||
      (algorithm === "TOKEN_BUCKET" && (bucketCapacity === null || refillPerSecond === null))
    ) {
      return sendApiError(reply, request.id, 400, "incomplete_algorithm_settings", "Policy changes must keep all required algorithm settings configured");
    }
    if (new Set(scopeTypes).size !== scopeTypes.length) {
      return sendApiError(reply, request.id, 400, "duplicate_scopes", "Policy scopes must be unique");
    }
    const hostname = patch.hostname === undefined ? current.hostname : patch.hostname;
    let normalizedHostname = hostname;
    if ((scopeTypes.includes("APPLICATION") || scopeTypes.includes("HOSTNAME")) && !current.proxyApplicationId) {
      return sendApiError(reply, request.id, 400, "proxy_scope_requires_application", "Application and hostname scopes require a proxy application");
    }
    if (scopeTypes.includes("HOSTNAME") && !hostname) {
      return sendApiError(reply, request.id, 400, "hostname_scope_required", "Hostname scope requires a hostname");
    }
    if (hostname && !current.proxyApplicationId) {
      return sendApiError(reply, request.id, 400, "hostname_requires_application", "Hostname scope requires a proxy application");
    }
    const endpointPattern = patch.endpointPattern === undefined
      ? current.endpointPattern
      : patch.endpointPattern;
    if (scopeTypes.includes("ENDPOINT") && !endpointPattern) {
      return sendApiError(reply, request.id, 400, "endpoint_scope_required", "Endpoint scope requires an exact path pattern");
    }
    if (current.proxyApplicationId && scopeTypes.some((scope) => scope === "USER" || scope === "API_KEY")) {
      return sendApiError(reply, request.id, 400, "proxy_identity_unsupported", "Proxy policies cannot resolve user or API-key identities");
    }
    if (hostname && current.proxyApplicationId) {
      try {
        normalizedHostname = normalizeProxyHostname(hostname);
      } catch {
        return sendApiError(reply, request.id, 400, "invalid_hostname", "Rate-limit hostname is invalid");
      }
      const assigned = await server.prisma.proxyHostname.findFirst({
        where: {
          organizationId: current.organizationId,
          proxyApplicationId: current.proxyApplicationId,
          hostname: normalizedHostname,
          removedAt: null,
        },
        select: { id: true },
      });
      if (!assigned) return sendApiError(reply, request.id, 404, "hostname_not_found", "Hostname is not assigned to this application");
    }
    const policy = await server.prisma.$transaction(async (transaction) => {
      await transaction.$queryRaw<Array<{ locked: string }>>`
        SELECT pg_advisory_xact_lock(hashtextextended(${"rate-limit-policy:" + current.id}, 0))::text AS "locked"
      `;
      const locked = await transaction.rateLimitPolicy.findUniqueOrThrow({
        where: { id: current.id },
        select: { version: true },
      });
      if (patch.expectedVersion !== undefined && patch.expectedVersion !== locked.version) {
        return "stale" as const;
      }
      const updated = await transaction.rateLimitPolicy.update({
        where: { id: current.id },
        data: {
          ...(patch.enabled !== undefined ? { enabled: patch.enabled } : {}),
          ...(patch.action !== undefined ? { action: patch.action } : {}),
          ...(patch.algorithm !== undefined ? { algorithm: patch.algorithm } : {}),
          ...(patch.scopeTypes !== undefined ? { scopeTypes: patch.scopeTypes } : {}),
          ...(patch.priority !== undefined ? { priority: patch.priority } : {}),
          ...(patch.requestLimit !== undefined ? { requestLimit: patch.requestLimit } : {}),
          ...(patch.windowMs !== undefined ? { windowMs: patch.windowMs } : {}),
          ...(patch.bucketCapacity !== undefined ? { bucketCapacity: patch.bucketCapacity } : {}),
          ...(patch.refillPerSecond !== undefined ? { refillPerSecond: patch.refillPerSecond } : {}),
          ...(patch.endpointPattern !== undefined ? { endpointPattern: patch.endpointPattern } : {}),
          ...(patch.methods !== undefined ? { methods: patch.methods } : {}),
          ...(patch.hostname !== undefined ? { hostname: normalizedHostname } : {}),
          ...(algorithm === "SLIDING_WINDOW" ? { bucketCapacity: null, refillPerSecond: null } : { requestLimit: null, windowMs: null }),
          version: { increment: 1 },
          activationStatus: current.proxyApplicationId ? "PENDING" : "ACTIVE",
          activeVersion: current.proxyApplicationId ? null : current.version + 1,
          activationError: null,
        },
      });
      await recordAudit(transaction, {
        actorId: request.auth?.kind === "session" ? request.auth.userId : null,
        organizationId: current.organizationId,
        action: "rate_limit.policy_updated",
        resourceType: "rate_limit_policy",
        resourceId: current.id,
        requestId: request.id,
        metadata: { version: updated.version },
      });
      return updated;
    });
    if (policy === "stale") {
      return sendApiError(reply, request.id, 409, "stale_policy_version", "Rate-limit policy was changed by another request; reload and retry");
    }
    return reply.send({ policy });
  });

  app.delete("/rate-limits/policies/:policyId", {
    preHandler: [requireSession, createRateLimit(20, 60_000)],
    schema: { tags: ["Rate Limiting"], params: policyParams, querystring: z.object({ organizationId: z.uuid() }) },
  }, async (request, reply) => {
    const current = await findPolicy(server, request.params.policyId, request.query.organizationId);
    if (!current) return sendApiError(reply, request.id, 404, "not_found", "Rate-limit policy not found");
    const member = await requireOrganizationMember(request, reply, current.organizationId, elevatedOrganizationRoles);
    if (!member) return;
    try {
      const activation = await server.prisma.$transaction(async (transaction) => {
        await transaction.rateLimitPolicy.delete({ where: { id: current.id } });
        if (current.proxyApplicationId) {
          const created = await createProxyConfigurationVersion(
            transaction, current.organizationId, current.proxyApplicationId,
            request.auth?.kind === "session" ? request.auth.userId : "",
            { localDevelopmentOriginAddresses: server.appConfig.proxyLocalDevelopmentOriginAddresses },
          );
          const activationResult = await activateProxyConfigurationVersion(
            transaction, current.organizationId, current.proxyApplicationId, created.id,
            request.auth?.kind === "session" ? request.auth.userId : "", request.id,
          );
          await transaction.rateLimitPolicy.updateMany({
            where: { organizationId: current.organizationId, proxyApplicationId: current.proxyApplicationId },
            data: { activationStatus: "PENDING", activeVersion: null, activationError: null },
          });
          await recordAudit(transaction, {
            actorId: request.auth?.kind === "session" ? request.auth.userId : null,
            organizationId: current.organizationId,
            action: "rate_limit.policy_deleted",
            resourceType: "rate_limit_policy",
            resourceId: current.id,
            requestId: request.id,
            metadata: { configurationVersion: created.version, snapshotHash: created.snapshotHash },
          });
          return activationResult;
        }
        await recordAudit(transaction, {
          actorId: request.auth?.kind === "session" ? request.auth.userId : null,
          organizationId: current.organizationId,
          action: "rate_limit.policy_deleted",
          resourceType: "rate_limit_policy",
          resourceId: current.id,
          requestId: request.id,
        });
        return null;
      });
      if (activation) return reply.code(202).send({ status: "PENDING", activation: activation.status });
      return reply.code(204).send();
    } catch (error) {
      if (error instanceof ProxyControlError) return sendApiError(reply, request.id, 400, error.code, error.message);
      throw error;
    }
  });

  app.post("/proxy-applications/:applicationId/rate-limits/activate", {
    preHandler: [requireSession, createRateLimit(10, 60_000)],
    schema: { tags: ["Rate Limiting"], params: appParams, querystring: z.object({ organizationId: z.uuid() }) },
  }, async (request, reply) => {
    const application = await server.prisma.proxyApplication.findFirst({
      where: { id: request.params.applicationId, organizationId: request.query.organizationId, archivedAt: null },
    });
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
          transaction, application.organizationId, application.id, created.id,
          request.auth?.kind === "session" ? request.auth.userId : "", request.id,
        );
        await transaction.rateLimitPolicy.updateMany({
          where: { organizationId: application.organizationId, proxyApplicationId: application.id, enabled: true },
          data: { activationStatus: "PENDING", activeVersion: null, activationError: null },
        });
        await recordAudit(transaction, {
          actorId: request.auth?.kind === "session" ? request.auth.userId : null,
          organizationId: application.organizationId,
          action: "rate_limit.configuration_activated",
          resourceType: "rate_limit_policy",
          resourceId: application.id,
          requestId: request.id,
          metadata: { configurationVersion: created.version, snapshotHash: created.snapshotHash },
        });
        return { created, activation };
      });
      return reply.send({ status: "PENDING", configurationVersion: result.created.version, activation: result.activation.status });
    } catch (error) {
      if (error instanceof ProxyControlError) return sendApiError(reply, request.id, 400, error.code, error.message);
      throw error;
    }
  });

  app.get("/rate-limits/events", {
    preHandler: requireSession,
    schema: {
      tags: ["Rate Limiting"],
      querystring: z.object({
        organizationId: z.uuid(),
        policyId: z.uuid().optional(),
        action: z.enum(["BLOCK", "LOG"]).optional(),
        hostname: z.string().max(253).optional(),
        endpoint: z.string().min(1).max(512).optional(),
        method: z.string().regex(/^[A-Z]{3,16}$/).optional(),
        from: z.coerce.date().optional(),
        to: z.coerce.date().optional(),
        cursor: z.uuid().optional(),
        limit: z.coerce.number().int().min(1).max(100).default(50),
      }),
    },
  }, async (request, reply) => {
    const member = await requireOrganizationMember(request, reply, request.query.organizationId);
    if (!member) return;
    const filters = request.query;
    if (filters.from && filters.to && filters.to.getTime() <= filters.from.getTime()) {
      return sendApiError(reply, request.id, 400, "invalid_time_range", "Event end time must be after its start time");
    }
    const events = await server.prisma.rateLimitEvent.findMany({
      where: {
        organizationId: member.organizationId,
        ...(filters.policyId ? { policyId: filters.policyId } : {}),
        ...(filters.action ? { action: filters.action } : {}),
        ...(filters.hostname ? { hostname: filters.hostname.toLowerCase() } : {}),
        ...(filters.endpoint ? { endpoint: filters.endpoint } : {}),
        ...(filters.method ? { method: filters.method } : {}),
        ...(filters.from || filters.to ? { createdAt: { ...(filters.from ? { gte: filters.from } : {}), ...(filters.to ? { lte: filters.to } : {}) } } : {}),
      },
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      ...(filters.cursor ? { cursor: { id: filters.cursor }, skip: 1 } : {}),
      take: filters.limit,
    });
    return reply.send({ events, nextCursor: events.length === filters.limit ? events.at(-1)?.id ?? null : null });
  });

  app.get("/rate-limits/analytics", {
    preHandler: requireSession,
    schema: { tags: ["Rate Limiting"], querystring: z.object({ organizationId: z.uuid(), from: z.coerce.date().optional(), to: z.coerce.date().optional() }) },
  }, async (request, reply) => {
    const member = await requireOrganizationMember(request, reply, request.query.organizationId);
    if (!member) return;
    const since = request.query.from ?? new Date(Date.now() - 7 * 86_400_000);
    const until = request.query.to ?? new Date();
    if (until.getTime() <= since.getTime() || until.getTime() - since.getTime() > 31 * 86_400_000) {
      return sendApiError(reply, request.id, 400, "invalid_time_range", "Analytics range must be positive and no longer than 31 days");
    }
    const [total, blocked, byPolicy, byEndpoint] = await Promise.all([
      server.prisma.rateLimitEvent.count({ where: { organizationId: member.organizationId, createdAt: { gte: since, lte: until } } }),
      server.prisma.rateLimitEvent.count({ where: { organizationId: member.organizationId, action: "BLOCK", exceeded: true, createdAt: { gte: since, lte: until } } }),
      server.prisma.rateLimitEvent.groupBy({
        by: ["policyId", "action"],
        where: { organizationId: member.organizationId, createdAt: { gte: since, lte: until } },
        _count: { _all: true },
      }),
      server.prisma.rateLimitEvent.groupBy({
        by: ["endpoint", "method"],
        where: { organizationId: member.organizationId, createdAt: { gte: since, lte: until } },
        _count: { _all: true },
      }),
    ]);
    return reply.send({ from: since, to: until, totalDecisions: total, blockedRequests: blocked, byPolicy, byEndpoint });
  });
}
