import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { requireSession } from "./auth.js";
import {
  elevatedOrganizationRoles,
  requireOrganizationMember,
} from "./authorization.js";
import { createRateLimit, recordAudit, sendApiError } from "./common.js";
import {
  activateProxyConfigurationVersion,
  createProxyConfigurationVersion,
  ProxyControlError,
} from "./proxy-control.js";
import { normalizeProxyHostname } from "./proxy-config.js";

const appParams = z.object({ applicationId: z.uuid() });
const mitigationParams = z.object({
  applicationId: z.uuid(),
  mitigationId: z.uuid(),
});
const organizationQuery = z.object({ organizationId: z.uuid() });

const policyInput = z.object({
  expectedVersion: z.number().int().positive().optional(),
  hostname: z.string().trim().min(1).max(253),
  enabled: z.boolean().default(false),
  emergencyMode: z.boolean().default(false),
  sensitivity: z.enum(["LOW", "STANDARD", "HIGH"]).default("STANDARD"),
  windowMs: z.number().int().min(10_000).max(60_000)
    .refine((value) => value % 10_000 === 0),
  requestThreshold: z.number().int().min(10).max(50_000),
  expensiveRequestThreshold: z.number().int().min(10).max(10_000),
  expensiveEndpointPrefixes: z.array(
    z.string().trim().min(1).max(512)
      .refine((value) => value.startsWith("/") && !/[?#\r\n]/.test(value)),
  ).max(20).refine((values) => new Set(values).size === values.length),
  baselineMultiplier: z.number().min(1).max(20),
  baselineLearningWindows: z.number().int().min(1).max(12).default(12),
  baselineMinimumRequests: z.number().int().min(10).max(50_000).default(50),
  methodDeviationPercent: z.number().int().min(10).max(100).default(40),
  sourceConcentrationPercent: z.number().int().min(50).max(100).default(90),
  sourceConcentrationDeviationPercent: z.number().int().min(10).max(100).default(25),
  sourceConcentrationMinimumRequests: z.number().int().min(20).max(50_000).default(100),
  slowRequestTimeoutMs: z.number().int().min(1_000).max(120_000).default(30_000),
  suspiciousUserAgentPatterns: z.array(
    z.string().trim().min(1).max(64).regex(/^[a-z0-9][a-z0-9._ -]*$/i),
  ).max(20).default([]).refine((values) =>
    new Set(values.map((value) => value.toLowerCase())).size === values.length,
  ),
  suspiciousHeaderNames: z.array(
    z.string().trim().min(1).max(128).regex(/^[!#$%&'*+-.^_`|~0-9a-z]+$/i),
  ).max(20).default([]).refine((values) =>
    new Set(values.map((value) => value.toLowerCase())).size === values.length,
  ),
  mitigationAction: z.enum(["LOG", "THROTTLE", "BLOCK"]),
  mitigationDurationSeconds: z.number().int().min(1).max(300),
  maxInflightOriginRequests: z.number().int().min(1).max(10_000),
}).strict();

async function findApplication(
  server: FastifyInstance,
  organizationId: string,
  applicationId: string,
) {
  return server.prisma.proxyApplication.findFirst({
    where: { id: applicationId, organizationId, archivedAt: null },
    select: { id: true, organizationId: true },
  });
}

export async function registerDdosRoutes(server: FastifyInstance): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.get("/proxy-applications/:applicationId/ddos", {
    preHandler: requireSession,
    schema: {
      tags: ["DDoS Protection"],
      params: appParams,
      querystring: organizationQuery,
    },
  }, async (request, reply) => {
    const application = await findApplication(
      server,
      request.query.organizationId,
      request.params.applicationId,
    );
    if (!application) {
      return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    }
    const member = await requireOrganizationMember(
      request,
      reply,
      application.organizationId,
    );
    if (!member) return;
    const policies = await server.prisma.ddosProtectionPolicy.findMany({
      where: {
        organizationId: application.organizationId,
        proxyApplicationId: application.id,
      },
      orderBy: [{ hostname: "asc" }, { createdAt: "asc" }],
    });
    const now = new Date();
    const policyIds = policies.map((policy) => policy.id);
    const [activeMitigations, activeMitigationCount, traffic, eventCount] = policyIds.length === 0
      ? [[], 0, { _sum: { requestCount: null, incomingBytes: null } }, 0]
      : await Promise.all([
        server.prisma.ddosMitigation.findMany({
          where: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            expiresAt: { gt: now },
          },
          orderBy: [{ expiresAt: "asc" }],
          take: 100,
          select: {
            id: true,
            policyId: true,
            hostname: true,
            action: true,
            expiresAt: true,
            createdAt: true,
          },
        }),
        server.prisma.ddosMitigation.count({
          where: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            expiresAt: { gt: now },
          },
        }),
        server.prisma.ddosTrafficBucket.aggregate({
          where: {
            policyId: { in: policyIds },
            bucketAt: { gte: new Date(now.getTime() - 60 * 60 * 1_000) },
          },
          _sum: { requestCount: true, incomingBytes: true },
        }),
        server.prisma.ddosProtectionEvent.count({
          where: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            firstSeenAt: { gte: new Date(now.getTime() - 60 * 60 * 1_000) },
          },
        }),
      ]);
    return reply.send({
      policies: policies.map((policy) => ({
        ...policy,
        baselineMultiplier: Number(policy.baselineMultiplier),
      })),
      activeMitigations,
      analytics: {
        windowStart: new Date(now.getTime() - 60 * 60 * 1_000),
        observedRequests: Number(traffic._sum.requestCount ?? 0n),
        observedIncomingBytes: Number(traffic._sum.incomingBytes ?? 0n),
        detectionEvents: eventCount,
        activeMitigations: activeMitigationCount,
      },
      telemetryScope: "HTTP_APPLICATION_LAYER",
    });
  });

  app.put("/proxy-applications/:applicationId/ddos/policies", {
    preHandler: [requireSession, createRateLimit(20, 60_000)],
    schema: {
      tags: ["DDoS Protection"],
      params: appParams,
      querystring: organizationQuery,
      body: policyInput,
    },
  }, async (request, reply) => {
    const application = await findApplication(
      server,
      request.query.organizationId,
      request.params.applicationId,
    );
    if (!application) {
      return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    }
    const member = await requireOrganizationMember(
      request,
      reply,
      application.organizationId,
      elevatedOrganizationRoles,
    );
    if (!member) return;
    let hostname: string;
    try {
      hostname = normalizeProxyHostname(request.body.hostname);
    } catch {
      return sendApiError(reply, request.id, 400, "invalid_hostname", "DDoS hostname is invalid");
    }
    const assignedHostname = await server.prisma.proxyHostname.findFirst({
      where: {
        organizationId: application.organizationId,
        proxyApplicationId: application.id,
        hostname,
        removedAt: null,
      },
      select: { id: true },
    });
    if (!assignedHostname) {
      return sendApiError(reply, request.id, 404, "hostname_not_found", "Hostname is not assigned to this application");
    }

    const { expectedVersion, ...policyFields } = request.body;
    const policy = await server.prisma.$transaction(async (transaction) => {
      await transaction.$queryRaw<Array<{ locked: string }>>`
        SELECT pg_advisory_xact_lock(
          hashtextextended(${`ddos-policy:${application.organizationId}:${application.id}:${hostname}`}, 0)
        )::text AS "locked"
      `;
      const current = await transaction.ddosProtectionPolicy.findUnique({
        where: {
          organizationId_proxyApplicationId_hostname: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            hostname,
          },
        },
      });
      if (!current) {
        if (expectedVersion !== undefined) return "stale" as const;
        const policyCount = await transaction.ddosProtectionPolicy.count({
          where: { organizationId: application.organizationId },
        });
        if (policyCount >= 500) return null;
      } else if (expectedVersion !== undefined && expectedVersion !== current.version) {
        return "stale" as const;
      }
      const policy = current
        ? await transaction.ddosProtectionPolicy.update({
          where: { id: current.id },
          data: {
            ...policyFields,
            hostname,
            version: { increment: 1 },
            status: "PENDING",
            failureCode: null,
          },
        })
        : await transaction.ddosProtectionPolicy.create({
          data: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            ...policyFields,
            hostname,
            status: "PENDING",
          },
        });
      await recordAudit(transaction, {
        actorId: request.auth?.kind === "session" ? request.auth.userId : null,
        organizationId: application.organizationId,
        action: "ddos.policy_updated",
        resourceType: "ddos_policy",
        resourceId: policy.id,
        requestId: request.id,
        metadata: {
          hostname,
          enabled: policy.enabled,
          emergencyMode: policy.emergencyMode,
          action: policy.mitigationAction,
          version: policy.version,
        },
      });
      return policy;
    });
    if (policy === "stale") {
      return sendApiError(reply, request.id, 409, "stale_policy_version", "DDoS policy was changed by another request; reload and retry");
    }
    if (!policy) {
      return sendApiError(
        reply,
        request.id,
        409,
        "policy_limit_reached",
        "An organization may configure at most 500 DDoS policies",
      );
    }
    return reply.send({
      policy: { ...policy, baselineMultiplier: Number(policy.baselineMultiplier) },
      activation: "PENDING",
    });
  });

  app.post("/proxy-applications/:applicationId/ddos/activate", {
    preHandler: [requireSession, createRateLimit(10, 60_000)],
    schema: {
      tags: ["DDoS Protection"],
      params: appParams,
      querystring: organizationQuery,
    },
  }, async (request, reply) => {
    const application = await findApplication(
      server,
      request.query.organizationId,
      request.params.applicationId,
    );
    if (!application) {
      return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    }
    const member = await requireOrganizationMember(
      request,
      reply,
      application.organizationId,
      elevatedOrganizationRoles,
    );
    if (!member) return;
    try {
      const result = await server.prisma.$transaction(async (transaction) => {
        const created = await createProxyConfigurationVersion(
          transaction,
          application.organizationId,
          application.id,
          request.auth?.kind === "session" ? request.auth.userId : "",
          { localDevelopmentOriginAddresses: server.appConfig.proxyLocalDevelopmentOriginAddresses },
        );
        const activation = await activateProxyConfigurationVersion(
          transaction,
          application.organizationId,
          application.id,
          created.id,
          request.auth?.kind === "session" ? request.auth.userId : "",
          request.id,
        );
        const eligibleHostnames = created.snapshotJson.routes.map((route) =>
          route.hostname,
        );
        await transaction.ddosProtectionPolicy.updateMany({
          where: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            hostname: { notIn: eligibleHostnames },
          },
          data: {
            status: "FAILED",
            desiredHash: created.snapshotHash,
            failureCode: "hostname_ineligible",
          },
        });
        await transaction.ddosProtectionPolicy.updateMany({
          where: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            hostname: { in: eligibleHostnames },
          },
          data: {
            status: "PENDING",
            desiredHash: created.snapshotHash,
            failureCode: null,
          },
        });
        await recordAudit(transaction, {
          actorId: request.auth?.kind === "session" ? request.auth.userId : null,
          organizationId: application.organizationId,
          action: "ddos.configuration_activated",
          resourceType: "ddos_policy",
          resourceId: application.id,
          requestId: request.id,
          metadata: {
            configurationVersion: created.version,
            snapshotHash: created.snapshotHash,
          },
        });
        return { created, activation };
      });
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

  app.get("/proxy-applications/:applicationId/ddos/events", {
    preHandler: requireSession,
    schema: {
      tags: ["DDoS Protection"],
      params: appParams,
      querystring: organizationQuery.extend({
        action: z.enum(["LOG", "THROTTLE", "BLOCK"]).optional(),
        category: z.enum([
          "HTTP_FLOOD",
          "REQUEST_BURST",
          "EXPENSIVE_ENDPOINT_FLOOD",
          "ORIGIN_OVERLOAD",
          "MITIGATION_ACTIVE",
          "SLOW_REQUEST",
          "SUSPICIOUS_USER_AGENT",
          "SUSPICIOUS_HEADERS",
          "ABNORMAL_METHOD_DISTRIBUTION",
          "SOURCE_CONCENTRATION",
        ]).optional(),
        hostname: z.string().trim().max(253).optional(),
        cursor: z.uuid().optional(),
        limit: z.coerce.number().int().min(1).max(100).default(50),
      }),
    },
  }, async (request, reply) => {
    const application = await findApplication(
      server,
      request.query.organizationId,
      request.params.applicationId,
    );
    if (!application) {
      return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    }
    const member = await requireOrganizationMember(
      request,
      reply,
      application.organizationId,
    );
    if (!member) return;
    const cursorEvent = request.query.cursor
      ? await server.prisma.ddosProtectionEvent.findFirst({
        where: {
          id: request.query.cursor,
          organizationId: application.organizationId,
          proxyApplicationId: application.id,
        },
        select: { id: true, firstSeenAt: true },
      })
      : null;
    if (request.query.cursor && !cursorEvent) {
      return sendApiError(reply, request.id, 404, "cursor_not_found", "DDoS event cursor was not found");
    }
    const events = await server.prisma.ddosProtectionEvent.findMany({
      where: {
        organizationId: application.organizationId,
        proxyApplicationId: application.id,
        ...(request.query.action ? { action: request.query.action } : {}),
        ...(request.query.category ? { category: request.query.category } : {}),
        ...(request.query.hostname ? { hostname: request.query.hostname } : {}),
        ...(cursorEvent
          ? {
            OR: [
              { firstSeenAt: { lt: cursorEvent.firstSeenAt } },
              {
                firstSeenAt: cursorEvent.firstSeenAt,
                id: { lt: cursorEvent.id },
              },
            ],
          }
          : {}),
      },
      orderBy: [{ firstSeenAt: "desc" }, { id: "desc" }],
      take: request.query.limit + 1,
    });
    const hasMore = events.length > request.query.limit;
    const page = hasMore ? events.slice(0, request.query.limit) : events;
    return reply.send({
      events: page.map((event) => ({
        ...event,
        observedRequests: Number(event.observedRequests),
        baselineRequests: Number(event.baselineRequests),
      })),
      nextCursor: hasMore ? page.at(-1)?.id ?? null : null,
    });
  });

  app.delete("/proxy-applications/:applicationId/ddos/mitigations/:mitigationId", {
    preHandler: [requireSession, createRateLimit(20, 60_000)],
    schema: {
      tags: ["DDoS Protection"],
      params: mitigationParams,
      querystring: organizationQuery,
    },
  }, async (request, reply) => {
    const application = await findApplication(
      server,
      request.query.organizationId,
      request.params.applicationId,
    );
    if (!application) {
      return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    }
    const member = await requireOrganizationMember(
      request,
      reply,
      application.organizationId,
      elevatedOrganizationRoles,
    );
    if (!member) return;
    const mitigation = await server.prisma.ddosMitigation.findFirst({
      where: {
        id: request.params.mitigationId,
        organizationId: application.organizationId,
        proxyApplicationId: application.id,
      },
      select: { id: true },
    });
    if (!mitigation) {
      return sendApiError(reply, request.id, 404, "not_found", "Active mitigation not found");
    }
    await server.prisma.$transaction(async (transaction) => {
      await transaction.ddosMitigation.update({
        where: { id: mitigation.id },
        data: { expiresAt: new Date() },
      });
      await recordAudit(transaction, {
        actorId: request.auth?.kind === "session" ? request.auth.userId : null,
        organizationId: application.organizationId,
        action: "ddos.mitigation_expired",
        resourceType: "ddos_mitigation",
        resourceId: mitigation.id,
        requestId: request.id,
      });
    });
    return reply.code(204).send();
  });
}
