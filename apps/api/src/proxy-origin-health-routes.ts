import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { requireSession } from "./auth.js";
import { projectWriteRoles, requireOrganizationMember } from "./authorization.js";
import { createRateLimit, recordAudit, sendApiError } from "./common.js";
import {
  isAllowedOriginHealthCheckPath,
  isOriginHealthPortSupported,
} from "./proxy-origin-health.js";

const applicationParams = z.object({ id: z.uuid() });
const originParams = z.object({ id: z.uuid(), originId: z.uuid() });
const historyQuery = z.object({
  limit: z.coerce.number().int().min(1).max(50).default(20),
  cursor: z.uuid().optional(),
});
const healthConfigSchema = z.object({
  monitoringEnabled: z.boolean().optional(),
  monitorIntervalMs: z.number().int().min(30_000).max(86_400_000).optional(),
  monitorTimeoutMs: z.number().int().min(250).max(10_000).optional(),
  healthCheckPath: z.string().max(512)
    .refine(isAllowedOriginHealthCheckPath, "Health-check path must be a safe origin-form path")
    .optional(),
  expectedStatusCodes: z.array(z.number().int().min(200).max(599))
    .min(1).max(10)
    .refine((codes) => new Set(codes).size === codes.length, "Status codes must be unique")
    .optional(),
  failureThreshold: z.number().int().min(1).max(10).optional(),
  recoveryThreshold: z.number().int().min(1).max(10).optional(),
}).strict().refine((value) => Object.keys(value).length > 0, "At least one field is required");

async function findApplication(server: FastifyInstance, id: string) {
  return server.prisma.proxyApplication.findFirst({
    where: { id, archivedAt: null },
    select: { id: true, organizationId: true },
  });
}

async function findOrigin(
  server: FastifyInstance,
  applicationId: string,
  organizationId: string,
  originId: string,
) {
  return server.prisma.proxyOrigin.findFirst({
    where: {
      id: originId,
      proxyApplicationId: applicationId,
      organizationId,
      removedAt: null,
    },
  });
}

export async function registerProxyOriginHealthRoutes(
  server: FastifyInstance,
): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.get(
    "/proxy-applications/:id/origin-health",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Proxy"],
        summary: "Get origin health summary",
        params: applicationParams,
      },
    },
    async (request, reply) => {
      const application = await findApplication(server, request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId);
      if (!member) return;

      const [groups, recentFailures] = await Promise.all([
        server.prisma.proxyOrigin.groupBy({
          by: ["healthStatus", "monitoringEnabled"],
          where: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            removedAt: null,
          },
          _count: { _all: true },
        }),
        server.prisma.proxyOriginHealthAttempt.findMany({
          where: {
            organizationId: application.organizationId,
            outcome: { in: ["FAILED", "TIMEOUT"] },
            createdAt: { gte: new Date(Date.now() - 86_400_000) },
            origin: { is: { proxyApplicationId: application.id, removedAt: null } },
          },
          orderBy: [{ createdAt: "desc" }, { id: "desc" }],
          take: 10,
          select: {
            id: true,
            outcome: true,
            httpStatusCode: true,
            responseTimeMs: true,
            failureCategory: true,
            safeErrorSummary: true,
            attemptType: true,
            createdAt: true,
            origin: {
              select: {
                id: true,
                originHostname: true,
                originPort: true,
                protocol: true,
              },
            },
          },
        }),
      ]);
      const summary = {
        totalOrigins: 0,
        healthy: 0,
        degraded: 0,
        unhealthy: 0,
        unknown: 0,
        disabled: 0,
      };
      for (const group of groups) {
        const count = group._count._all;
        summary.totalOrigins += count;
        if (!group.monitoringEnabled || group.healthStatus === "DISABLED") {
          summary.disabled += count;
        } else if (group.healthStatus === "HEALTHY") {
          summary.healthy += count;
        } else if (group.healthStatus === "DEGRADED") {
          summary.degraded += count;
        } else if (group.healthStatus === "UNHEALTHY") {
          summary.unhealthy += count;
        } else {
          summary.unknown += count;
        }
      }
      return reply.send({ summary, recentFailures });
    },
  );

  app.get(
    "/proxy-applications/:id/origins/health",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Proxy"],
        summary: "List origin health statuses",
        params: applicationParams,
        querystring: historyQuery,
      },
    },
    async (request, reply) => {
      const application = await findApplication(server, request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId);
      if (!member) return;
      const origins = await server.prisma.proxyOrigin.findMany({
        where: {
          organizationId: application.organizationId,
          proxyApplicationId: application.id,
          removedAt: null,
        },
        orderBy: [{ createdAt: "asc" }, { id: "asc" }],
        take: request.query.limit + 1,
        ...(request.query.cursor
          ? { cursor: { id: request.query.cursor }, skip: 1 }
          : {}),
        select: {
          id: true,
          originHostname: true,
          originPort: true,
          protocol: true,
          enabled: true,
          monitoringEnabled: true,
          monitorIntervalMs: true,
          monitorTimeoutMs: true,
          healthCheckPath: true,
          expectedStatusCodes: true,
          failureThreshold: true,
          recoveryThreshold: true,
          healthStatus: true,
          lastCheckAt: true,
          lastSuccessAt: true,
          lastFailureAt: true,
          consecutiveFailures: true,
          consecutiveSuccesses: true,
          failureReason: true,
          responseTimeMs: true,
          healthJob: { select: { nextCheckAt: true, status: true } },
        },
      });
      const page = origins.slice(0, request.query.limit);
      return reply.send({
        origins: page,
        pagination: {
          nextCursor: origins.length > request.query.limit
            ? page.at(-1)?.id ?? null
            : null,
        },
      });
    },
  );

  app.get(
    "/proxy-applications/:id/origins/:originId/health",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Proxy"],
        summary: "Get origin health configuration and status",
        params: originParams,
      },
    },
    async (request, reply) => {
      const application = await findApplication(server, request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId);
      if (!member) return;
      const origin = await findOrigin(
        server,
        application.id,
        application.organizationId,
        request.params.originId,
      );
      if (!origin) return sendApiError(reply, request.id, 404, "not_found", "Origin not found");
      const job = await server.prisma.proxyOriginHealthJob.findUnique({
        where: { proxyOriginId: origin.id },
        select: { nextCheckAt: true, status: true },
      });
      const { secretReference: _secretReference, ...safeOrigin } = origin;
      return reply.send({
        health: {
          ...safeOrigin,
          secretReferenceConfigured: _secretReference !== null,
          nextCheckAt: job?.nextCheckAt ?? null,
          jobStatus: job?.status ?? "DISABLED",
        },
      });
    },
  );

  app.patch(
    "/proxy-applications/:id/origins/:originId/health",
    {
      preHandler: [requireSession, createRateLimit(20, 60_000)],
      schema: {
        tags: ["Proxy"],
        summary: "Update origin health monitoring configuration",
        params: originParams,
        body: healthConfigSchema,
      },
    },
    async (request, reply) => {
      const application = await findApplication(server, request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(
        request,
        reply,
        application.organizationId,
        projectWriteRoles,
      );
      if (!member) return;
      const result = await server.prisma.$transaction(async (transaction) => {
        const locks = await transaction.$queryRaw<readonly { locked: boolean }[]>`
          SELECT pg_advisory_xact_lock(hashtext(${`proxy-origin-health:${application.organizationId}`})) IS NULL AS locked
        `;
        if (locks.length === 0) throw new Error("Origin monitoring capacity lock failed");
        const currentApplication = await transaction.proxyApplication.findFirst({
          where: { id: application.id, organizationId: application.organizationId, archivedAt: null },
          select: { id: true },
        });
        const existing = await transaction.proxyOrigin.findFirst({
          where: {
            id: request.params.originId,
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            removedAt: null,
          },
        });
        if (!currentApplication || !existing) return { kind: "not_found" as const };
        const monitoringEnabled = request.body.monitoringEnabled ?? existing.monitoringEnabled;
        if (
          monitoringEnabled &&
          !isOriginHealthPortSupported(existing.protocol, existing.originPort)
        ) {
          return { kind: "unsupported_port" as const };
        }
        if (monitoringEnabled && !existing.monitoringEnabled) {
          const [applicationCount, organizationCount] = await Promise.all([
            transaction.proxyOrigin.count({
              where: {
                organizationId: application.organizationId,
                proxyApplicationId: application.id,
                monitoringEnabled: true,
                removedAt: null,
              },
            }),
            transaction.proxyOrigin.count({
              where: {
                organizationId: application.organizationId,
                monitoringEnabled: true,
                removedAt: null,
                application: { is: { archivedAt: null } },
              },
            }),
          ]);
          if (applicationCount >= 50 || organizationCount >= 250) {
            return { kind: "capacity" as const };
          }
        }
        const configurationVersion = existing.healthConfigVersion + 1;
        const configurationFields = {
          ...(request.body.monitorIntervalMs !== undefined
            ? { monitorIntervalMs: request.body.monitorIntervalMs }
            : {}),
          ...(request.body.monitorTimeoutMs !== undefined
            ? { monitorTimeoutMs: request.body.monitorTimeoutMs }
            : {}),
          ...(request.body.healthCheckPath !== undefined
            ? { healthCheckPath: request.body.healthCheckPath }
            : {}),
          ...(request.body.expectedStatusCodes !== undefined
            ? { expectedStatusCodes: request.body.expectedStatusCodes }
            : {}),
          ...(request.body.failureThreshold !== undefined
            ? { failureThreshold: request.body.failureThreshold }
            : {}),
          ...(request.body.recoveryThreshold !== undefined
            ? { recoveryThreshold: request.body.recoveryThreshold }
            : {}),
        };
        const value = await transaction.proxyOrigin.update({
          where: { id: existing.id },
          data: {
            ...configurationFields,
            monitoringEnabled,
            healthConfigVersion: configurationVersion,
            healthStatus: monitoringEnabled ? "UNKNOWN" : "DISABLED",
            consecutiveFailures: 0,
            consecutiveSuccesses: 0,
            failureReason: null,
            responseTimeMs: null,
          },
        });
        const job = await transaction.proxyOriginHealthJob.upsert({
          where: { proxyOriginId: existing.id },
          create: {
            organizationId: application.organizationId,
            proxyOriginId: existing.id,
            status: monitoringEnabled ? "ENABLED" : "DISABLED",
            nextCheckAt: monitoringEnabled ? new Date() : null,
            configurationVersion,
            ...(monitoringEnabled ? {} : { runningAt: null, leaseUntil: null }),
          },
          update: {
            status: monitoringEnabled ? "ENABLED" : "DISABLED",
            nextCheckAt: monitoringEnabled ? new Date() : null,
            retryCount: 0,
            attemptType: "SCHEDULED",
            configurationVersion,
            ...(monitoringEnabled ? {} : { runningAt: null, leaseUntil: null }),
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: application.organizationId,
          action: "proxy_origin.health_monitoring_updated",
          resourceType: "proxy_origin",
          resourceId: existing.id,
          requestId: request.id,
          metadata: {
            proxyApplicationId: application.id,
            updatedFields: Object.keys(request.body),
            monitoringEnabled,
            configurationVersion,
          },
        });
        const { secretReference: _secretReference, ...safeValue } = value;
        return { kind: "updated" as const, health: {
          ...safeValue,
          secretReferenceConfigured: _secretReference !== null,
          nextCheckAt: job.nextCheckAt,
          jobStatus: job.status,
        } };
      });
      if (result.kind === "not_found") {
        return sendApiError(reply, request.id, 404, "not_found", "Origin not found");
      }
      if (result.kind === "capacity") {
        return sendApiError(reply, request.id, 429, "monitoring_capacity_reached", "The origin monitoring capacity limit has been reached");
      }
      if (result.kind === "unsupported_port") {
        return sendApiError(reply, request.id, 400, "unsupported_monitoring_port", "Monitoring only supports HTTP ports 80/8080 and HTTPS ports 443/8443");
      }
      return reply.send({ health: result.health });
    },
  );

  app.get(
    "/proxy-applications/:id/origins/:originId/health/history",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Proxy"],
        summary: "List origin health attempts",
        params: originParams,
        querystring: historyQuery,
      },
    },
    async (request, reply) => {
      const application = await findApplication(server, request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId);
      if (!member) return;
      const origin = await findOrigin(
        server,
        application.id,
        application.organizationId,
        request.params.originId,
      );
      if (!origin) return sendApiError(reply, request.id, 404, "not_found", "Origin not found");
      const attempts = await server.prisma.proxyOriginHealthAttempt.findMany({
        where: {
          organizationId: application.organizationId,
          proxyOriginId: origin.id,
        },
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        take: request.query.limit + 1,
        ...(request.query.cursor
          ? { cursor: { id: request.query.cursor }, skip: 1 }
          : {}),
        select: {
          id: true,
          outcome: true,
          attemptType: true,
          configurationVersion: true,
          httpStatusCode: true,
          responseTimeMs: true,
          failureCategory: true,
          safeErrorSummary: true,
          createdAt: true,
        },
      });
      const page = attempts.slice(0, request.query.limit);
      return reply.send({
        attempts: page,
        pagination: {
          nextCursor: attempts.length > request.query.limit
            ? page.at(-1)?.id ?? null
            : null,
        },
      });
    },
  );

  app.post(
    "/proxy-applications/:id/origins/:originId/health/check",
    {
      preHandler: [requireSession, createRateLimit(5, 300_000)],
      schema: {
        tags: ["Proxy"],
        summary: "Queue a manual origin health check",
        params: originParams,
      },
    },
    async (request, reply) => {
      const application = await findApplication(server, request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(
        request,
        reply,
        application.organizationId,
        projectWriteRoles,
      );
      if (!member) return;
      const origin = await findOrigin(
        server,
        application.id,
        application.organizationId,
        request.params.originId,
      );
      if (!origin) return sendApiError(reply, request.id, 404, "not_found", "Origin not found");
      if (!origin.monitoringEnabled) {
        return sendApiError(reply, request.id, 409, "monitoring_disabled", "Enable monitoring before requesting a manual check");
      }

      const queued = await server.prisma.$transaction(async (transaction) => {
        const job = await transaction.proxyOriginHealthJob.upsert({
          where: { proxyOriginId: origin.id },
          create: {
            organizationId: application.organizationId,
            proxyOriginId: origin.id,
            status: "ENABLED",
            nextCheckAt: new Date(),
            configurationVersion: origin.healthConfigVersion,
          },
          update: {
            status: "ENABLED",
            nextCheckAt: new Date(),
            configurationVersion: origin.healthConfigVersion,
          },
        });
        const claimed = await transaction.proxyOriginHealthJob.updateMany({
          where: {
            id: job.id,
            status: "ENABLED",
            configurationVersion: origin.healthConfigVersion,
            OR: [{ leaseUntil: null }, { leaseUntil: { lte: new Date() } }],
            AND: [{
              OR: [
                { attemptType: { not: "MANUAL" } },
                { nextCheckAt: { gt: new Date() } },
              ],
            }],
          },
          data: { nextCheckAt: new Date(), attemptType: "MANUAL" },
        });
        if (claimed.count !== 1) return false;
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: application.organizationId,
          action: "proxy_origin.health_check_requested",
          resourceType: "proxy_origin",
          resourceId: origin.id,
          requestId: request.id,
          metadata: { proxyApplicationId: application.id, attemptType: "MANUAL" },
        });
        return true;
      });
      if (!queued) return sendApiError(reply, request.id, 409, "check_in_progress", "A health check is already in progress");
      return reply.code(202).send({ status: "QUEUED", nextCheckAt: new Date() });
    },
  );
}
