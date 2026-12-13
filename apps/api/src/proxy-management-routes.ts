import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { requireSession } from "./auth.js";
import {
  elevatedOrganizationRoles,
  projectWriteRoles,
  requireOrganizationMember,
} from "./authorization.js";
import { createRateLimit, recordAudit, sendApiError } from "./common.js";
import {
  getProxyRouteOrigins,
  getProxyRouteRoutingSettings,
  normalizeOriginHostname,
  normalizeProxyHostname,
  parseProxyConfiguration,
  systemOriginAddressResolver,
  validateResolvedOriginAddresses,
  ProxyConfigurationError,
} from "./proxy-config.js";
import { isOriginHealthPortSupported } from "./proxy-origin-health.js";
import { configurationHash } from "./canonical-json.js";

const appParamsSchema = z.object({ id: z.uuid() });
const hostnameParamsSchema = z.object({ id: z.uuid(), hostnameId: z.uuid() });
const originParamsSchema = z.object({ id: z.uuid(), originId: z.uuid() });

const applicationCreateSchema = z.object({
  organizationId: z.uuid(),
  projectId: z.uuid().nullable().optional(),
  name: z.string().trim().min(2).max(120),
  slug: z.string().trim().min(2).max(63)
    .regex(/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/),
  description: z.string().trim().max(500).nullable().optional(),
});

const cacheBypassPathPrefixesSchema = z.array(
  z.string().trim().min(1).max(512).refine((value) =>
    value.startsWith("/") &&
    !/[?#\\\u0000-\u0020\u007f]/.test(value) &&
    !value.split("/").some((segment) => segment === "." || segment === ".."),
  ),
).max(100).refine((values) => new Set(values).size === values.length);

const cacheBypassQueryKeysSchema = z.array(
  z.string().trim().min(1).max(128).regex(/^[A-Za-z0-9._~-]+$/),
).max(100).refine((values) => new Set(values).size === values.length);

const applicationUpdateSchema = z.object({
  name: z.string().trim().min(2).max(120).optional(),
  slug: z.string().trim().min(2).max(63)
    .regex(/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/)
    .optional(),
  description: z.string().trim().max(500).nullable().optional(),
  projectId: z.uuid().nullable().optional(),
  loadBalancingPolicy: z.enum([
    "ROUND_ROBIN",
    "WEIGHTED_ROUND_ROBIN",
    "PRIORITY",
  ]).optional(),
  healthAwareRouting: z.boolean().optional(),
  allowDegradedOrigins: z.boolean().optional(),
  allowUnknownOrigins: z.boolean().optional(),
  staleHealthPolicy: z.enum(["EXCLUDE", "ALLOW"]).optional(),
  healthMaxStalenessMs: z.number().int().min(30_000).max(86_400_000).optional(),
  failoverEnabled: z.boolean().optional(),
  maxFailoverAttempts: z.number().int().min(1).max(5).optional(),
  failoverTimeoutMs: z.number().int().min(250).max(120_000).optional(),
  cacheEnabled: z.boolean().optional(),
  cacheDefaultTtlSeconds: z.number().int().min(1).max(31_536_000).optional(),
  cacheMaxTtlSeconds: z.number().int().min(1).max(31_536_000).optional(),
  cacheBrowserTtlSeconds: z.number().int().min(0).max(31_536_000).nullable().optional(),
  cacheQueryStringMode: z.enum(["INCLUDE_SORTED", "IGNORE_ALL"]).optional(),
  cacheBypassPathPrefixes: cacheBypassPathPrefixesSchema.optional(),
  cacheBypassQueryKeys: cacheBypassQueryKeysSchema.optional(),
}).refine((value) => Object.keys(value).length > 0, "At least one field is required");

const hostnameCreateSchema = z.object({
  hostname: z.string().trim().min(1).max(253),
  managedDomainId: z.uuid().nullable().optional(),
});

const hostnameUpdateSchema = z.object({
  hostname: z.string().trim().min(1).max(253).optional(),
  enabled: z.boolean().optional(),
}).refine((value) => Object.keys(value).length > 0, "At least one field is required");

const originSchema = z.object({
  originHostname: z.string().trim().min(1).max(253),
  originPort: z.number().int().min(1).max(65535).default(443),
  protocol: z.enum(["HTTP", "HTTPS"]).default("HTTPS"),
  priority: z.number().int().min(0).max(1000).default(100),
  weight: z.number().int().min(1).max(1000).default(100),
  enabled: z.boolean().default(true),
  tlsVerification: z.boolean().default(true),
  connectTimeoutMs: z.number().int().min(100).max(120000).default(5000),
  responseTimeoutMs: z.number().int().min(100).max(300000).default(30000),
  requestTimeoutMs: z.number().int().min(100).max(120000).default(60000),
  originBasePath: z.string().max(512).default(""),
  secretReference: z.string().trim().max(500).nullable().optional(),
}).strict();

const originUpdateSchema = originSchema.partial().refine(
  (value) => Object.keys(value).length > 0,
  "At least one field is required",
);

async function findApplication(server: FastifyInstance, _organizationId: string, id: string) {
  return server.prisma.proxyApplication.findFirst({
    where: { id, archivedAt: null },
  });
}

function secretReferenceIsValid(value: string | null | undefined): boolean {
  return value === undefined || value === null ||
    /^(vault|secret|env):\/\/[A-Za-z0-9._:/-]+$/.test(value);
}

async function validateOrigin(origin: {
  originHostname: string;
  originPort: number;
  protocol: "HTTP" | "HTTPS";
  tlsVerification: boolean;
  requestTimeoutMs: number;
  originBasePath: string;
}, localDevelopmentOriginAddresses: readonly string[]): Promise<string> {
  const originHostname = normalizeOriginHostname(origin.originHostname);
  if (origin.protocol === "HTTPS" && !origin.tlsVerification) {
    throw new ProxyConfigurationError("HTTPS origins require TLS verification");
  }
  const configuration = parseProxyConfiguration({
    mode: localDevelopmentOriginAddresses.length > 0
      ? "local-development"
      : "production",
    listen: { host: "127.0.0.1", port: 3080 },
    allowNonLoopbackBind: false,
    allowedLocalOriginAddresses: localDevelopmentOriginAddresses,
    maxRequestBodyBytes: 1024 * 1024,
    maxHeaderSizeBytes: 16 * 1024,
    maxConcurrentRequests: 100,
    gracefulShutdownTimeoutMs: 5000,
    routes: [{
      hostname: "validation.example.test",
      originProtocol: origin.protocol.toLowerCase(),
      originHostname,
      originPort: origin.originPort,
      enabled: true,
      requestTimeoutMs: origin.requestTimeoutMs,
      originBasePath: origin.originBasePath,
    }],
  });
  await validateResolvedOriginAddresses(
    configuration,
    configuration.routes[0]!,
    systemOriginAddressResolver,
  );
  return originHostname;
}

export async function registerProxyManagementRoutes(
  server: FastifyInstance,
): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.get(
    "/proxy-applications",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Proxy"],
        summary: "List proxy applications",
        querystring: z.object({
          organizationId: z.uuid(),
          projectId: z.uuid().optional(),
          limit: z.coerce.number().int().min(1).max(100).default(50),
          cursor: z.uuid().optional(),
        }),
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.query.organizationId,
      );
      if (!member) return;
      const applications = await server.prisma.proxyApplication.findMany({
        where: {
          organizationId: request.query.organizationId,
          archivedAt: null,
          ...(request.query.projectId ? { projectId: request.query.projectId } : {}),
        },
        include: {
          _count: {
            select: {
              hostnames: { where: { removedAt: null } },
              origins: { where: { removedAt: null } },
            },
          },
          activeConfigurationVersion: {
            select: { id: true, version: true, snapshotHash: true },
          },
          synchronization: {
            select: {
              desiredVersion: true,
              runtimeVersion: true,
              status: true,
              lastSuccessAt: true,
              lastAttemptAt: true,
              runtimeHash: true,
            },
          },
        },
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        take: request.query.limit + 1,
        ...(request.query.cursor
          ? { cursor: { id: request.query.cursor }, skip: 1 }
          : {}),
      });
      const page = applications.slice(0, request.query.limit);
      const healthSummaryByApplication = new Map<string, {
        totalOrigins: number;
        healthy: number;
        degraded: number;
        unhealthy: number;
        unknown: number;
        disabled: number;
      }>();
      const applicationIds = page.map((application) => application.id);
      if (applicationIds.length > 0) {
        const healthGroups = await server.prisma.proxyOrigin.groupBy({
          by: ["proxyApplicationId", "healthStatus", "monitoringEnabled"],
          where: {
            organizationId: request.query.organizationId,
            proxyApplicationId: { in: applicationIds },
            removedAt: null,
          },
          _count: { _all: true },
        });
        for (const application of page) {
          healthSummaryByApplication.set(application.id, {
            totalOrigins: 0,
            healthy: 0,
            degraded: 0,
            unhealthy: 0,
            unknown: 0,
            disabled: 0,
          });
        }
        for (const group of healthGroups) {
          const summary = healthSummaryByApplication.get(group.proxyApplicationId);
          if (!summary) continue;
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
      }
      return reply.send({
        applications: page.map((application) => ({
          id: application.id,
          organizationId: application.organizationId,
          projectId: application.projectId,
          name: application.name,
          slug: application.slug,
          description: application.description,
          status: application.status,
          hostnameCount: application._count.hostnames,
          originCount: application._count.origins,
          healthSummary: healthSummaryByApplication.get(application.id) ?? {
            totalOrigins: 0,
            healthy: 0,
            degraded: 0,
            unhealthy: 0,
            unknown: 0,
            disabled: 0,
          },
          activeConfigurationVersion: application.activeConfigurationVersion,
          synchronization: application.synchronization,
          createdAt: application.createdAt,
          updatedAt: application.updatedAt,
        })),
        pagination: {
          nextCursor: applications.length > request.query.limit
            ? page.at(-1)?.id ?? null
            : null,
        },
      });
    },
  );

  app.post(
    "/proxy-applications",
    {
      preHandler: [requireSession, createRateLimit(20, 60_000)],
      schema: { tags: ["Proxy"], summary: "Create a proxy application", body: applicationCreateSchema },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.body.organizationId,
        projectWriteRoles,
      );
      if (!member) return;
      if (request.body.projectId) {
        const project = await server.prisma.project.findFirst({
          where: { id: request.body.projectId, organizationId: request.body.organizationId },
          select: { id: true },
        });
        if (!project) return sendApiError(reply, request.id, 404, "not_found", "Project not found");
      }
      try {
        const created = await server.prisma.$transaction(async (transaction) => {
          const application = await transaction.proxyApplication.create({
            data: {
              organizationId: request.body.organizationId,
              projectId: request.body.projectId ?? null,
              name: request.body.name,
              slug: request.body.slug,
              description: request.body.description ?? null,
              status: "DRAFT",
            },
          });
          await recordAudit(transaction, {
            actorId: member.userId,
            organizationId: request.body.organizationId,
            action: "proxy_application.created",
            resourceType: "proxy_application",
            resourceId: application.id,
            requestId: request.id,
            metadata: { name: application.name, slug: application.slug },
          });
          return application;
        });
        return reply.code(201).send({ application: created });
      } catch (error) {
        if (error && typeof error === "object" && "code" in error &&
          error.code === "P2002") {
          return sendApiError(reply, request.id, 409, "slug_exists", "A proxy application with that slug already exists");
        }
        throw error;
      }
    },
  );

  app.get(
    "/proxy-applications/:id",
    {
      preHandler: requireSession,
      schema: { tags: ["Proxy"], summary: "Retrieve a proxy application", params: appParamsSchema },
    },
    async (request, reply) => {
      const application = await server.prisma.proxyApplication.findFirst({
        where: { id: request.params.id, archivedAt: null },
        include: {
          _count: {
            select: {
              hostnames: { where: { removedAt: null } },
              origins: { where: { removedAt: null } },
            },
          },
          activeConfigurationVersion: {
            select: {
              id: true,
              version: true,
              snapshotHash: true,
              snapshotJson: true,
            },
          },
          synchronization: true,
        },
      });
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId);
      if (!member) return;
      let activeRoutingSettings: {
        readonly loadBalancingPolicy: string;
        readonly healthAwareRouting: boolean;
        readonly allowDegradedOrigins: boolean;
        readonly allowUnknownOrigins: boolean;
        readonly staleHealthPolicy: string;
        readonly healthMaxStalenessMs: number;
        readonly failoverEnabled: boolean;
        readonly maxFailoverAttempts: number;
        readonly failoverTimeoutMs: number;
        readonly originIds: readonly string[];
        readonly originKeys: readonly string[];
        readonly hostnames: readonly string[];
      } | null = null;
      const activeVersion = application.activeConfigurationVersion;
      if (activeVersion) {
        if (configurationHash(activeVersion.snapshotJson) !== activeVersion.snapshotHash) {
          throw new Error("Active proxy configuration snapshot hash does not match");
        }
        const activeConfiguration = parseProxyConfiguration(activeVersion.snapshotJson);
        const activeRouting = getProxyRouteRoutingSettings(
          activeConfiguration.routes[0]!,
        );
        if (
          activeConfiguration.routes.some((route) =>
            JSON.stringify(getProxyRouteRoutingSettings(route)) !==
              JSON.stringify(activeRouting),
          )
        ) {
          throw new Error("Active proxy routing settings are inconsistent");
        }
        activeRoutingSettings = {
          ...activeRouting,
          originIds: [...new Set(
            activeConfiguration.routes.flatMap((route) =>
              getProxyRouteOrigins(route)
                .flatMap((origin) => origin.originId ? [origin.originId] : []),
            ),
          )],
          originKeys: [...new Set(
            activeConfiguration.routes.flatMap((route) =>
              getProxyRouteOrigins(route).map((origin) =>
                origin.originId ??
                `${origin.originProtocol}|${origin.originHostname}|${origin.originPort}|${origin.originBasePath}`,
              ),
            ),
          )],
          hostnames: activeConfiguration.routes.map((route) => route.hostname),
        };
      }
      return reply.send({
        application: {
          ...application,
          activeConfigurationVersion: activeVersion
            ? {
              id: activeVersion.id,
              version: activeVersion.version,
              snapshotHash: activeVersion.snapshotHash,
            }
            : null,
        },
        activeRoutingSettings,
      });
    },
  );

  app.patch(
    "/proxy-applications/:id",
    {
      preHandler: [requireSession, createRateLimit(20, 60_000)],
      schema: {
        tags: ["Proxy"],
        summary: "Update a proxy application",
        params: appParamsSchema,
        body: applicationUpdateSchema,
      },
    },
    async (request, reply) => {
      const application = await server.prisma.proxyApplication.findFirst({
        where: { id: request.params.id, archivedAt: null },
        select: {
          id: true,
          organizationId: true,
          cacheDefaultTtlSeconds: true,
          cacheMaxTtlSeconds: true,
        },
      });
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(
        request,
        reply,
        application.organizationId,
        projectWriteRoles,
      );
      if (!member) return;
      if (
        (request.body.cacheDefaultTtlSeconds ?? application.cacheDefaultTtlSeconds) >
        (request.body.cacheMaxTtlSeconds ?? application.cacheMaxTtlSeconds)
      ) {
        return sendApiError(
          reply,
          request.id,
          400,
          "invalid_cache_ttl",
          "Maximum cache TTL must be at least the default TTL",
        );
      }
      if (request.body.projectId) {
        const project = await server.prisma.project.findFirst({
          where: { id: request.body.projectId, organizationId: application.organizationId },
          select: { id: true },
        });
        if (!project) return sendApiError(reply, request.id, 404, "not_found", "Project not found");
      }
      try {
        const updated = await server.prisma.$transaction(async (transaction) => {
          const value = await transaction.proxyApplication.update({
            where: { id: application.id },
            data: {
              ...(request.body.name !== undefined ? { name: request.body.name } : {}),
              ...(request.body.slug !== undefined ? { slug: request.body.slug } : {}),
              ...(request.body.description !== undefined ? { description: request.body.description } : {}),
              ...(request.body.projectId !== undefined ? { projectId: request.body.projectId } : {}),
              ...(request.body.loadBalancingPolicy !== undefined ? { loadBalancingPolicy: request.body.loadBalancingPolicy } : {}),
              ...(request.body.healthAwareRouting !== undefined ? { healthAwareRouting: request.body.healthAwareRouting } : {}),
              ...(request.body.allowDegradedOrigins !== undefined ? { allowDegradedOrigins: request.body.allowDegradedOrigins } : {}),
              ...(request.body.allowUnknownOrigins !== undefined ? { allowUnknownOrigins: request.body.allowUnknownOrigins } : {}),
              ...(request.body.staleHealthPolicy !== undefined ? { staleHealthPolicy: request.body.staleHealthPolicy } : {}),
              ...(request.body.healthMaxStalenessMs !== undefined ? { healthMaxStalenessMs: request.body.healthMaxStalenessMs } : {}),
              ...(request.body.failoverEnabled !== undefined ? { failoverEnabled: request.body.failoverEnabled } : {}),
              ...(request.body.maxFailoverAttempts !== undefined ? { maxFailoverAttempts: request.body.maxFailoverAttempts } : {}),
              ...(request.body.failoverTimeoutMs !== undefined ? { failoverTimeoutMs: request.body.failoverTimeoutMs } : {}),
              ...(request.body.cacheEnabled !== undefined ? { cacheEnabled: request.body.cacheEnabled } : {}),
              ...(request.body.cacheDefaultTtlSeconds !== undefined ? { cacheDefaultTtlSeconds: request.body.cacheDefaultTtlSeconds } : {}),
              ...(request.body.cacheMaxTtlSeconds !== undefined ? { cacheMaxTtlSeconds: request.body.cacheMaxTtlSeconds } : {}),
              ...(request.body.cacheBrowserTtlSeconds !== undefined ? { cacheBrowserTtlSeconds: request.body.cacheBrowserTtlSeconds } : {}),
              ...(request.body.cacheQueryStringMode !== undefined ? { cacheQueryStringMode: request.body.cacheQueryStringMode } : {}),
              ...(request.body.cacheBypassPathPrefixes !== undefined ? { cacheBypassPathPrefixes: request.body.cacheBypassPathPrefixes } : {}),
              ...(request.body.cacheBypassQueryKeys !== undefined ? { cacheBypassQueryKeys: request.body.cacheBypassQueryKeys } : {}),
            },
          });
          await recordAudit(transaction, {
            actorId: member.userId,
            organizationId: application.organizationId,
            action: "proxy_application.updated",
            resourceType: "proxy_application",
            resourceId: application.id,
            requestId: request.id,
            metadata: { updatedFields: Object.keys(request.body) },
          });
          return value;
        });
        return reply.send({ application: updated });
      } catch (error) {
        if (error && typeof error === "object" && "code" in error &&
          error.code === "P2002") {
          return sendApiError(reply, request.id, 409, "slug_exists", "A proxy application with that slug already exists");
        }
        throw error;
      }
    },
  );

  app.delete(
    "/proxy-applications/:id",
    {
      preHandler: [requireSession, createRateLimit(10, 60_000)],
      schema: { tags: ["Proxy"], summary: "Archive a proxy application", params: appParamsSchema },
    },
    async (request, reply) => {
      const application = await server.prisma.proxyApplication.findFirst({
        where: { id: request.params.id, archivedAt: null },
        select: { id: true, organizationId: true, activeConfigurationVersionId: true },
      });
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(
        request,
        reply,
        application.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      await server.prisma.$transaction(async (transaction) => {
        await transaction.proxyApplication.update({
          where: { id: application.id },
          data: { status: "ARCHIVED", archivedAt: new Date(), activeConfigurationVersionId: null },
        });
        await transaction.proxyHostname.updateMany({
          where: { proxyApplicationId: application.id, removedAt: null },
          data: { status: "REMOVED", enabled: false, removedAt: new Date() },
        });
        await transaction.proxyOrigin.updateMany({
          where: { proxyApplicationId: application.id, removedAt: null },
          data: {
            enabled: false,
            monitoringEnabled: false,
            healthStatus: "DISABLED",
            removedAt: new Date(),
          },
        });
        await transaction.proxyOriginHealthJob.updateMany({
          where: {
            organizationId: application.organizationId,
            origin: { is: { proxyApplicationId: application.id } },
          },
          data: {
            status: "DISABLED",
            nextCheckAt: null,
            runningAt: null,
            leaseUntil: null,
          },
        });
        await transaction.proxySynchronization.upsert({
          where: { proxyApplicationId: application.id },
          create: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            status: "PENDING",
          },
          update: {
            desiredVersionId: null,
            desiredVersion: null,
            desiredHash: null,
            status: "PENDING",
            attemptCount: 0,
            nextRetryAt: null,
            errorCode: null,
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: application.organizationId,
          action: "proxy_application.archived",
          resourceType: "proxy_application",
          resourceId: application.id,
          requestId: request.id,
          metadata: { previousActiveConfigurationVersionId: application.activeConfigurationVersionId },
        });
      });
      return reply.code(204).send();
    },
  );

  app.get(
    "/proxy-applications/:id/hostnames",
    {
      preHandler: requireSession,
      schema: { tags: ["Proxy"], summary: "List proxy application hostnames", params: appParamsSchema },
    },
    async (request, reply) => {
      const application = await findApplication(server, "", request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId);
      if (!member) return;
      const hostnames = await server.prisma.proxyHostname.findMany({
        where: {
          proxyApplicationId: application.id,
          organizationId: application.organizationId,
          removedAt: null,
        },
        orderBy: [{ hostname: "asc" }],
      });
      return reply.send({ hostnames });
    },
  );

  app.post(
    "/proxy-applications/:id/hostnames",
    {
      preHandler: [requireSession, createRateLimit(20, 60_000)],
      schema: { tags: ["Proxy"], summary: "Add a proxy hostname", params: appParamsSchema, body: hostnameCreateSchema },
    },
    async (request, reply) => {
      const application = await findApplication(server, "", request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId, projectWriteRoles);
      if (!member) return;
      let hostname: string;
      try {
        hostname = normalizeProxyHostname(request.body.hostname);
      } catch (error) {
        return sendApiError(reply, request.id, 400, "invalid_hostname",
          error instanceof Error ? error.message : "Hostname is invalid");
      }
      if (request.body.managedDomainId) {
        const domain = await server.prisma.managedDomain.findFirst({
          where: { id: request.body.managedDomainId, organizationId: application.organizationId },
          select: { id: true },
        });
        if (!domain) return sendApiError(reply, request.id, 404, "not_found", "Managed domain not found");
      }
      try {
        const created = await server.prisma.$transaction(async (transaction) => {
          const value = await transaction.proxyHostname.create({
            data: {
              organizationId: application.organizationId,
              proxyApplicationId: application.id,
              managedDomainId: request.body.managedDomainId ?? null,
              hostname,
              status: "PENDING",
              verificationStatus: "PENDING",
              enabled: false,
            },
          });
          await recordAudit(transaction, {
            actorId: member.userId,
            organizationId: application.organizationId,
            action: "proxy_hostname.created",
            resourceType: "proxy_hostname",
            resourceId: value.id,
            requestId: request.id,
            metadata: { proxyApplicationId: application.id, hostname },
          });
          return value;
        });
        return reply.code(201).send({ hostname: created });
      } catch (error) {
        if (error && typeof error === "object" && "code" in error &&
          error.code === "P2002") {
          return sendApiError(reply, request.id, 409, "hostname_conflict", "Hostname is already assigned");
        }
        throw error;
      }
    },
  );

  app.patch(
    "/proxy-applications/:id/hostnames/:hostnameId",
    {
      preHandler: [requireSession, createRateLimit(20, 60_000)],
      schema: { tags: ["Proxy"], summary: "Update a proxy hostname", params: hostnameParamsSchema, body: hostnameUpdateSchema },
    },
    async (request, reply) => {
      const application = await findApplication(server, "", request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId, projectWriteRoles);
      if (!member) return;
      const existing = await server.prisma.proxyHostname.findFirst({
        where: { id: request.params.hostnameId, organizationId: application.organizationId, proxyApplicationId: application.id, removedAt: null },
      });
      if (!existing) return sendApiError(reply, request.id, 404, "not_found", "Hostname not found");
      let hostname = existing.hostname;
      if (request.body.hostname !== undefined) {
        try { hostname = normalizeProxyHostname(request.body.hostname); }
        catch (error) { return sendApiError(reply, request.id, 400, "invalid_hostname", error instanceof Error ? error.message : "Hostname is invalid"); }
      }
      const hostnameChanged = hostname !== existing.hostname;
      if (hostnameChanged) {
        if (request.body.enabled === true) {
          return sendApiError(reply, request.id, 409, "hostname_verification_reset", "Changing a hostname resets verification; it cannot be enabled until it is verified");
        }
      }
      if (request.body.enabled === true &&
        (existing.verificationStatus !== "VERIFIED" || existing.status === "REMOVED")) {
        return sendApiError(reply, request.id, 409, "hostname_not_verified", "Only a verified hostname may be enabled");
      }
      try {
        const updated = await server.prisma.$transaction(async (transaction) => {
          const value = await transaction.proxyHostname.update({
            where: { id: existing.id },
            data: {
              hostname,
              ...(hostnameChanged
                ? { verificationStatus: "PENDING" as const, status: "PENDING" as const, enabled: false }
                : request.body.enabled !== undefined
                ? { enabled: request.body.enabled, status: request.body.enabled ? "ENABLED" : "DISABLED" }
                : {}),
            },
          });
          await recordAudit(transaction, {
            actorId: member.userId,
            organizationId: application.organizationId,
            action: "proxy_hostname.updated",
            resourceType: "proxy_hostname",
            resourceId: existing.id,
            requestId: request.id,
            metadata: { proxyApplicationId: application.id, updatedFields: Object.keys(request.body) },
          });
          return value;
        });
        return reply.send({ hostname: updated });
      } catch (error) {
        if (error && typeof error === "object" && "code" in error && error.code === "P2002") {
          return sendApiError(reply, request.id, 409, "hostname_conflict", "Hostname is already assigned");
        }
        throw error;
      }
    },
  );

  app.delete(
    "/proxy-applications/:id/hostnames/:hostnameId",
    {
      preHandler: [requireSession, createRateLimit(20, 60_000)],
      schema: { tags: ["Proxy"], summary: "Remove a proxy hostname", params: hostnameParamsSchema },
    },
    async (request, reply) => {
      const application = await findApplication(server, "", request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId, projectWriteRoles);
      if (!member) return;
      const existing = await server.prisma.proxyHostname.findFirst({
        where: { id: request.params.hostnameId, organizationId: application.organizationId, proxyApplicationId: application.id, removedAt: null },
      });
      if (!existing) return sendApiError(reply, request.id, 404, "not_found", "Hostname not found");
      await server.prisma.$transaction(async (transaction) => {
        await transaction.proxyHostname.update({
          where: { id: existing.id },
          data: { status: "REMOVED", enabled: false, removedAt: new Date() },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: application.organizationId,
          action: "proxy_hostname.removed",
          resourceType: "proxy_hostname",
          resourceId: existing.id,
          requestId: request.id,
          metadata: { proxyApplicationId: application.id, hostname: existing.hostname },
        });
      });
      return reply.code(204).send();
    },
  );

  app.get(
    "/proxy-applications/:id/origins",
    {
      preHandler: requireSession,
      schema: { tags: ["Proxy"], summary: "List proxy application origins", params: appParamsSchema },
    },
    async (request, reply) => {
      const application = await findApplication(server, "", request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId);
      if (!member) return;
      const origins = await server.prisma.proxyOrigin.findMany({
        where: {
          proxyApplicationId: application.id,
          organizationId: application.organizationId,
          removedAt: null,
        },
        orderBy: [{ priority: "asc" }, { originHostname: "asc" }],
        include: { healthJob: { select: { nextCheckAt: true, status: true } } },
      });
      return reply.send({
        origins: origins.map(({ secretReference: _secretReference, ...origin }) => ({
          ...origin,
          secretReferenceConfigured: secretReferenceIsValid(_secretReference) && _secretReference !== null,
          nextCheckAt: origin.healthJob?.nextCheckAt ?? null,
          healthJobStatus: origin.healthJob?.status ?? "DISABLED",
        })),
      });
    },
  );

  app.post(
    "/proxy-applications/:id/origins",
    {
      preHandler: [requireSession, createRateLimit(20, 60_000)],
      schema: { tags: ["Proxy"], summary: "Add a proxy origin", params: appParamsSchema, body: originSchema },
    },
    async (request, reply) => {
      const application = await findApplication(server, "", request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId, projectWriteRoles);
      if (!member) return;
      if (!secretReferenceIsValid(request.body.secretReference)) {
        return sendApiError(reply, request.id, 400, "invalid_secret_reference", "Secret reference must use an approved vault, secret, or env reference");
      }
      let originHostname: string;
      try {
        originHostname = await validateOrigin(
          { ...request.body, originBasePath: request.body.originBasePath ?? "" },
          server.appConfig.proxyLocalDevelopmentOriginAddresses,
        );
      } catch (error) {
        return sendApiError(reply, request.id, 400, "invalid_origin",
          error instanceof Error ? error.message : "Origin is invalid");
      }
      try {
        const created = await server.prisma.$transaction(async (transaction) => {
          const value = await transaction.proxyOrigin.create({
            data: {
              organizationId: application.organizationId,
              proxyApplicationId: application.id,
              originHostname,
              originPort: request.body.originPort,
              protocol: request.body.protocol,
              priority: request.body.priority,
              weight: request.body.weight,
              enabled: request.body.enabled,
              tlsVerification: request.body.tlsVerification,
              connectTimeoutMs: request.body.connectTimeoutMs,
              responseTimeoutMs: request.body.responseTimeoutMs,
              requestTimeoutMs: request.body.requestTimeoutMs,
              originBasePath: request.body.originBasePath,
              secretReference: request.body.secretReference ?? null,
            },
          });
          await recordAudit(transaction, {
            actorId: member.userId,
            organizationId: application.organizationId,
            action: "proxy_origin.created",
            resourceType: "proxy_origin",
            resourceId: value.id,
            requestId: request.id,
            metadata: { proxyApplicationId: application.id, originHostname, originPort: value.originPort, protocol: value.protocol },
          });
          const { secretReference: _secretReference, ...safe } = value;
          return { ...safe, secretReferenceConfigured: _secretReference !== null };
        });
        return reply.code(201).send({ origin: created });
      } catch (error) {
        if (error && typeof error === "object" && "code" in error && error.code === "P2002") {
          return sendApiError(reply, request.id, 409, "origin_conflict", "Origin already exists");
        }
        throw error;
      }
    },
  );

  app.patch(
    "/proxy-applications/:id/origins/:originId",
    {
      preHandler: [requireSession, createRateLimit(20, 60_000)],
      schema: { tags: ["Proxy"], summary: "Update a proxy origin", params: originParamsSchema, body: originUpdateSchema },
    },
    async (request, reply) => {
      const application = await findApplication(server, "", request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId, projectWriteRoles);
      if (!member) return;
      const existing = await server.prisma.proxyOrigin.findFirst({
        where: { id: request.params.originId, organizationId: application.organizationId, proxyApplicationId: application.id, removedAt: null },
      });
      if (!existing) return sendApiError(reply, request.id, 404, "not_found", "Origin not found");
      const merged = {
        originHostname: request.body.originHostname ?? existing.originHostname,
        originPort: request.body.originPort ?? existing.originPort,
        protocol: request.body.protocol ?? existing.protocol,
        priority: request.body.priority ?? existing.priority,
        weight: request.body.weight ?? existing.weight,
        enabled: request.body.enabled ?? existing.enabled,
        tlsVerification: request.body.tlsVerification ?? existing.tlsVerification,
        connectTimeoutMs: request.body.connectTimeoutMs ?? existing.connectTimeoutMs,
        responseTimeoutMs: request.body.responseTimeoutMs ?? existing.responseTimeoutMs,
        requestTimeoutMs: request.body.requestTimeoutMs ?? existing.requestTimeoutMs,
        originBasePath: request.body.originBasePath ?? existing.originBasePath,
        secretReference: request.body.secretReference ?? existing.secretReference,
      };
      const monitoringTargetChanged =
        merged.originHostname !== existing.originHostname ||
        merged.originPort !== existing.originPort ||
        merged.protocol !== existing.protocol ||
        merged.originBasePath !== existing.originBasePath;
      if (
        existing.monitoringEnabled &&
        !isOriginHealthPortSupported(merged.protocol, merged.originPort)
      ) {
        return sendApiError(reply, request.id, 400, "unsupported_monitoring_port", "Disable monitoring before selecting a port outside the supported HTTP/HTTPS monitoring set");
      }
      if (!secretReferenceIsValid(merged.secretReference)) {
        return sendApiError(reply, request.id, 400, "invalid_secret_reference", "Secret reference must use an approved vault, secret, or env reference");
      }
      let originHostname: string;
      try {
        originHostname = await validateOrigin(
          merged,
          server.appConfig.proxyLocalDevelopmentOriginAddresses,
        );
      } catch (error) {
        return sendApiError(reply, request.id, 400, "invalid_origin", error instanceof Error ? error.message : "Origin is invalid");
      }
      try {
        const updated = await server.prisma.$transaction(async (transaction) => {
          const value = await transaction.proxyOrigin.update({
            where: { id: existing.id },
            data: {
              originHostname,
              originPort: merged.originPort,
              protocol: merged.protocol,
              priority: merged.priority,
              weight: merged.weight,
              enabled: merged.enabled,
              tlsVerification: merged.tlsVerification,
              connectTimeoutMs: merged.connectTimeoutMs,
              responseTimeoutMs: merged.responseTimeoutMs,
              requestTimeoutMs: merged.requestTimeoutMs,
              originBasePath: merged.originBasePath,
              ...(monitoringTargetChanged
                ? {
                  healthConfigVersion: { increment: 1 },
                  healthStatus: existing.monitoringEnabled
                    ? "UNKNOWN" as const
                    : existing.healthStatus,
                  consecutiveFailures: 0,
                  consecutiveSuccesses: 0,
                  failureReason: null,
                  responseTimeMs: null,
                }
                : {}),
              ...(request.body.secretReference !== undefined
                ? { secretReference: request.body.secretReference }
                : {}),
            },
          });
          if (monitoringTargetChanged && existing.monitoringEnabled) {
            const nextConfigurationVersion = existing.healthConfigVersion + 1;
            await transaction.proxyOriginHealthJob.upsert({
              where: { proxyOriginId: existing.id },
              create: {
                organizationId: application.organizationId,
                proxyOriginId: existing.id,
                status: "ENABLED",
                nextCheckAt: new Date(),
                configurationVersion: nextConfigurationVersion,
              },
              update: {
                status: "ENABLED",
                nextCheckAt: new Date(),
                retryCount: 0,
                attemptType: "SCHEDULED",
                configurationVersion: nextConfigurationVersion,
              },
            });
          }
          await recordAudit(transaction, {
            actorId: member.userId,
            organizationId: application.organizationId,
            action: "proxy_origin.updated",
            resourceType: "proxy_origin",
            resourceId: existing.id,
            requestId: request.id,
            metadata: { proxyApplicationId: application.id, updatedFields: Object.keys(request.body) },
          });
          const { secretReference: _secretReference, ...safe } = value;
          return { ...safe, secretReferenceConfigured: _secretReference !== null };
        });
        return reply.send({ origin: updated });
      } catch (error) {
        if (error && typeof error === "object" && "code" in error && error.code === "P2002") {
          return sendApiError(reply, request.id, 409, "origin_conflict", "Origin already exists");
        }
        throw error;
      }
    },
  );

  app.delete(
    "/proxy-applications/:id/origins/:originId",
    {
      preHandler: [requireSession, createRateLimit(20, 60_000)],
      schema: { tags: ["Proxy"], summary: "Remove a proxy origin", params: originParamsSchema },
    },
    async (request, reply) => {
      const application = await findApplication(server, "", request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId, projectWriteRoles);
      if (!member) return;
      const existing = await server.prisma.proxyOrigin.findFirst({
        where: { id: request.params.originId, organizationId: application.organizationId, proxyApplicationId: application.id, removedAt: null },
      });
      if (!existing) return sendApiError(reply, request.id, 404, "not_found", "Origin not found");
      await server.prisma.$transaction(async (transaction) => {
        await transaction.proxyOrigin.update({
          where: { id: existing.id },
          data: {
            enabled: false,
            monitoringEnabled: false,
            healthStatus: "DISABLED",
            removedAt: new Date(),
          },
        });
        await transaction.proxyOriginHealthJob.updateMany({
          where: { proxyOriginId: existing.id },
          data: {
            status: "DISABLED",
            nextCheckAt: null,
            runningAt: null,
            leaseUntil: null,
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: application.organizationId,
          action: "proxy_origin.removed",
          resourceType: "proxy_origin",
          resourceId: existing.id,
          requestId: request.id,
          metadata: { proxyApplicationId: application.id, originHostname: existing.originHostname, originPort: existing.originPort },
        });
      });
      return reply.code(204).send();
    },
  );
}
