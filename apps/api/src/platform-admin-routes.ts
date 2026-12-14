import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { requireSession } from "./auth.js";
import { createRateLimit, recordAudit } from "./common.js";
import { requirePlatformAdmin } from "./platform-admin.js";
import { PlatformRole } from "./generated/prisma/client.js";

/**
 * Prompt 15 (Roadmap Phase 8) — platform-admin read APIs (v1).
 *
 * Read-heavy by design: global customers, fleet inventory, billing
 * overview, audit query, settings summary. Every handler is guarded
 * by requirePlatformAdmin (session + active PlatformAdmin row + MFA)
 * and writes an audit row with organizationId: null. Writes
 * (suspend org, emergency controls, admin management) are phase 2.
 * See docs/OWNER_ADMIN_DESIGN.md.
 */

const paginationSchema = z.object({
  limit: z.coerce.number().int().min(1).max(100).default(50),
  offset: z.coerce.number().int().min(0).default(0),
}).strict();

const orgParamsSchema = z.object({ organizationId: z.uuid() });

export async function registerPlatformAdminRoutes(
  server: FastifyInstance,
): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();
  const readPreHandler = [requireSession, createRateLimit(60, 60_000)];

  async function audit(
    request: { id: string; auth: { userId: string } | null },
    action: string,
    resourceType: string,
    resourceId?: string,
  ): Promise<void> {
    await recordAudit(server.prisma, {
      actorId: request.auth?.userId ?? null,
      organizationId: null,
      action,
      resourceType,
      resourceId: resourceId ?? null,
      requestId: request.id,
    });
  }

  app.get(
    "/platform-admin/me",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform Admin"],
        summary: "Caller's platform-admin identity and role",
      },
    },
    async (request, reply) => {
      const admin = await requirePlatformAdmin(server, request, reply);
      if (!admin) return;
      await audit(request, "platform_admin.me_viewed", "platform_admin", admin.id);
      return reply.send({ id: admin.id, userId: admin.userId, role: admin.role });
    },
  );

  app.get(
    "/platform-admin/organizations",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform Admin"],
        summary: "Global organization list (bounded)",
        querystring: paginationSchema.extend({
          search: z.string().trim().min(1).max(120).optional(),
        }).strict(),
      },
    },
    async (request, reply) => {
      const admin = await requirePlatformAdmin(server, request, reply);
      if (!admin) return;
      const { limit, offset, search } = request.query;
      const where = search
        ? {
            OR: [
              { name: { contains: search, mode: "insensitive" as const } },
              { slug: { contains: search, mode: "insensitive" as const } },
            ],
          }
        : {};
      const [total, organizations] = await Promise.all([
        server.prisma.organization.count({ where }),
        server.prisma.organization.findMany({
          where,
          orderBy: { createdAt: "desc" },
          skip: offset,
          take: limit,
          select: {
            id: true,
            name: true,
            slug: true,
            createdAt: true,
            _count: { select: { members: true, projects: true } },
          },
        }),
      ]);
      await audit(request, "platform_admin.organizations_listed", "organization");
      return reply.send({
        total,
        limit,
        offset,
        organizations: organizations.map((org) => ({
          id: org.id,
          name: org.name,
          slug: org.slug,
          createdAt: org.createdAt.toISOString(),
          memberCount: org._count.members,
          projectCount: org._count.projects,
        })),
      });
    },
  );

  app.get(
    "/platform-admin/organizations/:organizationId",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform Admin"],
        summary: "Global organization detail",
        params: orgParamsSchema,
      },
    },
    async (request, reply) => {
      const admin = await requirePlatformAdmin(server, request, reply);
      if (!admin) return;
      const { organizationId } = request.params;
      const organization = await server.prisma.organization.findUnique({
        where: { id: organizationId },
        select: {
          id: true,
          name: true,
          slug: true,
          createdAt: true,
          updatedAt: true,
          _count: {
            select: {
              members: true,
              projects: true,
              apiKeys: true,
              storageBuckets: true,
            },
          },
        },
      });
      if (!organization) {
        return reply.code(404).send({
          error: { code: "not_found", message: "Organization not found", requestId: request.id },
        });
      }
      const storageAgg = await server.prisma.storageObject.aggregate({
        where: { organizationId, deletedAt: null },
        _count: { _all: true },
        _sum: { sizeBytes: true },
      });
      await audit(request, "platform_admin.organization_viewed", "organization", organizationId);
      return reply.send({
        id: organization.id,
        name: organization.name,
        slug: organization.slug,
        createdAt: organization.createdAt.toISOString(),
        updatedAt: organization.updatedAt.toISOString(),
        counts: organization._count,
        storage: {
          objectCount: storageAgg._count._all,
          totalBytes: (storageAgg._sum.sizeBytes ?? 0n).toString(),
        },
      });
    },
  );

  app.get(
    "/platform-admin/users",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform Admin"],
        summary: "Global user list (bounded)",
        querystring: paginationSchema.strict(),
      },
    },
    async (request, reply) => {
      const admin = await requirePlatformAdmin(server, request, reply);
      if (!admin) return;
      const { limit, offset } = request.query;
      const [total, users] = await Promise.all([
        server.prisma.user.count(),
        server.prisma.user.findMany({
          orderBy: { createdAt: "desc" },
          skip: offset,
          take: limit,
          select: {
            id: true,
            email: true,
            emailVerifiedAt: true,
            createdAt: true,
            _count: { select: { memberships: true } },
          },
        }),
      ]);
      await audit(request, "platform_admin.users_listed", "user");
      return reply.send({
        total,
        limit,
        offset,
        users: users.map((user) => ({
          id: user.id,
          email: user.email,
          emailVerified: user.emailVerifiedAt !== null,
          createdAt: user.createdAt.toISOString(),
          membershipCount: user._count.memberships,
        })),
      });
    },
  );

  app.get(
    "/platform-admin/storage-nodes",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform Admin"],
        summary: "Storage node fleet inventory and health",
      },
    },
    async (request, reply) => {
      const admin = await requirePlatformAdmin(server, request, reply, [
        PlatformRole.OPERATOR,
        PlatformRole.OWNER,
      ]);
      if (!admin) return;
      const nodes = await server.prisma.storageNode.findMany({
        orderBy: { name: "asc" },
        select: {
          id: true,
          name: true,
          status: true,
          enabled: true,
          lastSeenAt: true,
          lastHealthyAt: true,
          consecutiveFailures: true,
          capacityBytes: true,
          usedBytes: true,
          objectCount: true,
          capacityObservedAt: true,
        },
      });
      await audit(request, "platform_admin.storage_nodes_listed", "storage_node");
      return reply.send({
        nodes: nodes.map((node) => ({
          id: node.id,
          name: node.name,
          status: node.status,
          enabled: node.enabled,
          lastSeenAt: node.lastSeenAt?.toISOString() ?? null,
          lastHealthyAt: node.lastHealthyAt?.toISOString() ?? null,
          consecutiveFailures: node.consecutiveFailures,
          capacityBytes: node.capacityBytes?.toString() ?? null,
          usedBytes: node.usedBytes?.toString() ?? null,
          objectCount: node.objectCount?.toString() ?? null,
          capacityObservedAt: node.capacityObservedAt?.toISOString() ?? null,
        })),
      });
    },
  );

  app.get(
    "/platform-admin/edge-nodes",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform Admin"],
        summary: "Edge node fleet inventory",
        querystring: paginationSchema.strict(),
      },
    },
    async (request, reply) => {
      const admin = await requirePlatformAdmin(server, request, reply, [
        PlatformRole.OPERATOR,
        PlatformRole.OWNER,
      ]);
      if (!admin) return;
      const { limit, offset } = request.query;
      const [total, nodes] = await Promise.all([
        server.prisma.edgeNode.count(),
        server.prisma.edgeNode.findMany({
          orderBy: { createdAt: "desc" },
          skip: offset,
          take: limit,
          select: {
            id: true,
            organizationId: true,
            name: true,
            status: true,
            softwareVersion: true,
            lastHeartbeatAt: true,
            lastSyncedAt: true,
            createdAt: true,
          },
        }),
      ]);
      await audit(request, "platform_admin.edge_nodes_listed", "edge_node");
      return reply.send({
        total,
        limit,
        offset,
        nodes: nodes.map((node) => ({
          id: node.id,
          organizationId: node.organizationId,
          name: node.name,
          status: node.status,
          softwareVersion: node.softwareVersion,
          lastHeartbeatAt: node.lastHeartbeatAt?.toISOString() ?? null,
          lastSyncedAt: node.lastSyncedAt?.toISOString() ?? null,
          createdAt: node.createdAt.toISOString(),
        })),
      });
    },
  );

  app.get(
    "/platform-admin/billing/overview",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform Admin"],
        summary: "Billing overview aggregates (read-only)",
      },
    },
    async (request, reply) => {
      const admin = await requirePlatformAdmin(server, request, reply, [
        PlatformRole.OWNER,
      ]);
      if (!admin) return;
      const [eventCount, byMeter] = await Promise.all([
        server.prisma.billingUsageEvent.count(),
        server.prisma.billingUsageEvent.groupBy({
          by: ["meter"],
          _count: { _all: true },
          _sum: { quantity: true },
        }),
      ]);
      await audit(request, "platform_admin.billing_overview_viewed", "billing");
      return reply.send({
        totalEvents: eventCount,
        byMeter: byMeter.map((row) => ({
          meter: row.meter,
          events: row._count._all,
          totalQuantity: row._sum.quantity?.toString() ?? "0",
        })),
      });
    },
  );

  app.get(
    "/platform-admin/audit-logs",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform Admin"],
        summary: "Global audit-log query (bounded)",
        querystring: paginationSchema.extend({
          organizationId: z.uuid().optional(),
          actorId: z.uuid().optional(),
          action: z.string().trim().min(1).max(100).optional(),
        }).strict(),
      },
    },
    async (request, reply) => {
      const admin = await requirePlatformAdmin(server, request, reply, [
        PlatformRole.AUDITOR,
        PlatformRole.OPERATOR,
        PlatformRole.OWNER,
      ]);
      if (!admin) return;
      const { limit, offset, organizationId, actorId, action } = request.query;
      const where = {
        ...(organizationId ? { organizationId } : {}),
        ...(actorId ? { actorId } : {}),
        ...(action ? { action } : {}),
      };
      const [total, logs] = await Promise.all([
        server.prisma.auditLog.count({ where }),
        server.prisma.auditLog.findMany({
          where,
          orderBy: { createdAt: "desc" },
          skip: offset,
          take: limit,
          select: {
            id: true,
            actorId: true,
            organizationId: true,
            action: true,
            resourceType: true,
            resourceId: true,
            createdAt: true,
          },
        }),
      ]);
      await audit(request, "platform_admin.audit_logs_listed", "audit_log");
      return reply.send({
        total,
        limit,
        offset,
        auditLogs: logs.map((log) => ({
          id: log.id,
          actorId: log.actorId,
          organizationId: log.organizationId,
          action: log.action,
          resourceType: log.resourceType,
          resourceId: log.resourceId,
          createdAt: log.createdAt.toISOString(),
        })),
      });
    },
  );

  app.get(
    "/platform-admin/settings",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform Admin"],
        summary: "Platform settings summary (non-secret)",
      },
    },
    async (request, reply) => {
      const admin = await requirePlatformAdmin(server, request, reply, [
        PlatformRole.OWNER,
      ]);
      if (!admin) return;
      const config = server.appConfig;
      await audit(request, "platform_admin.settings_viewed", "platform_settings");
      return reply.send({
        environment: config.nodeEnv,
        deploymentEnvironment: config.deploymentEnvironment,
        workerEnabled: config.workerEnabled,
        metricsEnabled: config.metricsEnabled,
        tlsEnabled: config.tlsEnabled,
        emailVerificationRequired: config.emailVerificationRequired,
        storageMultipartReplicationEnabled: config.storageMultipartReplicationEnabled,
        analyticsHourlyRetentionDays: config.analyticsHourlyRetentionDays,
        analyticsDailyRetentionDays: config.analyticsDailyRetentionDays,
      });
    },
  );
}
