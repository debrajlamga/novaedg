import { createHash } from "node:crypto";
import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { requireSession } from "./auth.js";
import { elevatedOrganizationRoles, requireOrganizationMember } from "./authorization.js";
import { recordAudit, sendApiError } from "./common.js";
import { authenticateEdgeNode } from "./edge-network-routes.js";
import { normalizeCacheRequestTarget } from "./proxy-cache-store.js";
import { normalizeProxyHostname } from "./proxy-config.js";
import {
  compressCdnResponse,
  imageTransformCacheKey,
  resolveCdnPurgeStatus,
  transformCdnImage,
  CDN_IMAGE_INPUT_LIMIT_BYTES,
} from "./cdn-advanced.js";

const organizationParams = z.object({ organizationId: z.uuid() });

const purgeSchema = z.object({
  scope: z.enum(["URL", "PREFIX", "HOSTNAME", "ZONE", "APPLICATION"]),
  target: z.string().trim().min(1).max(2048),
  hostname: z.string().trim().min(1).max(253).optional(),
  proxyApplicationId: z.uuid().optional(),
  regionIds: z.array(z.uuid()).max(100).optional(),
  idempotencyKey: z.string().trim().min(8).max(128),
}).strict();

const imageSchema = z.object({
  sourceBase64: z.string().min(1).max(28_000_000),
  width: z.number().int().min(1).max(8192),
  height: z.number().int().min(1).max(8192).optional(),
  format: z.enum(["webp", "avif", "jpeg", "png"]),
  quality: z.number().int().min(1).max(100).default(82),
}).strict();

const compressionSchema = z.object({
  text: z.string().max(16 * 1024 * 1024),
  contentType: z.string().trim().min(1).max(200),
  acceptEncoding: z.string().max(500).optional(),
  alreadyEncoded: z.boolean().default(false),
  isRangeResponse: z.boolean().default(false),
}).strict();

export async function registerCdnAdvancedRoutes(server: FastifyInstance): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.post(
    "/organizations/:organizationId/cdn/tiers",
    {
      preHandler: requireSession,
      schema: {
        params: organizationParams,
        body: z.object({
          name: z.string().trim().min(2).max(100),
          regionId: z.uuid().nullable().optional(),
          priority: z.number().int().min(1).max(10_000).default(100),
          maximumBytes: z.number().int().positive().max(100 * 1024 * 1024 * 1024),
          maximumObjectBytes: z.number().int().positive().max(64 * 1024 * 1024),
          fillConcurrency: z.number().int().min(1).max(64).default(4),
          shieldRegionId: z.uuid().nullable().optional(),
        }).strict(),
        tags: ["CDN"],
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const tier = await server.prisma.$transaction(async (transaction) => {
        const created = await transaction.cdnCacheTier.create({
          data: {
            organizationId: request.params.organizationId,
            name: request.body.name,
            regionId: request.body.regionId ?? null,
            priority: request.body.priority,
            maximumBytes: request.body.maximumBytes,
            maximumObjectBytes: request.body.maximumObjectBytes,
            fillConcurrency: request.body.fillConcurrency,
            shieldRegionId: request.body.shieldRegionId ?? null,
            status: "ACTIVE",
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.organizationId,
          action: "cdn.tier_configured",
          resourceType: "cdn_cache_tier",
          resourceId: created.id,
          requestId: request.id,
          metadata: { priority: created.priority, fillConcurrency: created.fillConcurrency },
        });
        return created;
      });
      return reply.code(201).send({ tier });
    },
  );

  app.post(
    "/organizations/:organizationId/cdn/regional-policies",
    {
      preHandler: requireSession,
      schema: {
        params: organizationParams,
        body: z.object({
          regionId: z.uuid(),
          proxyApplicationId: z.uuid(),
          hostname: z.string().trim().min(1).max(253).nullable().optional(),
          pathPrefix: z.string().trim().startsWith("/").max(2048).default("/"),
          defaultTtlSeconds: z.number().int().min(1).max(31_536_000),
          maximumTtlSeconds: z.number().int().min(1).max(31_536_000),
          bypass: z.boolean().default(false),
        }).strict(),
        tags: ["CDN"],
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      if (request.body.maximumTtlSeconds < request.body.defaultTtlSeconds) {
        return sendApiError(reply, request.id, 400, "cdn_invalid_ttl", "Maximum TTL must be at least the default TTL");
      }
      const application = await server.prisma.proxyApplication.findFirst({
        where: { id: request.body.proxyApplicationId, organizationId: request.params.organizationId },
        select: { id: true },
      });
      if (!application) return sendApiError(reply, request.id, 404, "proxy_application_not_found", "Proxy application was not found");
      const region = await server.prisma.edgeRegion.findFirst({
        where: { id: request.body.regionId, organizationId: request.params.organizationId },
        select: { id: true },
      });
      if (!region) return sendApiError(reply, request.id, 404, "edge_region_not_found", "Edge region was not found");

      const policy = await server.prisma.$transaction(async (transaction) => {
        const latest = await transaction.cdnRegionalCachePolicy.findFirst({
          where: {
            organizationId: request.params.organizationId,
            regionId: region.id,
            proxyApplicationId: application.id,
            hostname: request.body.hostname ?? null,
            pathPrefix: request.body.pathPrefix,
          },
          orderBy: { version: "desc" },
          select: { version: true },
        });
        const created = await transaction.cdnRegionalCachePolicy.create({
          data: {
            organizationId: request.params.organizationId,
            regionId: region.id,
            proxyApplicationId: application.id,
            hostname: request.body.hostname ?? null,
            pathPrefix: request.body.pathPrefix,
            defaultTtlSeconds: request.body.defaultTtlSeconds,
            maximumTtlSeconds: request.body.maximumTtlSeconds,
            bypass: request.body.bypass,
            version: (latest?.version ?? 0) + 1,
            enabled: false,
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.organizationId,
          action: "cdn.regional_policy_created",
          resourceType: "cdn_regional_cache_policy",
          resourceId: created.id,
          requestId: request.id,
          metadata: { regionId: region.id, version: created.version },
        });
        return created;
      });
      return reply.code(201).send({ policy });
    },
  );

  app.post(
    "/organizations/:organizationId/cdn/origin-shields",
    {
      preHandler: requireSession,
      schema: {
        params: organizationParams,
        body: z.object({
          regionId: z.uuid(),
          proxyApplicationId: z.uuid(),
          status: z.enum(["ACTIVE", "DISABLED", "DEGRADED"]).default("ACTIVE"),
          deduplicateOriginRequests: z.boolean().default(true),
          fillConcurrency: z.number().int().min(1).max(1_000).default(4),
        }).strict(),
        tags: ["CDN"],
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const application = await server.prisma.proxyApplication.findFirst({
        where: { id: request.body.proxyApplicationId, organizationId: request.params.organizationId },
        select: { id: true },
      });
      if (!application) return sendApiError(reply, request.id, 404, "proxy_application_not_found", "Proxy application was not found");
      const region = await server.prisma.edgeRegion.findFirst({
        where: { id: request.body.regionId, organizationId: request.params.organizationId },
        select: { id: true },
      });
      if (!region) return sendApiError(reply, request.id, 404, "edge_region_not_found", "Edge region was not found");

      const shield = await server.prisma.$transaction(async (transaction) => {
        const configured = await transaction.cdnOriginShield.upsert({
          where: {
            organizationId_proxyApplicationId_regionId: {
              organizationId: request.params.organizationId,
              proxyApplicationId: application.id,
              regionId: region.id,
            },
          },
          create: {
            organizationId: request.params.organizationId,
            proxyApplicationId: application.id,
            regionId: region.id,
            status: request.body.status,
            deduplicateOriginRequests: request.body.deduplicateOriginRequests,
            fillConcurrency: request.body.fillConcurrency,
          },
          update: {
            status: request.body.status,
            deduplicateOriginRequests: request.body.deduplicateOriginRequests,
            fillConcurrency: request.body.fillConcurrency,
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.organizationId,
          action: "cdn.origin_shield_configured",
          resourceType: "cdn_origin_shield",
          resourceId: configured.id,
          requestId: request.id,
          metadata: {
            regionId: region.id,
            status: configured.status,
            deduplicateOriginRequests: configured.deduplicateOriginRequests,
            fillConcurrency: configured.fillConcurrency,
          },
        });
        return configured;
      });
      return reply.code(201).send({ shield });
    },
  );

  app.get(
    "/organizations/:organizationId/cdn/origin-shields",
    {
      preHandler: requireSession,
      schema: {
        params: organizationParams,
        querystring: z.object({
          proxyApplicationId: z.uuid().optional(),
        }).strict(),
        tags: ["CDN"],
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const shields = await server.prisma.cdnOriginShield.findMany({
        where: {
          organizationId: request.params.organizationId,
          ...(request.query.proxyApplicationId
            ? { proxyApplicationId: request.query.proxyApplicationId }
            : {}),
        },
        orderBy: [{ regionId: "asc" }],
      });
      return reply.code(200).send({ shields });
    },
  );

  app.post(
    "/organizations/:organizationId/cdn/purges",
    {
      preHandler: requireSession,
      schema: { params: organizationParams, body: purgeSchema, tags: ["CDN"] },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      if (!request.body.proxyApplicationId) {
        return sendApiError(reply, request.id, 400, "cdn_purge_application_required", "A proxy application is required for a cache purge");
      }

      let targetValue: string;
      let targetHostname: string | null = null;
      try {
        switch (request.body.scope) {
          case "URL":
          case "PREFIX":
            if (!request.body.hostname) {
              return sendApiError(reply, request.id, 400, "cdn_purge_hostname_required", "URL and prefix purges require a hostname");
            }
            targetHostname = normalizeProxyHostname(request.body.hostname);
            targetValue = normalizeCacheRequestTarget(request.body.target);
            if (
              request.body.scope === "PREFIX" &&
              (targetValue.includes("?") || !targetValue.startsWith("/"))
            ) {
              return sendApiError(reply, request.id, 400, "cdn_purge_prefix_invalid", "Prefix purges require a path without a query");
            }
            break;
          case "HOSTNAME":
            targetHostname = normalizeProxyHostname(request.body.target);
            targetValue = targetHostname;
            break;
          case "ZONE":
            targetValue = normalizeProxyHostname(request.body.target);
            break;
          case "APPLICATION":
            targetValue = request.body.proxyApplicationId;
            break;
        }
      } catch {
        return sendApiError(reply, request.id, 400, "cdn_purge_target_invalid", "Purge target is invalid");
      }

      const application = await server.prisma.proxyApplication.findFirst({
        where: {
          id: request.body.proxyApplicationId,
          organizationId: request.params.organizationId,
        },
        select: { id: true },
      });
      if (!application) {
        return sendApiError(reply, request.id, 404, "proxy_application_not_found", "Proxy application was not found");
      }

      const allRegions = request.body.regionIds === undefined
        ? await server.prisma.edgeRegion.findMany({
          where: { organizationId: request.params.organizationId },
          take: 101,
          select: { id: true },
        })
        : null;
      if (allRegions && allRegions.length > 100) {
        return sendApiError(reply, request.id, 413, "cdn_purge_region_limit", "Purge fan-out exceeds the 100-region limit");
      }
      const requestedRegionIds = request.body.regionIds ?? allRegions?.map((region) => region.id) ?? [];
      const regions = requestedRegionIds.length > 0
        ? await server.prisma.edgeRegion.findMany({
          where: {
            organizationId: request.params.organizationId,
            id: { in: requestedRegionIds },
          },
          select: { id: true },
        })
        : [];
      if (regions.length !== requestedRegionIds.length) {
        return sendApiError(reply, request.id, 400, "cdn_invalid_regions", "One or more purge regions are unavailable");
      }
      const regionIds = regions.map((region) => region.id).sort();

      const targetHash = createHash("sha256")
        .update(JSON.stringify({
          scope: request.body.scope,
          targetValue,
          targetHostname,
          applicationId: application.id,
          regionIds,
        }))
        .digest("hex");

      const expiresAt = new Date(Date.now() + 15 * 60_000);
      const operation = await server.prisma.$transaction(async (transaction) => {
        const idempotencyLock = `cdn-purge:${request.params.organizationId}:${request.body.idempotencyKey}`;
        await transaction.$queryRaw<Array<{ locked: string }>>`
          SELECT pg_advisory_xact_lock(
            hashtextextended(${idempotencyLock}, 0)
          )::text AS "locked"
        `;
        const existing = await transaction.cdnPurgeJob.findUnique({
          where: {
            organizationId_idempotencyKey: {
              organizationId: request.params.organizationId,
              idempotencyKey: request.body.idempotencyKey,
            },
          },
        });
        if (existing) {
          const matches =
            existing.scope === request.body.scope &&
            existing.targetValue === targetValue &&
            existing.targetHostname === targetHostname &&
            existing.proxyApplicationId === application.id &&
            existing.targetHash === targetHash &&
            existing.regionIds.slice().sort().join(",") === regionIds.join(",");
          return { kind: matches ? "existing" as const : "conflict" as const, job: existing };
        }
        const nodes = regionIds.length > 0
          ? await transaction.edgeNode.findMany({
            where: {
              organizationId: request.params.organizationId,
              regionId: { in: regionIds },
              status: { not: "DECOMMISSIONED" },
              decommissionedAt: null,
              credentialRevokedAt: null,
              credentialExpiresAt: { gt: new Date() },
              credentials: { some: { revokedAt: null, expiresAt: { gt: new Date() } } },
            },
            select: { id: true, regionId: true },
            take: 1_001,
          })
          : [];
        if (nodes.length > 1_000) return { kind: "node_limit" as const };
        const created = await transaction.cdnPurgeJob.create({
          data: {
            organizationId: request.params.organizationId,
            proxyApplicationId: application.id,
            scope: request.body.scope,
            targetHash,
            targetValue,
            targetHostname,
            regionIds,
            status: nodes.length > 0 ? "PROPAGATING" : "FAILED",
            errorCode: nodes.length > 0 ? null : "purge_no_eligible_nodes",
            idempotencyKey: request.body.idempotencyKey,
            expiresAt,
            ...(nodes.length === 0 ? { completedAt: new Date() } : {}),
          },
        });
        if (nodes.length > 0) {
          await transaction.cdnPurgeNodeAck.createMany({
            data: nodes.map((node) => ({
              purgeJobId: created.id,
              regionId: node.regionId,
              nodeId: node.id,
              status: "PENDING",
            })),
            skipDuplicates: true,
          });
        }
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.organizationId,
          action: "cdn.purge_requested",
          resourceType: "cdn_purge_job",
          resourceId: created.id,
          requestId: request.id,
          metadata: {
            scope: created.scope,
            targetHash,
            regionCount: regionIds.length,
            nodeCount: nodes.length,
          },
        });
        return { kind: "created" as const, job: created };
      });
      if (operation.kind === "node_limit") {
        return sendApiError(reply, request.id, 413, "cdn_purge_node_limit", "Purge fan-out exceeds the 1,000-node limit");
      }
      if (operation.kind === "conflict") {
        return sendApiError(reply, request.id, 409, "cdn_purge_idempotency_conflict", "Idempotency key was already used for a different purge");
      }
      return reply
        .code(operation.kind === "created" ? 201 : 200)
        .send({ purgeJob: operation.job });
    },
  );

  app.get(
    "/organizations/:organizationId/cdn/purges/:purgeId",
    {
      preHandler: requireSession,
      schema: {
        params: organizationParams.extend({ purgeId: z.uuid() }),
        tags: ["CDN"],
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
      );
      if (!member) return;
      let purgeJob = await server.prisma.cdnPurgeJob.findFirst({
        where: {
          id: request.params.purgeId,
          organizationId: request.params.organizationId,
        },
        include: {
          acknowledgements: {
            select: {
              id: true,
              regionId: true,
              nodeId: true,
              status: true,
              attemptCount: true,
              entriesRemoved: true,
              bytesRemoved: true,
              errorCode: true,
              lastAttemptAt: true,
              nextAttemptAt: true,
              acknowledgedAt: true,
            },
            orderBy: [{ regionId: "asc" }, { nodeId: "asc" }],
          },
        },
      });
      if (!purgeJob) {
        return sendApiError(reply, request.id, 404, "cdn_purge_not_found", "Purge job was not found");
      }
      if (
        purgeJob.expiresAt <= new Date() &&
        purgeJob.status !== "COMPLETE" &&
        purgeJob.status !== "EXPIRED"
      ) {
        const expiredJobId = purgeJob.id;
        await server.prisma.$transaction(async (transaction) => {
          await transaction.cdnPurgeNodeAck.updateMany({
            where: {
              purgeJobId: expiredJobId,
              status: { in: ["PENDING", "PROPAGATING", "PARTIAL", "FAILED"] },
            },
            data: {
              status: "EXPIRED",
              errorCode: "purge_delivery_expired",
              nextAttemptAt: null,
            },
          });
          await transaction.cdnPurgeJob.update({
            where: { id: expiredJobId },
            data: {
              status: "EXPIRED",
              errorCode: "purge_delivery_expired",
              completedAt: new Date(),
            },
          });
        });
        purgeJob = await server.prisma.cdnPurgeJob.findFirst({
          where: {
            id: request.params.purgeId,
            organizationId: request.params.organizationId,
          },
          include: {
            acknowledgements: {
              select: {
                id: true,
                regionId: true,
                nodeId: true,
                status: true,
                attemptCount: true,
                entriesRemoved: true,
                bytesRemoved: true,
                errorCode: true,
                lastAttemptAt: true,
                nextAttemptAt: true,
                acknowledgedAt: true,
              },
              orderBy: [{ regionId: "asc" }, { nodeId: "asc" }],
            },
          },
        });
        if (!purgeJob) {
          return sendApiError(reply, request.id, 404, "cdn_purge_not_found", "Purge job was not found");
        }
      }
      return reply.send({
        purgeJob: {
          ...purgeJob,
          acknowledgements: purgeJob.acknowledgements.map((acknowledgement) => ({
            ...acknowledgement,
            bytesRemoved: acknowledgement.bytesRemoved.toString(),
          })),
        },
      });
    },
  );

  app.get(
    "/organizations/:organizationId/edge/nodes/:nodeId/cdn-purge-deliveries",
    {
      schema: {
        params: organizationParams.extend({ nodeId: z.uuid() }),
        querystring: z.object({ limit: z.coerce.number().int().min(1).max(20).default(10) }).strict(),
        tags: ["CDN", "Edge network"],
      },
    },
    async (request, reply) => {
      const node = await authenticateEdgeNode(server, request, reply, request.params.nodeId);
      if (!node) return;
      if (node.organizationId !== request.params.organizationId) {
        return sendApiError(reply, request.id, 404, "edge_node_not_found", "Edge node was not found");
      }
      const now = new Date();
      const candidates = await server.prisma.cdnPurgeNodeAck.findMany({
        where: {
          nodeId: node.id,
          status: { in: ["PENDING", "FAILED", "PROPAGATING"] },
          attemptCount: { lt: 8 },
          OR: [{ nextAttemptAt: null }, { nextAttemptAt: { lte: now } }],
          AND: [{ OR: [{ leaseUntil: null }, { leaseUntil: { lte: now } }] }],
          purgeJob: {
            organizationId: request.params.organizationId,
            expiresAt: { gt: now },
            proxyApplicationId: { not: null },
            status: { not: "COMPLETE" },
          },
        },
        include: {
          purgeJob: {
            select: {
              id: true,
              organizationId: true,
              proxyApplicationId: true,
              scope: true,
              targetValue: true,
              targetHostname: true,
              createdAt: true,
              expiresAt: true,
            },
          },
        },
        orderBy: [{ createdAt: "asc" }, { id: "asc" }],
        take: request.query.limit,
      });
      const deliveries = [];
      for (const candidate of candidates) {
        const claimAt = new Date();
        const claimed = await server.prisma.$transaction(async (transaction) => {
          const result = await transaction.cdnPurgeNodeAck.updateMany({
            where: {
              id: candidate.id,
              nodeId: node.id,
              status: candidate.status,
              attemptCount: candidate.attemptCount,
              nextAttemptAt: candidate.nextAttemptAt,
              leaseUntil: candidate.leaseUntil,
              acknowledgedAt: candidate.acknowledgedAt,
            },
            data: {
              status: "PROPAGATING",
              attemptCount: { increment: 1 },
              lastAttemptAt: claimAt,
              nextAttemptAt: null,
              leaseUntil: new Date(claimAt.getTime() + 30_000),
              acknowledgedAt: null,
            },
          });
          if (result.count !== 1) return false;
          await transaction.cdnPurgeJob.updateMany({
            where: { id: candidate.purgeJob.id, status: { not: "COMPLETE" } },
            data: {
              status: "PROPAGATING",
              attemptCount: { increment: 1 },
              completedAt: null,
              errorCode: null,
            },
          });
          return true;
        });
        if (!claimed || !candidate.purgeJob.proxyApplicationId) continue;
        deliveries.push({
          id: candidate.id,
          purgeJobId: candidate.purgeJob.id,
          organizationId: candidate.purgeJob.organizationId,
          applicationId: candidate.purgeJob.proxyApplicationId,
          regionId: candidate.regionId,
          scope: candidate.purgeJob.scope,
          target: candidate.purgeJob.targetValue,
          hostname: candidate.purgeJob.targetHostname,
          createdAt: candidate.purgeJob.createdAt,
          expiresAt: candidate.purgeJob.expiresAt,
        });
      }
      return reply.send({ deliveries });
    },
  );

  app.post(
    "/organizations/:organizationId/edge/nodes/:nodeId/cdn-purge-deliveries/:purgeId/ack",
    {
      schema: {
        params: organizationParams.extend({ nodeId: z.uuid(), purgeId: z.uuid() }),
        body: z.object({
          status: z.enum(["COMPLETE", "FAILED"]),
          entriesRemoved: z.number().int().nonnegative().max(1_000_000),
          bytesRemoved: z.number().int().nonnegative().max(9_007_199_254_740_991),
          errorCode: z.string().trim().min(1).max(80).nullable(),
        }).strict(),
        tags: ["CDN", "Edge network"],
      },
    },
    async (request, reply) => {
      const node = await authenticateEdgeNode(server, request, reply, request.params.nodeId);
      if (!node) return;
      if (node.organizationId !== request.params.organizationId) {
        return sendApiError(reply, request.id, 404, "edge_node_not_found", "Edge node was not found");
      }
      const now = new Date();
      const result = await server.prisma.$transaction(async (transaction) => {
        const acknowledgement = await transaction.cdnPurgeNodeAck.findFirst({
          where: {
            purgeJobId: request.params.purgeId,
            nodeId: node.id,
            regionId: node.regionId,
            purgeJob: {
              organizationId: request.params.organizationId,
              expiresAt: { gt: now },
            },
          },
          include: { purgeJob: { select: { id: true } } },
        });
        if (!acknowledgement) return { kind: "not_found" as const };
        if (acknowledgement.acknowledgedAt) {
          return { kind: "duplicate" as const, acknowledgement };
        }
        if (acknowledgement.status !== "PROPAGATING") {
          return { kind: "not_claimed" as const };
        }
        const nextAttemptAt = request.body.status === "FAILED"
          ? new Date(now.getTime() + Math.min(60_000, 1_000 * (2 ** acknowledgement.attemptCount)))
          : null;
        const updatedAck = await transaction.cdnPurgeNodeAck.updateMany({
          where: {
            id: acknowledgement.id,
            status: "PROPAGATING",
            acknowledgedAt: null,
          },
          data: {
            status: request.body.status,
            entriesRemoved: request.body.entriesRemoved,
            bytesRemoved: BigInt(request.body.bytesRemoved),
            errorCode: request.body.status === "FAILED"
              ? request.body.errorCode ?? "cache_purge_failed"
              : null,
            acknowledgedAt: now,
            nextAttemptAt,
            leaseUntil: null,
          },
        });
        if (updatedAck.count !== 1) {
          return { kind: "duplicate" as const };
        }
        const acknowledgements = await transaction.cdnPurgeNodeAck.findMany({
          where: { purgeJobId: request.params.purgeId },
          select: { status: true, acknowledgedAt: true },
        });
        const status = resolveCdnPurgeStatus(acknowledgements);
        await transaction.cdnPurgeJob.update({
          where: { id: request.params.purgeId },
          data: {
            status,
            errorCode: status === "FAILED" ? "purge_node_failures" : null,
            ...(status === "COMPLETE" || status === "FAILED"
              ? { completedAt: now }
              : { completedAt: null }),
          },
        });
        await recordAudit(transaction, {
          organizationId: request.params.organizationId,
          action: "cdn.node_purge_acknowledged",
          resourceType: "cdn_purge_job",
          resourceId: request.params.purgeId,
          requestId: request.id,
          metadata: {
            nodeId: node.id,
            status: request.body.status,
            attemptCount: acknowledgement.attemptCount,
            entriesRemoved: request.body.entriesRemoved,
          },
        });
        return { kind: "acknowledged" as const };
      });
      if (result.kind === "not_found") {
        return sendApiError(reply, request.id, 404, "cdn_purge_delivery_not_found", "Purge delivery was not found or expired");
      }
      if (result.kind === "not_claimed") {
        return sendApiError(reply, request.id, 409, "cdn_purge_delivery_not_claimed", "Purge delivery is not currently claimed by this node");
      }
      return reply.send({ status: "acknowledged", duplicate: result.kind === "duplicate" });
    },
  );

  app.post(
    "/organizations/:organizationId/cdn/images/transform",
    {
      preHandler: requireSession,
      bodyLimit: CDN_IMAGE_INPUT_LIMIT_BYTES + 1024 * 1024,
      schema: { params: organizationParams, body: imageSchema, tags: ["CDN"] },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      let source: Buffer;
      try {
        source = Buffer.from(request.body.sourceBase64, "base64");
      } catch {
        return sendApiError(reply, request.id, 400, "image_base64_invalid", "Image source is invalid");
      }
      if (source.byteLength > CDN_IMAGE_INPUT_LIMIT_BYTES) {
        return sendApiError(reply, request.id, 413, "image_input_too_large", "Image input exceeds the configured limit");
      }
      try {
        const transformed = await transformCdnImage({
          source,
          width: request.body.width,
          ...(request.body.height !== undefined ? { height: request.body.height } : {}),
          format: request.body.format,
          quality: request.body.quality,
        });
        const sourceHash = createHash("sha256").update(source).digest("hex");
        const cacheKey = imageTransformCacheKey(
          request.params.organizationId,
          "cdn-image-transform",
          sourceHash,
          {
            width: request.body.width,
            ...(request.body.height !== undefined ? { height: request.body.height } : {}),
            format: request.body.format,
            quality: request.body.quality,
          },
        );
        const contentType = request.body.format === "jpeg"
          ? "image/jpeg"
          : `image/${request.body.format}`;
        return reply
          .header("Content-Type", contentType)
          .header("Cache-Control", "private, max-age=3600")
          .header("X-NOVAEDGE-Transform-Key", cacheKey)
          .send(Buffer.from(transformed));
      } catch (error) {
        const code = error instanceof Error ? error.message : "image_processing_failed";
        if (/^image_(?:input|width|height|dimensions|quality)/u.test(code)) {
          return sendApiError(reply, request.id, 400, code, "Image transformation input is invalid");
        }
        return sendApiError(reply, request.id, 422, "image_processing_failed", "Image could not be safely decoded");
      }
    },
  );

  app.post(
    "/organizations/:organizationId/cdn/compression/test",
    {
      preHandler: requireSession,
      schema: { params: organizationParams, body: compressionSchema, tags: ["CDN"] },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
      );
      if (!member) return;
      const result = await compressCdnResponse({
        body: Buffer.from(request.body.text, "utf8"),
        contentType: request.body.contentType,
        acceptEncoding: request.body.acceptEncoding,
        alreadyEncoded: request.body.alreadyEncoded,
        isRangeResponse: request.body.isRangeResponse,
        thresholdBytes: 1024,
      });
      return reply
        .header("Vary", result.vary)
        .send({
          encoding: result.encoding,
          changed: result.changed,
          bodyLength: result.body.byteLength,
        });
  });
}
