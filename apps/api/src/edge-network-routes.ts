import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { requireSession } from "./auth.js";
import { elevatedOrganizationRoles, requireOrganizationMember } from "./authorization.js";
import { recordAudit, sendApiError } from "./common.js";
import { Prisma } from "./generated/prisma/client.js";
import {
  createEdgeCredential,
  edgeRoutingAuditMetadata,
  hashEdgeNodeToken,
  parseEdgeCredentialHeader,
  selectWeightedEdgeNode,
  type EdgeNodeCandidate,
} from "./edge-network.js";

const organizationParams = z.object({ organizationId: z.uuid() });
const regionParams = organizationParams.extend({ regionId: z.uuid() });
const nodeParams = organizationParams.extend({ nodeId: z.uuid() });

const regionSchema = z.object({
  code: z.string().trim().regex(/^[A-Z0-9-]{2,32}$/),
  displayName: z.string().trim().min(1).max(100),
  locationDescription: z.string().trim().min(1).max(200),
  priority: z.number().int().min(1).max(10_000).default(100),
  weight: z.number().int().min(1).max(10_000).default(100),
  status: z.enum(["ACTIVE", "DEGRADED", "OFFLINE", "MAINTENANCE"]).default("ACTIVE"),
  capacityMetadataJson: z.record(z.string(), z.unknown()).optional(),
}).strict();

const registerNodeSchema = z.object({
  name: z.string().trim().min(2).max(100),
  softwareVersion: z.string().trim().min(1).max(64),
  compatibilityVersion: z.number().int().min(1).max(1000).default(1),
  publicKeyFingerprint: z.string().trim().regex(/^[a-f0-9]{64}$/).optional(),
}).strict();

const heartbeatSchema = z.object({
  softwareVersion: z.string().trim().min(1).max(64),
  configurationVersion: z.number().int().positive().max(2_147_483_647).optional(),
  configurationHash: z.string().regex(/^[a-f0-9]{64}$/).optional(),
  requestCount: z.number().int().nonnegative().max(9_007_199_254_740_991).default(0),
  errorCount: z.number().int().nonnegative().max(9_007_199_254_740_991).default(0),
}).strict();

const routingSchema = z.object({
  seed: z.string().trim().min(8).max(128),
  heartbeatTimeoutMs: z.number().int().min(5_000).max(86_400_000).default(60_000),
}).strict();

export async function authenticateEdgeNode(
  server: FastifyInstance,
  request: Parameters<typeof requireSession>[0],
  reply: Parameters<typeof requireSession>[1],
  nodeId: string,
) {
  const credential = parseEdgeCredentialHeader(request.headers.authorization);
  if (!credential || credential.nodeId !== nodeId) {
    sendApiError(reply, request.id, 401, "edge_node_authentication_required", "Valid edge node credentials are required");
    return null;
  }
  const now = new Date();
  const node = await server.prisma.edgeNode.findFirst({
    where: {
      id: credential.nodeId,
      credentialRevokedAt: null,
      credentialExpiresAt: { gt: now },
      status: { notIn: ["DECOMMISSIONED", "QUARANTINED"] },
    },
    select: {
      id: true,
      organizationId: true,
      regionId: true,
      status: true,
      credentialExpiresAt: true,
      credentialRevokedAt: true,
    },
  });
  if (!node) {
    sendApiError(reply, request.id, 401, "edge_node_invalid", "Edge node credential is invalid or revoked");
    return null;
  }
  const stored = await server.prisma.edgeNodeCredential.findFirst({
    where: {
      nodeId: node.id,
      revokedAt: null,
      expiresAt: { gt: now },
      tokenHash: hashEdgeNodeToken(credential.token),
    },
    select: { id: true },
  });
  if (!stored) {
    sendApiError(reply, request.id, 401, "edge_node_invalid", "Edge node credential is invalid or revoked");
    return null;
  }
  return node;
}

export async function registerEdgeNetworkRoutes(server: FastifyInstance): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.post(
    "/organizations/:organizationId/edge/regions",
    {
      preHandler: requireSession,
      schema: { params: organizationParams, body: regionSchema, tags: ["Edge network"] },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const region = await server.prisma.$transaction(async (transaction) => {
        const created = await transaction.edgeRegion.create({
          data: {
            organizationId: request.params.organizationId,
            code: request.body.code,
            displayName: request.body.displayName,
            locationDescription: request.body.locationDescription,
            status: request.body.status,
            priority: request.body.priority,
            weight: request.body.weight,
            ...(request.body.capacityMetadataJson
              ? { capacityMetadataJson: request.body.capacityMetadataJson as Prisma.InputJsonObject }
              : {}),
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.organizationId,
          action: "edge.region_registered",
          resourceType: "edge_region",
          resourceId: created.id,
          requestId: request.id,
          metadata: { code: created.code, status: created.status },
        });
        return created;
      });
      return reply.code(201).send({ region });
    },
  );

  app.get(
    "/organizations/:organizationId/edge/regions",
    {
      preHandler: requireSession,
      schema: { params: organizationParams, tags: ["Edge network"] },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
      );
      if (!member) return;
      const regions = await server.prisma.edgeRegion.findMany({
        where: { organizationId: request.params.organizationId },
        orderBy: [{ priority: "asc" }, { code: "asc" }],
        include: {
          nodes: {
            select: {
              id: true,
              name: true,
              status: true,
              softwareVersion: true,
              lastHeartbeatAt: true,
              configurationVersion: true,
              configurationHash: true,
            },
          },
        },
      });
      return reply.send({ regions });
    },
  );

  app.post(
    "/organizations/:organizationId/edge/regions/:regionId/nodes",
    {
      preHandler: requireSession,
      schema: { params: regionParams, body: registerNodeSchema, tags: ["Edge network"] },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const region = await server.prisma.edgeRegion.findFirst({
        where: { id: request.params.regionId, organizationId: request.params.organizationId },
      });
      if (!region) return sendApiError(reply, request.id, 404, "edge_region_not_found", "Edge region was not found");

      const now = new Date();
      const expiresAt = new Date(now.getTime() + 90 * 86_400_000);
      const result = await server.prisma.$transaction(async (transaction) => {
        const node = await transaction.edgeNode.create({
          data: {
            organizationId: request.params.organizationId,
            regionId: region.id,
            name: request.body.name,
            softwareVersion: request.body.softwareVersion,
            compatibilityVersion: request.body.compatibilityVersion,
            publicKeyFingerprint: request.body.publicKeyFingerprint ?? null,
            status: "REGISTERED",
            credentialExpiresAt: expiresAt,
          },
        });
        const issued = createEdgeCredential(node.id);
        await transaction.edgeNodeCredential.create({
          data: {
            nodeId: node.id,
            tokenHash: issued.tokenHash,
            expiresAt,
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.organizationId,
          action: "edge.node_registered",
          resourceType: "edge_node",
          resourceId: node.id,
          requestId: request.id,
          metadata: { regionId: region.id, softwareVersion: node.softwareVersion },
        });
        return { node, credential: issued.credential };
      });
      return reply.code(201).send({
        node: result.node,
        credential: result.credential,
        credentialNotice: "Store this credential once; it cannot be retrieved again.",
      });
    },
  );

  app.post(
    "/organizations/:organizationId/edge/nodes/:nodeId/heartbeat",
    {
      schema: { params: nodeParams, body: heartbeatSchema, tags: ["Edge network"] },
    },
    async (request, reply) => {
      const node = await authenticateEdgeNode(
        server,
        request,
        reply,
        request.params.nodeId,
      );
      if (!node) return;
      if (node.organizationId !== request.params.organizationId) {
        return sendApiError(reply, request.id, 404, "edge_node_not_found", "Edge node was not found");
      }
      const now = new Date();
      await server.prisma.$transaction(async (transaction) => {
        await transaction.edgeNodeHeartbeat.create({
          data: {
            nodeId: node.id,
            softwareVersion: request.body.softwareVersion,
            configurationVersion: request.body.configurationVersion ?? null,
            configurationHash: request.body.configurationHash ?? null,
            requestCount: request.body.requestCount,
            errorCount: request.body.errorCount,
            receivedAt: now,
          },
        });
        await transaction.edgeNode.update({
          where: { id: node.id },
          data: {
            status: node.status === "DRAINING" || node.status === "QUARANTINED"
              ? node.status
              : "HEALTHY",
            softwareVersion: request.body.softwareVersion,
            lastHeartbeatAt: now,
            configurationVersion: request.body.configurationVersion ?? null,
            configurationHash: request.body.configurationHash ?? null,
          },
        });
      });
      return reply.send({ status: "heartbeat_recorded" });
    },
  );

  app.post(
    "/organizations/:organizationId/edge/nodes/:nodeId/drain",
    {
      preHandler: requireSession,
      schema: { params: nodeParams, tags: ["Edge network"] },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const node = await server.prisma.edgeNode.findFirst({
        where: { id: request.params.nodeId, organizationId: request.params.organizationId },
      });
      if (!node) return sendApiError(reply, request.id, 404, "edge_node_not_found", "Edge node was not found");
      const now = new Date();
      const updated = await server.prisma.$transaction(async (transaction) => {
        const next = await transaction.edgeNode.update({
          where: { id: node.id },
          data: { status: "DRAINING", drainRequestedAt: now },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.organizationId,
          action: "edge.node_draining",
          resourceType: "edge_node",
          resourceId: node.id,
          requestId: request.id,
        });
        return next;
      });
      return reply.send({ node: updated });
    },
  );

  app.post(
    "/organizations/:organizationId/edge/nodes/:nodeId/decommission",
    {
      preHandler: requireSession,
      schema: { params: nodeParams, tags: ["Edge network"] },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const node = await server.prisma.edgeNode.findFirst({
        where: { id: request.params.nodeId, organizationId: request.params.organizationId },
      });
      if (!node) return sendApiError(reply, request.id, 404, "edge_node_not_found", "Edge node was not found");
      const now = new Date();
      const updated = await server.prisma.$transaction(async (transaction) => {
        const next = await transaction.edgeNode.update({
          where: { id: node.id },
          data: {
            status: "DECOMMISSIONED",
            credentialRevokedAt: now,
            decommissionedAt: now,
          },
        });
        await transaction.edgeNodeCredential.updateMany({
          where: { nodeId: node.id, revokedAt: null },
          data: { revokedAt: now },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.organizationId,
          action: "edge.node_decommissioned",
          resourceType: "edge_node",
          resourceId: node.id,
          requestId: request.id,
        });
        return next;
      });
      return reply.send({ node: updated });
    },
  );

  app.post(
    "/organizations/:organizationId/edge/nodes/:nodeId/rotate",
    {
      preHandler: requireSession,
      schema: { params: nodeParams, tags: ["Edge network"] },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const node = await server.prisma.edgeNode.findFirst({
        where: { id: request.params.nodeId, organizationId: request.params.organizationId },
      });
      if (!node) return sendApiError(reply, request.id, 404, "edge_node_not_found", "Edge node was not found");
      const now = new Date();
      const expiresAt = new Date(now.getTime() + 90 * 86_400_000);
      const issued = createEdgeCredential(node.id);
      await server.prisma.$transaction(async (transaction) => {
        // Rotation revokes every other active credential: a rotation
        // performed after suspected compromise must kill the old token
        // immediately, not leave it valid alongside the new one.
        await transaction.edgeNodeCredential.updateMany({
          where: { nodeId: node.id, revokedAt: null, tokenHash: { not: issued.tokenHash } },
          data: { revokedAt: now },
        });
        await transaction.edgeNodeCredential.create({
          data: { nodeId: node.id, tokenHash: issued.tokenHash, expiresAt },
        });
        await transaction.edgeNode.update({
          where: { id: node.id },
          data: { credentialExpiresAt: expiresAt, credentialRevokedAt: null },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.organizationId,
          action: "edge.node_credential_rotated",
          resourceType: "edge_node",
          resourceId: node.id,
          requestId: request.id,
        });
      });
      return reply.send({ credential: issued.credential, expiresAt });
    },
  );

  app.post(
    "/organizations/:organizationId/edge/nodes/:nodeId/revoke",
    {
      preHandler: requireSession,
      schema: { params: nodeParams, tags: ["Edge network"] },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const node = await server.prisma.edgeNode.findFirst({
        where: { id: request.params.nodeId, organizationId: request.params.organizationId },
      });
      if (!node) return sendApiError(reply, request.id, 404, "edge_node_not_found", "Edge node was not found");
      const now = new Date();
      await server.prisma.$transaction(async (transaction) => {
        await transaction.edgeNode.update({
          where: { id: node.id },
          data: { credentialRevokedAt: now, status: "QUARANTINED" },
        });
        await transaction.edgeNodeCredential.updateMany({
          where: { nodeId: node.id, revokedAt: null },
          data: { revokedAt: now },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.organizationId,
          action: "edge.node_credentials_revoked",
          resourceType: "edge_node",
          resourceId: node.id,
          requestId: request.id,
        });
      });
      return reply.send({ status: "quarantined" });
    },
  );

  app.post(
    "/organizations/:organizationId/edge/routing/decide",
    {
      preHandler: requireSession,
      schema: { params: organizationParams, body: routingSchema, tags: ["Edge network"] },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const nodes = await server.prisma.edgeNode.findMany({
        where: { organizationId: request.params.organizationId },
        include: { region: { select: { id: true, code: true, priority: true, weight: true } } },
      });
      const candidates: EdgeNodeCandidate[] = nodes.map((node) => ({
        id: node.id,
        status: node.status,
        regionId: node.regionId,
        regionCode: node.region.code,
        priority: node.region.priority,
        weight: node.region.weight,
        lastHeartbeatAt: node.lastHeartbeatAt,
        drainRequestedAt: node.drainRequestedAt,
        decommissionedAt: node.decommissionedAt,
      }));
      const decision = selectWeightedEdgeNode(
        candidates,
        new Date(),
        request.body.heartbeatTimeoutMs,
        request.body.seed,
      );
      await server.prisma.$transaction(async (transaction) => {
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.organizationId,
          action: "edge.routing_decision",
          resourceType: "edge_routing",
          resourceId: decision.selectedNodeId ?? "none",
          requestId: request.id,
          metadata: edgeRoutingAuditMetadata(decision),
        });
      });
      return reply.send({ decision });
    },
  );

  app.post(
    "/organizations/:organizationId/edge/nodes/:nodeId/config/ack",
    {
      schema: { params: nodeParams, tags: ["Edge network"], body: z.object({
        configurationVersion: z.number().int().positive(),
        configurationHash: z.string().regex(/^[a-f0-9]{64}$/),
      }).strict() },
    },
    async (request, reply) => {
      const node = await authenticateEdgeNode(
        server,
        request,
        reply,
        request.params.nodeId,
      );
      if (!node) return;
      if (node.organizationId !== request.params.organizationId) {
        return sendApiError(reply, request.id, 404, "edge_node_not_found", "Edge node was not found");
      }
      const sync = await server.prisma.edgeNodeConfigSync.findUnique({
        where: {
          nodeId_configurationVersion: {
            nodeId: node.id,
            configurationVersion: request.body.configurationVersion,
          },
        },
      });
      if (!sync || sync.configurationHash !== request.body.configurationHash) {
        return sendApiError(reply, request.id, 409, "edge_config_verification_failed", "Configuration version/hash is unverified");
      }
      await server.prisma.$transaction(async (transaction) => {
        await transaction.edgeNodeConfigSync.update({
          where: { id: sync.id },
          data: {
            status: "SYNCHRONIZED",
            attemptCount: { increment: 1 },
            lastSuccessAt: new Date(),
          },
        });
        await transaction.edgeNode.update({
          where: { id: node.id },
          data: {
            lastSyncedAt: new Date(),
            configurationVersion: request.body.configurationVersion,
            configurationHash: request.body.configurationHash,
          },
        });
      });
      return reply.send({ status: "synchronized" });
    },
  );

  app.post(
    "/organizations/:organizationId/edge/nodes/:nodeId/purge/ack",
    {
      schema: { params: nodeParams, tags: ["Edge network"], body: z.object({
        purgeId: z.uuid(),
        entriesRemoved: z.number().int().nonnegative().max(1_000_000),
        bytesRemoved: z.number().int().nonnegative().max(9_007_199_254_740_991),
        errorCode: z.string().trim().min(1).max(80).nullable().optional(),
      }).strict() },
    },
    async (request, reply) => {
      const node = await authenticateEdgeNode(
        server,
        request,
        reply,
        request.params.nodeId,
      );
      if (!node) return;
      if (node.organizationId !== request.params.organizationId) {
        return sendApiError(reply, request.id, 403, "edge_node_organization_mismatch", "Edge node does not belong to this organization");
      }
      const purge = await server.prisma.edgePurgeEvent.findFirst({
        where: { id: request.body.purgeId, organizationId: request.params.organizationId, regionId: node.regionId },
      });
      if (!purge) return sendApiError(reply, request.id, 404, "edge_purge_not_found", "Purge event was not found for this region");
      await server.prisma.edgePurgeAcknowledgement.upsert({
        where: { purgeId_nodeId: { purgeId: purge.id, nodeId: node.id } },
        create: {
          purgeId: purge.id,
          nodeId: node.id,
          entriesRemoved: request.body.entriesRemoved,
          bytesRemoved: request.body.bytesRemoved,
          errorCode: request.body.errorCode ?? null,
        },
        update: {
          entriesRemoved: request.body.entriesRemoved,
          bytesRemoved: request.body.bytesRemoved,
          errorCode: request.body.errorCode ?? null,
        },
      });
      return reply.send({ status: "acknowledged" });
    },
  );
}
