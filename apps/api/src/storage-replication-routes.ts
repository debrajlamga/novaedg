import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { requireSession } from "./auth.js";
import { createRateLimit, recordAudit, sendApiError } from "./common.js";
import { requireSupportAgent } from "./support-routes.js";
import { SupportAgentRole } from "./generated/prisma/client.js";
import {
  executeReplicationTask,
  refreshStorageNodeHealth,
  runDueReplicationTasks,
  type ReplicationNodeConfig,
} from "./storage-replication.js";
import {
  auditNodeReplicas,
  cancelRecoveryTask,
  choosePlacementNode,
  enqueueRecoveryTask,
  executeRecoveryTask,
  planRebalance,
  refreshNodeCapacity,
  runDueRecoveryTasks,
} from "./storage-reliability.js";

/**
 * Phase 6 Step 6 — staff-only replication administration APIs.
 *
 * Node credentials are referenced (`credentialRef`), never accepted or
 * returned by these APIs. Endpoints are not exposed to customers.
 */

function replicationConfig(server: FastifyInstance): ReplicationNodeConfig | null {
  const sourceNodeId = server.appConfig.storageReplicationSourceNodeId;
  if (!sourceNodeId) return null;
  const credentials = server.appConfig.storageReplicationCredentials;
  return {
    sourceNodeId,
    requestTimeoutMs: server.appConfig.storageReplicationTimeoutMs,
    resolveCredential: (ref) => (ref ? credentials[ref] ?? null : null),
  };
}

const nodeBodySchema = z.object({
  id: z.uuid(),
  name: z.string().trim().min(1).max(120),
  endpoint: z.string().trim().min(1).max(512),
  credentialRef: z.string().trim().min(1).max(128).nullable().optional(),
  enabled: z.boolean().default(true),
}).strict();

function serializeNode(node: {
  id: string;
  name: string;
  endpoint: string;
  status: string;
  enabled: boolean;
  credentialRef: string | null;
  lastSeenAt: Date | null;
  lastHealthyAt: Date | null;
  consecutiveFailures: number;
  capacityBytes?: bigint | null;
  usedBytes?: bigint | null;
  objectCount?: bigint | null;
  capacityObservedAt?: Date | null;
  createdAt: Date;
  updatedAt: Date;
}) {
  return {
    id: node.id,
    name: node.name,
    endpoint: node.endpoint,
    status: node.status,
    enabled: node.enabled,
    credentialRef: node.credentialRef,
    lastSeenAt: node.lastSeenAt?.toISOString() ?? null,
    lastHealthyAt: node.lastHealthyAt?.toISOString() ?? null,
    consecutiveFailures: node.consecutiveFailures,
    capacityBytes: node.capacityBytes?.toString() ?? null,
    usedBytes: node.usedBytes?.toString() ?? null,
    objectCount: node.objectCount?.toString() ?? null,
    capacityObservedAt: node.capacityObservedAt?.toISOString() ?? null,
    createdAt: node.createdAt.toISOString(),
    updatedAt: node.updatedAt.toISOString(),
  };
}

export async function registerStorageReplicationRoutes(server: FastifyInstance): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();
  const readPreHandler = [requireSession, createRateLimit(60, 60_000)];
  const writePreHandler = [requireSession, createRateLimit(20, 60_000)];

  app.get(
    "/platform/storage-replication/nodes",
    {
      preHandler: readPreHandler,
      schema: { tags: ["Platform"], summary: "Registered storage nodes (staff ADMIN)" },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const nodes = await server.prisma.storageNode.findMany({
        orderBy: { createdAt: "asc" },
        take: 100,
      });
      return reply.send({ nodes: nodes.map(serializeNode) });
    },
  );

  app.post(
    "/platform/storage-replication/nodes",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Register a storage node (staff ADMIN, audited)",
        body: nodeBodySchema,
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      let endpoint: URL;
      try {
        endpoint = new URL(request.body.endpoint);
      } catch {
        return sendApiError(reply, request.id, 400, "invalid_endpoint", "Storage node endpoint is invalid");
      }
      if (!["http:", "https:"].includes(endpoint.protocol)) {
        return sendApiError(reply, request.id, 400, "invalid_endpoint", "Storage node endpoint must be http(s)");
      }
      const node = await server.prisma.storageNode.upsert({
        where: { id: request.body.id },
        create: {
          id: request.body.id,
          name: request.body.name,
          endpoint: request.body.endpoint,
          status: "UNKNOWN",
          enabled: request.body.enabled,
          credentialRef: request.body.credentialRef ?? null,
        },
        update: {
          name: request.body.name,
          endpoint: request.body.endpoint,
          enabled: request.body.enabled,
          credentialRef: request.body.credentialRef ?? null,
        },
      });
      await recordAudit(server.prisma, {
        actorId: agent.userId,
        organizationId: null,
        action: "storage_replication.node_registered",
        resourceType: "StorageNode",
        resourceId: node.id,
        requestId: request.id,
        metadata: { name: node.name, enabled: node.enabled },
      });
      return reply.code(201).send({ node: serializeNode(node) });
    },
  );

  app.get(
    "/platform/storage-replication/tasks",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Replication task history (staff ADMIN)",
        querystring: z.object({
          status: z.enum(["PENDING", "IN_PROGRESS", "ACKNOWLEDGED", "VERIFIED", "FAILED", "DEAD_LETTER"]).optional(),
          limit: z.coerce.number().int().min(1).max(200).default(100),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const tasks = await server.prisma.storageReplicationTask.findMany({
        where: request.query.status ? { status: request.query.status } : {},
        orderBy: { createdAt: "desc" },
        take: request.query.limit,
        select: {
          id: true, organizationId: true, bucketId: true, objectId: true,
          nativeObjectId: true, operation: true, generation: true,
          targetNodeId: true, requestId: true, status: true, attemptCount: true,
          nextAttemptAt: true, lastErrorCode: true, acknowledgedAt: true,
          verifiedAt: true, createdAt: true, updatedAt: true,
        },
      });
      return reply.send({
        tasks: tasks.map((t) => ({
          ...t,
          nextAttemptAt: t.nextAttemptAt?.toISOString() ?? null,
          acknowledgedAt: t.acknowledgedAt?.toISOString() ?? null,
          verifiedAt: t.verifiedAt?.toISOString() ?? null,
          createdAt: t.createdAt.toISOString(),
          updatedAt: t.updatedAt.toISOString(),
        })),
      });
    },
  );

  app.post(
    "/platform/storage-replication/nodes/health",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Probe all registered storage nodes now (staff ADMIN, audited)",
        body: z.object({}).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const config = replicationConfig(server);
      if (!config) {
        return sendApiError(reply, request.id, 503, "replication_not_configured", "Storage replication is not configured on this process");
      }
      const result = await refreshStorageNodeHealth(server.prisma, config);
      await recordAudit(server.prisma, {
        actorId: agent.userId,
        organizationId: null,
        action: "storage_replication.node_health_checked",
        resourceType: "StorageNode",
        resourceId: null,
        requestId: request.id,
        metadata: { ...result },
      });
      return reply.send({ health: result });
    },
  );

  app.post(
    "/platform/storage-replication/run",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Execute due replication tasks now (staff ADMIN, audited)",
        body: z.object({
          taskId: z.uuid().optional(),
          limit: z.number().int().min(1).max(100).default(20),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const config = replicationConfig(server);
      if (!config || !server.customerStorage) {
        return sendApiError(reply, request.id, 503, "replication_not_configured", "Storage replication is not configured on this process");
      }
      const result = request.body.taskId
        ? await executeReplicationTask(server.prisma, server.customerStorage, config, request.body.taskId)
        : await runDueReplicationTasks(server.prisma, server.customerStorage, config, { limit: request.body.limit });
      await recordAudit(server.prisma, {
        actorId: agent.userId,
        organizationId: null,
        action: "storage_replication.run_executed",
        resourceType: "StorageReplicationTask",
        resourceId: request.body.taskId ?? null,
        requestId: request.id,
        metadata: JSON.parse(JSON.stringify(result)) as Record<string, string | number | boolean | null>,
      });
      return reply.send({ replication: result });
    },
  );

  // ------------------------------------------------------------------
  // Phase 6 Step 7: reliability, recovery & rebalancing administration.
  // ------------------------------------------------------------------

  app.get(
    "/platform/storage-replication/nodes/:nodeId/health-events",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Node health transition history (staff ADMIN)",
        params: z.object({ nodeId: z.uuid() }).strict(),
        querystring: z.object({
          limit: z.coerce.number().int().min(1).max(200).default(50),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const events = await server.prisma.storageNodeHealthEvent.findMany({
        where: { nodeId: request.params.nodeId },
        orderBy: { createdAt: "desc" },
        take: request.query.limit,
      });
      return reply.send({
        events: events.map((e) => ({
          id: e.id,
          nodeId: e.nodeId,
          previousStatus: e.previousStatus,
          newStatus: e.newStatus,
          consecutiveFailures: e.consecutiveFailures,
          probeStatus: e.probeStatus,
          createdAt: e.createdAt.toISOString(),
        })),
      });
    },
  );

  app.post(
    "/platform/storage-replication/nodes/:nodeId/capacity",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Refresh node capacity from /v1/metrics (staff ADMIN, audited)",
        params: z.object({ nodeId: z.uuid() }).strict(),
        body: z.object({
          organizationId: z.uuid(),
          applicationId: z.uuid(),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const config = replicationConfig(server);
      if (!config) {
        return sendApiError(reply, request.id, 503, "replication_not_configured", "Storage replication is not configured on this process");
      }
      const node = await server.prisma.storageNode.findUnique({
        where: { id: request.params.nodeId },
        select: { id: true, endpoint: true, credentialRef: true },
      });
      if (!node) {
        return sendApiError(reply, request.id, 404, "storage_node_not_found", "Storage node was not found");
      }
      const capacity = await refreshNodeCapacity(
        server.prisma,
        config,
        node,
        request.body.organizationId,
        request.body.applicationId,
      );
      await recordAudit(server.prisma, {
        actorId: agent.userId,
        organizationId: null,
        action: "storage_replication.node_capacity_refreshed",
        resourceType: "StorageNode",
        resourceId: node.id,
        requestId: request.id,
        metadata: {
          capacityBytes: capacity.capacityBytes?.toString() ?? null,
          usedBytes: capacity.usedBytes?.toString() ?? null,
        },
      });
      return reply.send({
        capacity: {
          nodeId: capacity.nodeId,
          capacityBytes: capacity.capacityBytes?.toString() ?? null,
          usedBytes: capacity.usedBytes?.toString() ?? null,
          objectCount: capacity.objectCount?.toString() ?? null,
          utilizationPercent: capacity.utilizationPercent,
        },
      });
    },
  );

  app.get(
    "/platform/storage-replication/recovery-tasks",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Recovery/rebalance task history (staff ADMIN)",
        querystring: z.object({
          status: z.enum(["PENDING", "IN_PROGRESS", "VERIFIED", "FAILED", "DEAD_LETTER", "CANCELLED"]).optional(),
          limit: z.coerce.number().int().min(1).max(200).default(100),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const tasks = await server.prisma.storageRecoveryTask.findMany({
        where: request.query.status ? { status: request.query.status } : {},
        orderBy: { createdAt: "desc" },
        take: request.query.limit,
        select: {
          id: true, organizationId: true, bucketId: true, objectId: true,
          nativeObjectId: true, generation: true, targetNodeId: true,
          kind: true, reason: true, requestId: true, status: true,
          attemptCount: true, nextAttemptAt: true, lastErrorCode: true,
          verifiedAt: true, createdAt: true, updatedAt: true,
        },
      });
      return reply.send({
        tasks: tasks.map((t) => ({
          ...t,
          nextAttemptAt: t.nextAttemptAt?.toISOString() ?? null,
          verifiedAt: t.verifiedAt?.toISOString() ?? null,
          createdAt: t.createdAt.toISOString(),
          updatedAt: t.updatedAt.toISOString(),
        })),
      });
    },
  );

  app.post(
    "/platform/storage-replication/recovery-tasks",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Enqueue a replica recovery task (staff ADMIN, audited)",
        body: z.object({
          objectId: z.uuid(),
          targetNodeId: z.uuid(),
          kind: z.enum(["RESYNC", "REBALANCE"]).default("RESYNC"),
          reason: z.string().trim().min(1).max(32).default("manual"),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const object = await server.prisma.storageObject.findUnique({
        where: { id: request.body.objectId },
        select: {
          id: true, organizationId: true, bucketId: true, nativeObjectId: true,
          generation: true, fencingToken: true, sha256: true, sizeBytes: true, deletedAt: true,
        },
      });
      if (!object || object.deletedAt) {
        return sendApiError(reply, request.id, 404, "object_not_found", "Object was not found");
      }
      const enqueued = await enqueueRecoveryTask(server.prisma, {
        authoritative: {
          organizationId: object.organizationId,
          bucketId: object.bucketId,
          objectId: object.id,
          nativeObjectId: object.nativeObjectId,
          generation: object.generation,
          fencingToken: object.fencingToken,
          bodySha256: object.sha256,
          bodyLength: object.sizeBytes,
        },
        targetNodeId: request.body.targetNodeId,
        kind: request.body.kind,
        reason: request.body.reason,
      });
      await recordAudit(server.prisma, {
        actorId: agent.userId,
        organizationId: object.organizationId,
        action: "storage_replication.recovery_enqueued",
        resourceType: "StorageRecoveryTask",
        resourceId: enqueued.taskId,
        requestId: request.id,
        metadata: { kind: request.body.kind, created: enqueued.created },
      });
      return reply.code(201).send({ taskId: enqueued.taskId, created: enqueued.created });
    },
  );

  app.post(
    "/platform/storage-replication/recovery-tasks/:taskId/cancel",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Cancel a pending recovery task (staff ADMIN, audited)",
        params: z.object({ taskId: z.uuid() }).strict(),
        body: z.object({}).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const cancelled = await cancelRecoveryTask(server.prisma, request.params.taskId);
      await recordAudit(server.prisma, {
        actorId: agent.userId,
        organizationId: null,
        action: "storage_replication.recovery_cancelled",
        resourceType: "StorageRecoveryTask",
        resourceId: request.params.taskId,
        requestId: request.id,
        metadata: { cancelled },
      });
      return reply.send({ cancelled });
    },
  );

  app.post(
    "/platform/storage-replication/recovery/run",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Execute due recovery tasks now (staff ADMIN, audited)",
        body: z.object({
          taskId: z.uuid().optional(),
          limit: z.number().int().min(1).max(100).default(20),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const config = replicationConfig(server);
      if (!config || !server.customerStorage) {
        return sendApiError(reply, request.id, 503, "replication_not_configured", "Storage replication is not configured on this process");
      }
      const result = request.body.taskId
        ? await executeRecoveryTask(server.prisma, server.customerStorage, config, request.body.taskId)
        : await runDueRecoveryTasks(server.prisma, server.customerStorage, config, { limit: request.body.limit });
      await recordAudit(server.prisma, {
        actorId: agent.userId,
        organizationId: null,
        action: "storage_replication.recovery_run_executed",
        resourceType: "StorageRecoveryTask",
        resourceId: request.body.taskId ?? null,
        requestId: request.id,
        metadata: JSON.parse(JSON.stringify(result)) as Record<string, string | number | boolean | null>,
      });
      return reply.send({ recovery: result });
    },
  );

  app.post(
    "/platform/storage-replication/nodes/:nodeId/audit",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Audit replicas on a node and enqueue resyncs (staff ADMIN, audited)",
        params: z.object({ nodeId: z.uuid() }).strict(),
        body: z.object({
          limit: z.number().int().min(1).max(500).default(100),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const config = replicationConfig(server);
      if (!config) {
        return sendApiError(reply, request.id, 503, "replication_not_configured", "Storage replication is not configured on this process");
      }
      const result = await auditNodeReplicas(server.prisma, config, request.params.nodeId, {
        limit: request.body.limit,
      });
      await recordAudit(server.prisma, {
        actorId: agent.userId,
        organizationId: null,
        action: "storage_replication.node_audited",
        resourceType: "StorageNode",
        resourceId: request.params.nodeId,
        requestId: request.id,
        metadata: { ...result },
      });
      return reply.send({ audit: result });
    },
  );

  app.post(
    "/platform/storage-replication/rebalance/plan",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Preview a storage rebalance plan without side effects (staff ADMIN, audited)",
        body: z.object({
          maxMoves: z.number().int().min(1).max(100).default(20),
          targetUtilizationPercent: z.number().min(1).max(100).default(70),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const plan = await planRebalance(server.prisma, {
        apply: false,
        maxMoves: request.body.maxMoves,
        targetUtilizationPercent: request.body.targetUtilizationPercent,
      });
      await recordAudit(server.prisma, {
        actorId: agent.userId,
        organizationId: null,
        action: "storage_replication.rebalance_planned",
        resourceType: "StorageNode",
        resourceId: null,
        requestId: request.id,
        metadata: {
          dryRun: plan.dryRun,
          moves: plan.moves.length,
          enqueued: plan.enqueued,
        },
      });
      return reply.send({
        plan: {
          ...plan,
          moves: plan.moves.map((move) => ({
            ...move,
            bodyLength: move.bodyLength.toString(),
          })),
        },
      });
    },
  );

  app.post(
    "/platform/storage-replication/rebalance/apply",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Apply a storage rebalance plan by enqueueing REBALANCE tasks (staff ADMIN, audited)",
        body: z.object({
          maxMoves: z.number().int().min(1).max(100).default(20),
          targetUtilizationPercent: z.number().min(1).max(100).default(70),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const plan = await planRebalance(server.prisma, {
        apply: true,
        maxMoves: request.body.maxMoves,
        targetUtilizationPercent: request.body.targetUtilizationPercent,
      });
      await recordAudit(server.prisma, {
        actorId: agent.userId,
        organizationId: null,
        action: "storage_replication.rebalance_applied",
        resourceType: "StorageNode",
        resourceId: null,
        requestId: request.id,
        metadata: {
          dryRun: plan.dryRun,
          moves: plan.moves.length,
          enqueued: plan.enqueued,
        },
      });
      return reply.send({
        plan: {
          ...plan,
          moves: plan.moves.map((move) => ({
            ...move,
            bodyLength: move.bodyLength.toString(),
          })),
        },
      });
    },
  );

  app.get(
    "/platform/storage-replication/placement",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Placement recommendation from measured capacity (staff ADMIN)",
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const nodes = await server.prisma.storageNode.findMany({
        where: { enabled: true },
        select: { id: true, status: true, enabled: true, capacityBytes: true, usedBytes: true },
        take: 100,
      });
      const decision = choosePlacementNode(nodes);
      return reply.send({ placement: decision });
    },
  );
}
