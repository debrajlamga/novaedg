import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { requireSession } from "./auth.js";
import { createRateLimit, recordAudit } from "./common.js";
import { requireSupportAgent } from "./support-routes.js";
import { SupportAgentRole } from "./generated/prisma/client.js";
import {
  collectStorageHealth,
  runIntegrityScanBatch,
  startIntegrityScan,
  storageHealthLagMinutes,
  type StorageHealthContext,
} from "./storage-health.js";

/**
 * Phase 6 Step 5 — staff-only storage health APIs.
 *
 * Storage internals (paths, native ids, corruption detail) are platform
 * data: support ADMIN session required for every endpoint. Customers
 * never see filesystem paths or other tenants' findings.
 */

function healthContext(server: FastifyInstance): StorageHealthContext {
  return {
    prisma: server.prisma,
    storage: server.customerStorage,
    storageDirectory: server.appConfig.storageDirectory,
    storageMaximumBytes: server.appConfig.storageMaximumBytes,
  };
}

function serializeSnapshot(row: {
  id: string;
  trigger: string;
  available: boolean;
  initialized: boolean;
  usedBytes: bigint;
  maximumBytes: bigint;
  utilizationPercent: { toString(): string } | null;
  objectCount: bigint;
  corruptObjectCount: bigint;
  dbObjectCount: bigint;
  dbTotalBytes: bigint;
  missingObjectCount: bigint;
  metadataMismatchCount: bigint;
  interruptedMultipartCount: bigint;
  staleMultipartCount: bigint;
  versionInconsistentCount: bigint;
  replicationStatus: string;
  readLatencyMs: { toString(): string } | null;
  writeLatencyMs: { toString(): string } | null;
  failuresJson: unknown;
  collectedAt: Date;
}) {
  return {
    id: row.id,
    trigger: row.trigger,
    available: row.available,
    initialized: row.initialized,
    usedBytes: row.usedBytes.toString(),
    maximumBytes: row.maximumBytes.toString(),
    utilizationPercent: row.utilizationPercent?.toString() ?? null,
    objectCount: row.objectCount.toString(),
    corruptObjectCount: row.corruptObjectCount.toString(),
    dbObjectCount: row.dbObjectCount.toString(),
    dbTotalBytes: row.dbTotalBytes.toString(),
    missingObjectCount: row.missingObjectCount.toString(),
    metadataMismatchCount: row.metadataMismatchCount.toString(),
    interruptedMultipartCount: row.interruptedMultipartCount.toString(),
    staleMultipartCount: row.staleMultipartCount.toString(),
    versionInconsistentCount: row.versionInconsistentCount.toString(),
    replicationStatus: row.replicationStatus,
    readLatencyMs: row.readLatencyMs?.toString() ?? null,
    writeLatencyMs: row.writeLatencyMs?.toString() ?? null,
    failures: row.failuresJson ?? {},
    collectedAt: row.collectedAt.toISOString(),
  };
}

export async function registerStorageHealthRoutes(server: FastifyInstance): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();
  const readPreHandler = [requireSession, createRateLimit(60, 60_000)];
  const writePreHandler = [requireSession, createRateLimit(10, 60_000)];

  app.get(
    "/platform/storage-health/summary",
    {
      preHandler: readPreHandler,
      schema: { tags: ["Platform"], summary: "Latest native storage health snapshot (staff ADMIN)" },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const [snapshot, lag, activeScan, lastScan] = await Promise.all([
        server.prisma.storageHealthSnapshot.findFirst({ orderBy: { collectedAt: "desc" } }),
        storageHealthLagMinutes(server.prisma),
        server.prisma.storageIntegrityScan.findFirst({
          where: { status: "RUNNING" },
          orderBy: { startedAt: "desc" },
        }),
        server.prisma.storageIntegrityScan.findFirst({
          where: { status: "COMPLETED" },
          orderBy: { completedAt: "desc" },
        }),
      ]);
      return reply.send({
        lagMinutes: lag,
        snapshot: snapshot ? serializeSnapshot(snapshot) : null,
        activeScan: activeScan
          ? {
              id: activeScan.id,
              status: activeScan.status,
              scannedCount: activeScan.scannedCount,
              verifiedCount: activeScan.verifiedCount,
              corruptCount: activeScan.corruptCount,
              missingCount: activeScan.missingCount,
              startedAt: activeScan.startedAt.toISOString(),
            }
          : null,
        lastCompletedScan: lastScan
          ? {
              id: lastScan.id,
              scannedCount: lastScan.scannedCount,
              verifiedCount: lastScan.verifiedCount,
              corruptCount: lastScan.corruptCount,
              missingCount: lastScan.missingCount,
              metadataMismatchCount: lastScan.metadataMismatchCount,
              completedAt: lastScan.completedAt?.toISOString() ?? null,
            }
          : null,
      });
    },
  );

  app.get(
    "/platform/storage-health/history",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Bounded storage health history (staff ADMIN)",
        querystring: z.object({
          hours: z.coerce.number().int().min(1).max(168).default(24),
          limit: z.coerce.number().int().min(1).max(500).default(100),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const from = new Date(Date.now() - request.query.hours * 3_600_000);
      const snapshots = await server.prisma.storageHealthSnapshot.findMany({
        where: { collectedAt: { gte: from } },
        orderBy: { collectedAt: "asc" },
        take: request.query.limit,
      });
      return reply.send({ snapshots: snapshots.map(serializeSnapshot) });
    },
  );

  app.get(
    "/platform/storage-health/scans",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Integrity scan history (staff ADMIN)",
        querystring: z.object({
          limit: z.coerce.number().int().min(1).max(50).default(20),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const scans = await server.prisma.storageIntegrityScan.findMany({
        orderBy: { startedAt: "desc" },
        take: request.query.limit,
      });
      return reply.send({
        scans: scans.map((scan) => ({
          id: scan.id,
          trigger: scan.trigger,
          status: scan.status,
          scannedCount: scan.scannedCount,
          verifiedCount: scan.verifiedCount,
          corruptCount: scan.corruptCount,
          missingCount: scan.missingCount,
          metadataMismatchCount: scan.metadataMismatchCount,
          errorCount: scan.errorCount,
          supersededScannedCount: scan.supersededScannedCount,
          supersededVerifiedCount: scan.supersededVerifiedCount,
          tombstonedCount: scan.tombstonedCount,
          startedAt: scan.startedAt.toISOString(),
          completedAt: scan.completedAt?.toISOString() ?? null,
        })),
      });
    },
  );

  app.get(
    "/platform/storage-health/findings",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Integrity findings (staff ADMIN)",
        querystring: z.object({
          scanId: z.uuid().optional(),
          limit: z.coerce.number().int().min(1).max(200).default(100),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const findings = await server.prisma.storageIntegrityFinding.findMany({
        where: request.query.scanId ? { scanId: request.query.scanId } : {},
        orderBy: { createdAt: "desc" },
        take: request.query.limit,
        select: {
          id: true, scanId: true, organizationId: true, bucketId: true,
          objectId: true, kind: true, detail: true, createdAt: true,
        },
      });
      return reply.send({
        findings: findings.map((f) => ({ ...f, createdAt: f.createdAt.toISOString() })),
      });
    },
  );

  app.post(
    "/platform/storage-health/collect",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Collect storage health now (staff ADMIN, audited)",
        body: z.object({}).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const result = await collectStorageHealth(healthContext(server), { trigger: "api" });
      await recordAudit(server.prisma, {
        actorId: agent.userId,
        organizationId: null,
        action: "storage_health.collection_run",
        resourceType: "StorageHealthSnapshot",
        resourceId: result.snapshotId,
        requestId: request.id,
        metadata: {
          available: result.available,
          utilizationPercent: result.utilizationPercent,
          corruptObjectCount: result.corruptObjectCount,
          failures: result.failures,
        },
      });
      return reply.send({ health: result });
    },
  );

  app.post(
    "/platform/storage-health/scans",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Start an integrity scan (staff ADMIN, audited, read-only)",
        body: z.object({
          batchSize: z.number().int().min(1).max(1000).default(100),
          maxBatches: z.number().int().min(1).max(100).default(10),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const context = healthContext(server);
      const scanId = await startIntegrityScan(server.prisma, {
        trigger: "api",
        batchSize: request.body.batchSize,
      });
      const result = await runIntegrityScanBatch(context, scanId, {
        maxBatches: request.body.maxBatches,
      });
      await recordAudit(server.prisma, {
        actorId: agent.userId,
        organizationId: null,
        action: "storage_health.integrity_scan_run",
        resourceType: "StorageIntegrityScan",
        resourceId: scanId,
        requestId: request.id,
        metadata: {
          status: result.status,
          scannedCount: result.scannedCount,
          corruptCount: result.corruptCount,
          missingCount: result.missingCount,
        },
      });
      return reply.code(201).send({ scan: result });
    },
  );

  app.post(
    "/platform/storage-health/scans/:scanId/resume",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Resume an interrupted integrity scan (staff ADMIN, audited)",
        params: z.object({ scanId: z.uuid() }),
        body: z.object({
          maxBatches: z.number().int().min(1).max(100).default(10),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const existing = await server.prisma.storageIntegrityScan.findUnique({
        where: { id: request.params.scanId },
        select: { id: true, status: true },
      });
      if (!existing) {
        return reply.code(404).send({ error: { code: "not_found", message: "Scan not found" } });
      }
      const result = await runIntegrityScanBatch(healthContext(server), existing.id, {
        maxBatches: request.body.maxBatches,
      });
      await recordAudit(server.prisma, {
        actorId: agent.userId,
        organizationId: null,
        action: "storage_health.integrity_scan_resumed",
        resourceType: "StorageIntegrityScan",
        resourceId: existing.id,
        requestId: request.id,
        metadata: { status: result.status, scannedCount: result.scannedCount },
      });
      return reply.send({ scan: result });
    },
  );
}
