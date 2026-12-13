import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { requireSession } from "./auth.js";
import { createRateLimit, recordAudit } from "./common.js";
import { requireSupportAgent } from "./support-routes.js";
import { SupportAgentRole } from "./generated/prisma/client.js";
import {
  collectHostMetrics,
  defaultHostCollectorContext,
  hostCollectionLagMinutes,
} from "./host-metrics.js";

/**
 * Phase 6 Step 4 — staff-only host telemetry APIs.
 *
 * Host/container/process measurements are platform infrastructure data:
 * every endpoint requires a support ADMIN session. Customers never see
 * host details. Ranges are bounded (≤7 days, ≤2000 points) and queries
 * are index-backed.
 */

const rangeQuerySchema = z.object({
  from: z.iso.datetime({ offset: true }).optional(),
  to: z.iso.datetime({ offset: true }).optional(),
  hours: z.coerce.number().int().min(1).max(168).default(24),
}).strict().superRefine((query, context) => {
  if ((query.from && !query.to) || (!query.from && query.to)) {
    context.addIssue({ code: "custom", message: "from and to must be provided together" });
    return;
  }
  if (query.from && query.to) {
    const from = Date.parse(query.from);
    const to = Date.parse(query.to);
    if (from >= to) context.addIssue({ code: "custom", message: "from must be earlier than to" });
    if (to > Date.now()) context.addIssue({ code: "custom", message: "to cannot be in the future" });
    if (to - from > 7 * 24 * 60 * 60 * 1_000) {
      context.addIssue({ code: "custom", message: "Host metric ranges cannot exceed 7 days" });
    }
  }
});

function resolveRange(query: {
  from?: string | undefined;
  to?: string | undefined;
  hours: number;
}): { from: Date; to: Date } {
  if (query.from && query.to) return { from: new Date(query.from), to: new Date(query.to) };
  const to = new Date();
  return { from: new Date(to.getTime() - query.hours * 3_600_000), to };
}

export async function registerHostMetricsRoutes(server: FastifyInstance): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();
  const readPreHandler = [requireSession, createRateLimit(60, 60_000)];
  const writePreHandler = [requireSession, createRateLimit(10, 60_000)];

  app.get(
    "/platform/host-metrics/summary",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Latest host/container/process measurements (staff ADMIN)",
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const latest = await server.prisma.hostMetricSample.findMany({
        orderBy: [{ scope: "asc" }, { subject: "asc" }, { metric: "asc" }, { collectedAt: "desc" }],
      });
      const byKey = new Map<string, (typeof latest)[number]>();
      for (const row of latest) {
        const key = `${row.scope}:${row.subject}:${row.metric}`;
        if (!byKey.has(key)) byKey.set(key, row);
      }
      const lag = await hostCollectionLagMinutes(server.prisma);
      const lastRun = await server.prisma.hostCollectionRun.findFirst({
        orderBy: { startedAt: "desc" },
        select: { id: true, status: true, samplesWritten: true, failuresJson: true, startedAt: true, completedAt: true },
      });
      return reply.send({
        lagMinutes: lag,
        lastRun: lastRun
          ? {
              id: lastRun.id,
              status: lastRun.status,
              samplesWritten: lastRun.samplesWritten,
              failures: lastRun.failuresJson ?? {},
              startedAt: lastRun.startedAt.toISOString(),
              completedAt: lastRun.completedAt?.toISOString() ?? null,
            }
          : null,
        latest: [...byKey.values()].map((row) => ({
          scope: row.scope,
          subject: row.subject,
          metric: row.metric,
          value: row.value.toString(),
          unit: row.unit,
          collectedAt: row.collectedAt.toISOString(),
        })),
      });
    },
  );

  app.get(
    "/platform/host-metrics/history",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Bounded host metric history (staff ADMIN)",
        querystring: rangeQuerySchema.extend({
          scope: z.enum(["HOST", "CONTAINER", "PROCESS"]).optional(),
          metric: z.string().trim().min(1).max(48).optional(),
          limit: z.coerce.number().int().min(1).max(2000).default(500),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const { from, to } = resolveRange(request.query);
      const samples = await server.prisma.hostMetricSample.findMany({
        where: {
          collectedAt: { gte: from, lt: to },
          ...(request.query.scope ? { scope: request.query.scope } : {}),
          ...(request.query.metric ? { metric: request.query.metric } : {}),
        },
        orderBy: { collectedAt: "asc" },
        take: request.query.limit,
        select: {
          scope: true, subject: true, metric: true, value: true, unit: true, collectedAt: true,
        },
      });
      return reply.send({
        range: { from: from.toISOString(), to: to.toISOString() },
        samples: samples.map((row) => ({
          scope: row.scope,
          subject: row.subject,
          metric: row.metric,
          value: row.value.toString(),
          unit: row.unit,
          collectedAt: row.collectedAt.toISOString(),
        })),
      });
    },
  );

  app.get(
    "/platform/host-metrics/runs",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Recent host collection runs and failures (staff ADMIN)",
        querystring: z.object({
          limit: z.coerce.number().int().min(1).max(50).default(20),
        }).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const runs = await server.prisma.hostCollectionRun.findMany({
        orderBy: { startedAt: "desc" },
        take: request.query.limit,
      });
      return reply.send({
        runs: runs.map((run) => ({
          id: run.id,
          trigger: run.trigger,
          status: run.status,
          samplesWritten: run.samplesWritten,
          failures: run.failuresJson ?? {},
          startedAt: run.startedAt.toISOString(),
          completedAt: run.completedAt?.toISOString() ?? null,
        })),
      });
    },
  );

  app.post(
    "/platform/host-metrics/collect",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Platform"],
        summary: "Run host metrics collection now (staff ADMIN, audited)",
        body: z.object({}).strict(),
      },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const result = await collectHostMetrics(
        server.prisma,
        defaultHostCollectorContext({
          storageDirectory: server.appConfig.storageDirectory,
          processLabel: "api",
          instanceId: server.appConfig.instanceId,
        }),
        { trigger: "api" },
      );
      await recordAudit(server.prisma, {
        actorId: agent.userId,
        organizationId: null,
        action: "host_metrics.collection_run",
        resourceType: "HostCollectionRun",
        resourceId: result.runId,
        requestId: request.id,
        metadata: {
          status: result.status,
          samplesWritten: result.samplesWritten,
          failures: result.failures,
        },
      });
      return reply.send({ collection: result });
    },
  );
}
