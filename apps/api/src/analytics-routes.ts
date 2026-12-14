import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { requireSession } from "./auth.js";
import {
  elevatedOrganizationRoles,
  requireOrganizationMember,
} from "./authorization.js";
import { createRateLimit, recordAudit } from "./common.js";
import {
  rollupLagMinutes,
  runAnalyticsRollup,
} from "./analytics-rollup.js";
import { estimateLatencyPercentiles } from "./latency-histogram.js";
import { Prisma } from "./generated/prisma/client.js";

/**
 * Phase 6 Step 1 — analytics read APIs.
 *
 * All endpoints are organization-scoped (session + membership). Ranges are
 * bounded (max 90 days for rollup-backed reads, 30 days for minute-backed
 * reads) to prevent expensive unbounded queries. Traffic reads prefer
 * persisted rollups for historical ranges and fall back to minute buckets
 * for the recent window; both sources are real persisted measurements.
 */

const orgParamsSchema = z.object({ organizationId: z.uuid() });
const rangeQuerySchema = z.object({
  from: z.iso.datetime({ offset: true }).optional(),
  to: z.iso.datetime({ offset: true }).optional(),
  days: z.coerce.number().int().min(1).max(90).default(30),
}).strict().superRefine((query, context) => {
  if ((query.from && !query.to) || (!query.from && query.to)) {
    context.addIssue({ code: "custom", message: "from and to must be provided together" });
    return;
  }
  if (query.from && query.to) {
    const from = Date.parse(query.from);
    const to = Date.parse(query.to);
    if (from >= to) {
      context.addIssue({ code: "custom", message: "from must be earlier than to" });
    }
    if (to > Date.now()) {
      context.addIssue({ code: "custom", message: "to cannot be in the future" });
    }
    if (to - from > 90 * 24 * 60 * 60 * 1_000) {
      context.addIssue({ code: "custom", message: "Analytics ranges cannot exceed 90 days" });
    }
  }
});

function resolveRange(query: {
  from?: string | undefined;
  to?: string | undefined;
  days: number;
}): { from: Date; to: Date } {
  if (query.from && query.to) {
    return { from: new Date(query.from), to: new Date(query.to) };
  }
  const to = new Date();
  return { from: new Date(to.getTime() - query.days * 86_400_000), to };
}

function csvEscape(value: string): string {
  if (/[",\n\r]/u.test(value)) {
    return `"${value.replaceAll('"', '""')}"`;
  }
  return value;
}

export async function registerAnalyticsRoutes(
  server: FastifyInstance,
): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();
  const readPreHandler = [requireSession, createRateLimit(60, 60_000)];

  // ------------------------------------------------------- org-level summary

  app.get(
    "/organizations/:organizationId/analytics/summary",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Analytics"],
        summary: "Organization-level usage summary (traffic, DNS, API, storage)",
        params: orgParamsSchema,
        querystring: rangeQuerySchema,
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      const member = await requireOrganizationMember(request, reply, organizationId);
      if (!member) return;
      const { from, to } = resolveRange(request.query);

      const [traffic, latencyBuckets, dns, api, storageAgg, lag] = await Promise.all([
        server.prisma.$queryRaw<Array<{
          requests: string;
          outgoingBytes: string;
          hits: string;
          misses: string;
        }>>(Prisma.sql`
          SELECT
            COALESCE(SUM("requestCount"), 0)::text AS "requests",
            COALESCE(SUM("outgoingBytes"), 0)::text AS "outgoingBytes",
            COALESCE(SUM("requestCount") FILTER (WHERE "cacheStatus" = 'HIT'), 0)::text AS "hits",
            COALESCE(SUM("requestCount") FILTER (WHERE "cacheStatus" = 'MISS'), 0)::text AS "misses"
          FROM "ProxyTrafficRollup"
          WHERE "organizationId" = ${organizationId}::uuid
            AND "granularity" = 'HOUR'
            AND "periodStart" >= ${from}
            AND "periodStart" < ${to}
        `),
        // Prompt 10 (L-04): merged processing-latency histogram for the
        // range. Empty arrays (pre-feature rows) contribute nothing, so
        // percentiles stay null until bucket data exists.
        server.prisma.$queryRaw<Array<{ bucketIndex: number; bucketTotal: string }>>(Prisma.sql`
          SELECT u.idx::int AS "bucketIndex", COALESCE(SUM(u.elem), 0)::text AS "bucketTotal"
          FROM "ProxyTrafficRollup" r
          CROSS JOIN LATERAL unnest(r."processingLatencyBuckets") WITH ORDINALITY AS u(elem, idx)
          WHERE r."organizationId" = ${organizationId}::uuid
            AND r."granularity" = 'HOUR'
            AND r."periodStart" >= ${from}
            AND r."periodStart" < ${to}
          GROUP BY u.idx
        `),
        server.prisma.$queryRaw<Array<{ queries: string; failed: string }>>(Prisma.sql`
          SELECT
            COALESCE(SUM("queryCount"), 0)::text AS "queries",
            COALESCE(SUM("queryCount") FILTER (WHERE "rcode" IN ('SERVFAIL', 'REFUSED')), 0)::text AS "failed"
          FROM "DnsQueryMinute"
          WHERE "organizationId" = ${organizationId}::uuid
            AND "bucketAt" >= ${from}
            AND "bucketAt" < ${to}
        `),
        server.prisma.$queryRaw<Array<{ requests: string; errors: string }>>(Prisma.sql`
          SELECT
            COALESCE(SUM("requestCount"), 0)::text AS "requests",
            COALESCE(SUM("requestCount") FILTER (WHERE "statusClass" IN ('4xx', '5xx')), 0)::text AS "errors"
          FROM "ApiUsageMinute"
          WHERE "organizationId" = ${organizationId}::uuid
            AND "bucketAt" >= ${from}
            AND "bucketAt" < ${to}
        `),
        server.prisma.storageObject.aggregate({
          where: { organizationId, deletedAt: null },
          _count: { _all: true },
          _sum: { sizeBytes: true },
        }),
        rollupLagMinutes(server.prisma, organizationId),
      ]);

      const trafficRow = traffic[0] ?? { requests: "0", outgoingBytes: "0", hits: "0", misses: "0" };
      const totalRequests = BigInt(trafficRow.requests);
      const hits = BigInt(trafficRow.hits);
      const mergedBuckets: number[] = [];
      for (const row of latencyBuckets) {
        mergedBuckets[row.bucketIndex - 1] = Number(BigInt(row.bucketTotal));
      }
      const percentiles = estimateLatencyPercentiles(mergedBuckets);
      // Retention state (prompt 09): oldest period still available at
      // each granularity so UIs can label ranges honestly after
      // hourly compaction/pruning.
      const [oldestHour, oldestDay] = await Promise.all([
        server.prisma.proxyTrafficRollup.findFirst({
          where: { organizationId, granularity: "HOUR" },
          orderBy: { periodStart: "asc" },
          select: { periodStart: true },
        }),
        server.prisma.proxyTrafficRollup.findFirst({
          where: { organizationId, granularity: "DAY" },
          orderBy: { periodStart: "asc" },
          select: { periodStart: true },
        }),
      ]);
      return reply.send({
        range: { from: from.toISOString(), to: to.toISOString() },
        traffic: {
          requests: trafficRow.requests,
          outgoingBytes: trafficRow.outgoingBytes,
          cacheHits: trafficRow.hits,
          cacheMisses: trafficRow.misses,
          hitRatio: totalRequests === 0n ? null : Number(hits) / Number(totalRequests),
          // Prompt 10 (L-04): estimated from fixed latency buckets;
          // null when no bucket data exists for the range.
          processingLatency: {
            p50Ms: percentiles.p50Ms,
            p95Ms: percentiles.p95Ms,
            p99Ms: percentiles.p99Ms,
            sampleCount: percentiles.sampleCount,
            estimated: percentiles.estimated,
          },
          rollupLagMinutes: lag,
          oldestAvailable: {
            hour: oldestHour?.periodStart.toISOString() ?? null,
            day: oldestDay?.periodStart.toISOString() ?? null,
          },
        },
        dns: {
          queries: dns[0]?.queries ?? "0",
          failedQueries: dns[0]?.failed ?? "0",
        },
        api: {
          requests: api[0]?.requests ?? "0",
          errorRequests: api[0]?.errors ?? "0",
        },
        storage: {
          objectCount: storageAgg._count._all,
          totalBytes: (storageAgg._sum.sizeBytes ?? 0n).toString(),
        },
      });
    },
  );

  // ------------------------------------------------------------ traffic series

  app.get(
    "/organizations/:organizationId/analytics/traffic",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Analytics"],
        summary: "Traffic time series from persisted rollups (historical) and minutes (recent)",
        params: orgParamsSchema,
        querystring: rangeQuerySchema.extend({
          granularity: z.enum(["HOUR", "DAY"]).default("HOUR"),
        }).strict(),
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      const member = await requireOrganizationMember(request, reply, organizationId);
      if (!member) return;
      const { from, to } = resolveRange(request.query);
      const granularity = request.query.granularity;

      const rows = await server.prisma.$queryRaw<Array<{
        periodStart: Date;
        requests: string;
        outgoingBytes: string;
        incomingBytes: string;
        hits: string;
        misses: string;
        errors: string;
      }>>(Prisma.sql`
        SELECT
          "periodStart",
          COALESCE(SUM("requestCount"), 0)::text AS "requests",
          COALESCE(SUM("outgoingBytes"), 0)::text AS "outgoingBytes",
          COALESCE(SUM("incomingBytes"), 0)::text AS "incomingBytes",
          COALESCE(SUM("requestCount") FILTER (WHERE "cacheStatus" = 'HIT'), 0)::text AS "hits",
          COALESCE(SUM("requestCount") FILTER (WHERE "cacheStatus" = 'MISS'), 0)::text AS "misses",
          COALESCE(SUM("requestCount") FILTER (WHERE "statusCode" >= 500), 0)::text AS "errors"
        FROM "ProxyTrafficRollup"
        WHERE "organizationId" = ${organizationId}::uuid
          AND "granularity" = ${granularity}
          AND "periodStart" >= ${from}
          AND "periodStart" < ${to}
        GROUP BY "periodStart"
        ORDER BY "periodStart" ASC
      `);

      return reply.send({
        granularity,
        range: { from: from.toISOString(), to: to.toISOString() },
        series: rows.map((row) => ({
          periodStart: row.periodStart.toISOString(),
          requests: row.requests,
          outgoingBytes: row.outgoingBytes,
          incomingBytes: row.incomingBytes,
          cacheHits: row.hits,
          cacheMisses: row.misses,
          serverErrors: row.errors,
        })),
      });
    },
  );

  // ------------------------------------------------------------------- DNS

  app.get(
    "/organizations/:organizationId/analytics/dns",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Analytics"],
        summary: "DNS query analytics by zone, type and response code",
        params: orgParamsSchema,
        querystring: rangeQuerySchema,
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      const member = await requireOrganizationMember(request, reply, organizationId);
      if (!member) return;
      const { from, to } = resolveRange(request.query);

      const [byZone, byType, byRcode] = await Promise.all([
        server.prisma.$queryRaw<Array<{ zoneName: string; queries: string; failed: string }>>(Prisma.sql`
          SELECT "zoneName",
            COALESCE(SUM("queryCount"), 0)::text AS "queries",
            COALESCE(SUM("queryCount") FILTER (WHERE "rcode" IN ('SERVFAIL', 'REFUSED')), 0)::text AS "failed"
          FROM "DnsQueryMinute"
          WHERE "organizationId" = ${organizationId}::uuid
            AND "bucketAt" >= ${from} AND "bucketAt" < ${to}
          GROUP BY "zoneName"
          ORDER BY SUM("queryCount") DESC
          LIMIT 100
        `),
        server.prisma.$queryRaw<Array<{ queryType: string; queries: string }>>(Prisma.sql`
          SELECT "queryType",
            COALESCE(SUM("queryCount"), 0)::text AS "queries"
          FROM "DnsQueryMinute"
          WHERE "organizationId" = ${organizationId}::uuid
            AND "bucketAt" >= ${from} AND "bucketAt" < ${to}
          GROUP BY "queryType"
          ORDER BY SUM("queryCount") DESC
          LIMIT 50
        `),
        server.prisma.$queryRaw<Array<{ rcode: string; queries: string }>>(Prisma.sql`
          SELECT "rcode",
            COALESCE(SUM("queryCount"), 0)::text AS "queries"
          FROM "DnsQueryMinute"
          WHERE "organizationId" = ${organizationId}::uuid
            AND "bucketAt" >= ${from} AND "bucketAt" < ${to}
          GROUP BY "rcode"
          ORDER BY SUM("queryCount") DESC
          LIMIT 50
        `),
      ]);

      return reply.send({
        range: { from: from.toISOString(), to: to.toISOString() },
        byZone: byZone.map((row) => ({ zoneName: row.zoneName, queries: row.queries, failedQueries: row.failed })),
        byType: byType.map((row) => ({ queryType: row.queryType, queries: row.queries })),
        byRcode: byRcode.map((row) => ({ rcode: row.rcode, queries: row.queries })),
      });
    },
  );

  // ------------------------------------------------------------------- API

  app.get(
    "/organizations/:organizationId/analytics/api",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Analytics"],
        summary: "Own-API usage analytics by route group and status class",
        params: orgParamsSchema,
        querystring: rangeQuerySchema,
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      const member = await requireOrganizationMember(request, reply, organizationId);
      if (!member) return;
      const { from, to } = resolveRange(request.query);

      const [byRoute, byStatus] = await Promise.all([
        server.prisma.$queryRaw<Array<{
          routeGroup: string;
          requests: string;
          latencyTotalMs: string;
          latencyCount: string;
        }>>(Prisma.sql`
          SELECT "routeGroup",
            COALESCE(SUM("requestCount"), 0)::text AS "requests",
            COALESCE(SUM("latencyTotalMs"), 0)::text AS "latencyTotalMs",
            COALESCE(SUM("latencyCount"), 0)::text AS "latencyCount"
          FROM "ApiUsageMinute"
          WHERE "organizationId" = ${organizationId}::uuid
            AND "bucketAt" >= ${from} AND "bucketAt" < ${to}
          GROUP BY "routeGroup"
          ORDER BY SUM("requestCount") DESC
          LIMIT 100
        `),
        server.prisma.$queryRaw<Array<{ statusClass: string; requests: string }>>(Prisma.sql`
          SELECT "statusClass",
            COALESCE(SUM("requestCount"), 0)::text AS "requests"
          FROM "ApiUsageMinute"
          WHERE "organizationId" = ${organizationId}::uuid
            AND "bucketAt" >= ${from} AND "bucketAt" < ${to}
          GROUP BY "statusClass"
          ORDER BY "statusClass" ASC
        `),
      ]);

      return reply.send({
        range: { from: from.toISOString(), to: to.toISOString() },
        byRouteGroup: byRoute.map((row) => ({
          routeGroup: row.routeGroup,
          requests: row.requests,
          averageLatencyMs:
            BigInt(row.latencyCount) === 0n
              ? null
              : Math.round((Number(BigInt(row.latencyTotalMs)) / Number(BigInt(row.latencyCount))) * 100) / 100,
        })),
        byStatusClass: byStatus.map((row) => ({ statusClass: row.statusClass, requests: row.requests })),
      });
    },
  );

  // --------------------------------------------------------------- storage

  app.get(
    "/organizations/:organizationId/analytics/storage",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Analytics"],
        summary: "Storage consumption, snapshots and transfer measurements",
        params: orgParamsSchema,
        querystring: rangeQuerySchema,
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      const member = await requireOrganizationMember(request, reply, organizationId);
      if (!member) return;
      const { from, to } = resolveRange(request.query);

      const [snapshots, transfers, multipart] = await Promise.all([
        server.prisma.storageUsageSnapshot.findMany({
          where: { organizationId, capturedAt: { gte: from, lt: to } },
          orderBy: { capturedAt: "asc" },
          take: 1000,
          select: {
            bucketId: true,
            capturedAt: true,
            objectCount: true,
            totalBytes: true,
            versionCount: true,
          },
        }),
        server.prisma.$queryRaw<Array<{
          operation: string;
          requests: string;
          bytes: string;
        }>>(Prisma.sql`
          SELECT "operation",
            COALESCE(SUM("requestCount"), 0)::text AS "requests",
            COALESCE(SUM("bytesTotal"), 0)::text AS "bytes"
          FROM "StorageTransferMinute"
          WHERE "organizationId" = ${organizationId}::uuid
            AND "bucketAt" >= ${from} AND "bucketAt" < ${to}
          GROUP BY "operation"
          ORDER BY "operation" ASC
        `),
        server.prisma.storageMultipartUpload.groupBy({
          by: ["status"],
          where: { organizationId },
          _count: { _all: true },
        }),
      ]);

      return reply.send({
        range: { from: from.toISOString(), to: to.toISOString() },
        snapshots: snapshots.map((row) => ({
          bucketId: row.bucketId,
          capturedAt: row.capturedAt.toISOString(),
          objectCount: row.objectCount.toString(),
          totalBytes: row.totalBytes.toString(),
          versionCount: row.versionCount.toString(),
        })),
        transfers: transfers.map((row) => ({
          operation: row.operation,
          requests: row.requests,
          bytes: row.bytes,
        })),
        multipartByStatus: Object.fromEntries(
          multipart.map((row) => [row.status, row._count._all]),
        ),
      });
    },
  );

  // ------------------------------------------------------------- CSV export

  app.get(
    "/organizations/:organizationId/analytics/traffic.csv",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Analytics"],
        summary: "Export hourly traffic rollups as CSV (bounded)",
        params: orgParamsSchema,
        querystring: rangeQuerySchema,
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      const member = await requireOrganizationMember(request, reply, organizationId);
      if (!member) return;
      const { from, to } = resolveRange(request.query);

      const rows = await server.prisma.$queryRaw<Array<{
        periodStart: Date;
        requests: string;
        outgoingBytes: string;
        incomingBytes: string;
        hits: string;
        misses: string;
      }>>(Prisma.sql`
        SELECT
          "periodStart",
          COALESCE(SUM("requestCount"), 0)::text AS "requests",
          COALESCE(SUM("outgoingBytes"), 0)::text AS "outgoingBytes",
          COALESCE(SUM("incomingBytes"), 0)::text AS "incomingBytes",
          COALESCE(SUM("requestCount") FILTER (WHERE "cacheStatus" = 'HIT'), 0)::text AS "hits",
          COALESCE(SUM("requestCount") FILTER (WHERE "cacheStatus" = 'MISS'), 0)::text AS "misses"
        FROM "ProxyTrafficRollup"
        WHERE "organizationId" = ${organizationId}::uuid
          AND "granularity" = 'HOUR'
          AND "periodStart" >= ${from}
          AND "periodStart" < ${to}
        GROUP BY "periodStart"
        ORDER BY "periodStart" ASC
        LIMIT 2160
      `);

      const lines = [
        "periodStart,requests,outgoingBytes,incomingBytes,cacheHits,cacheMisses",
        ...rows.map((row) =>
          [
            row.periodStart.toISOString(),
            row.requests,
            row.outgoingBytes,
            row.incomingBytes,
            row.hits,
            row.misses,
          ].map(csvEscape).join(","),
        ),
      ];
      return reply
        .header("content-type", "text/csv; charset=utf-8")
        .header("content-disposition", "attachment; filename=\"traffic-rollups.csv\"")
        .send(`${lines.join("\n")}\n`);
    },
  );

  // --------------------------------------------------------- rollup trigger

  app.post(
    "/organizations/:organizationId/analytics/rollup",
    {
      preHandler: [requireSession, createRateLimit(10, 60_000)],
      schema: {
        tags: ["Analytics"],
        summary: "Run analytics rollups for the organization now (idempotent)",
        params: orgParamsSchema,
        body: z.object({
          granularity: z.enum(["HOUR", "DAY"]).default("HOUR"),
        }).strict(),
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      const member = await requireOrganizationMember(
        request,
        reply,
        organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const result = await runAnalyticsRollup(
        server.prisma,
        organizationId,
        request.body.granularity,
      );
      await recordAudit(server.prisma, {
        actorId: member.userId,
        organizationId,
        action: "analytics.rollup.run",
        resourceType: "AnalyticsRollup",
        resourceId: null,
        requestId: request.id,
        metadata: {
          granularity: result.granularity,
          periodsProcessed: result.periodsProcessed,
          rowsUpserted: result.rowsUpserted,
          meterEventsEmitted: result.meterEventsEmitted,
        },
      });
      return reply.send({ rollup: result });
    },
  );
}
