import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { requireSession } from "./auth.js";
import { requireOrganizationMember } from "./authorization.js";
import { createRateLimit, sendApiError } from "./common.js";
import { Prisma } from "./generated/prisma/client.js";

const paramsSchema = z.object({ id: z.uuid() });
const querySchema = z.object({
  range: z.enum(["24h", "7d", "30d", "custom"]).default("24h"),
  from: z.iso.datetime({ offset: true }).optional(),
  to: z.iso.datetime({ offset: true }).optional(),
  hostnameLimit: z.coerce.number().int().min(1).max(100).default(20),
  hostnameOffset: z.coerce.number().int().min(0).max(1_000).default(0),
}).strict().superRefine((query, context) => {
  if (query.range !== "custom" && (query.from || query.to)) {
    context.addIssue({
      code: "custom",
      message: "from and to are only accepted for custom ranges",
    });
    return;
  }
  if (query.range === "custom" && (!query.from || !query.to)) {
    context.addIssue({
      code: "custom",
      message: "Both from and to are required for custom ranges",
    });
    return;
  }
  if (query.from && query.to) {
    const from = Date.parse(query.from);
    const to = Date.parse(query.to);
    if (from >= to) {
      context.addIssue({
        code: "custom",
        message: "from must be earlier than to",
      });
    }
    if (to > Date.now()) {
      context.addIssue({
        code: "custom",
        message: "to cannot be in the future",
      });
    }
    if (to - from > 30 * 24 * 60 * 60 * 1_000) {
      context.addIssue({
        code: "custom",
        message: "Analytics ranges cannot exceed 30 days",
      });
    }
  }
});

type AggregateRow = {
  totalRequests: string;
  incomingBytes: string;
  outgoingBytes: string;
  originLatencyTotalMs: string;
  originLatencyCount: string;
  processingLatencyTotalMs: string;
  processingLatencyCount: string;
};

type SeriesRow = AggregateRow & { bucketAt: Date };
type StatusRow = { statusCode: number; requestCount: string };
type CacheRow = { cacheStatus: string; requestCount: string };
type HostnameRow = AggregateRow & { hostname: string };

function average(total: string, count: string): number | null {
  const samples = BigInt(count);
  if (samples === 0n) return null;
  const value = Number(BigInt(total)) / Number(samples);
  return Math.round(value * 100) / 100;
}

function aggregateColumns(): Prisma.Sql {
  return Prisma.sql`
    COALESCE(SUM("requestCount"), 0)::text AS "totalRequests",
    COALESCE(SUM("incomingBytes"), 0)::text AS "incomingBytes",
    COALESCE(SUM("outgoingBytes"), 0)::text AS "outgoingBytes",
    COALESCE(SUM("originLatencyTotalMs"), 0)::text AS "originLatencyTotalMs",
    COALESCE(SUM("originLatencyCount"), 0)::text AS "originLatencyCount",
    COALESCE(SUM("processingLatencyTotalMs"), 0)::text AS "processingLatencyTotalMs",
    COALESCE(SUM("processingLatencyCount"), 0)::text AS "processingLatencyCount"
  `;
}

function bucketExpression(durationMs: number): {
  readonly label: "15 minutes" | "1 hour" | "1 day";
  readonly sql: Prisma.Sql;
} {
  if (durationMs <= 36 * 60 * 60 * 1_000) {
    return {
      label: "15 minutes",
      sql: Prisma.sql`date_bin(INTERVAL '15 minutes', "bucketAt", TIMESTAMPTZ 'epoch')`,
    };
  }
  if (durationMs <= 8 * 24 * 60 * 60 * 1_000) {
    return {
      label: "1 hour",
      sql: Prisma.sql`date_trunc('hour', "bucketAt")`,
    };
  }
  return {
    label: "1 day",
    sql: Prisma.sql`date_trunc('day', "bucketAt")`,
  };
}

export async function registerProxyAnalyticsRoutes(
  server: FastifyInstance,
): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.get(
    "/proxy-applications/:id/analytics",
    {
      preHandler: [requireSession, createRateLimit(30, 60_000)],
      schema: {
        tags: ["Proxy"],
        summary: "Read privacy-safe proxy traffic analytics",
        params: paramsSchema,
        querystring: querySchema,
      },
    },
    async (request, reply) => {
      const application = await server.prisma.proxyApplication.findFirst({
        where: { id: request.params.id, archivedAt: null },
        select: { id: true, organizationId: true },
      });
      if (!application) {
        return sendApiError(
          reply,
          request.id,
          404,
          "not_found",
          "Proxy application not found",
        );
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        application.organizationId,
      );
      if (!member) return;

      const now = new Date();
      const { range, hostnameLimit, hostnameOffset } = request.query;
      const to = range === "custom" ? new Date(request.query.to!) : now;
      const durationMs = range === "custom"
        ? to.getTime() - Date.parse(request.query.from!)
        : range === "24h"
        ? 24 * 60 * 60 * 1_000
        : range === "7d"
        ? 7 * 24 * 60 * 60 * 1_000
        : 30 * 24 * 60 * 60 * 1_000;
      const from = range === "custom"
        ? new Date(request.query.from!)
        : new Date(to.getTime() - durationMs);
      const bucket = bucketExpression(durationMs);
      const where = Prisma.sql`
        "organizationId" = ${application.organizationId}::uuid
        AND "proxyApplicationId" = ${application.id}::uuid
        AND "bucketAt" >= ${from}
        AND "bucketAt" < ${to}
      `;

      const [
        overviewRows,
        seriesRows,
        statusRows,
        cacheRows,
        hostnameRows,
      ] = await Promise.all([
        server.prisma.$queryRaw<AggregateRow[]>(Prisma.sql`
          SELECT ${aggregateColumns()}
          FROM "ProxyTrafficMinute"
          WHERE ${where}
        `),
        server.prisma.$queryRaw<SeriesRow[]>(Prisma.sql`
          SELECT
            ${bucket.sql} AS "bucketAt",
            ${aggregateColumns()}
          FROM "ProxyTrafficMinute"
          WHERE ${where}
          GROUP BY 1
          ORDER BY 1 ASC
        `),
        server.prisma.$queryRaw<StatusRow[]>(Prisma.sql`
          SELECT "statusCode",
            COALESCE(SUM("requestCount"), 0)::text AS "requestCount"
          FROM "ProxyTrafficMinute"
          WHERE ${where}
          GROUP BY "statusCode"
          ORDER BY "statusCode" ASC
        `),
        server.prisma.$queryRaw<CacheRow[]>(Prisma.sql`
          SELECT "cacheStatus",
            COALESCE(SUM("requestCount"), 0)::text AS "requestCount"
          FROM "ProxyTrafficMinute"
          WHERE ${where}
          GROUP BY "cacheStatus"
        `),
        server.prisma.$queryRaw<HostnameRow[]>(Prisma.sql`
          SELECT "hostname",
            ${aggregateColumns()}
          FROM "ProxyTrafficMinute"
          WHERE ${where}
          GROUP BY "hostname"
          ORDER BY SUM("requestCount") DESC, "hostname" ASC
          LIMIT ${hostnameLimit + 1}
          OFFSET ${hostnameOffset}
        `),
      ]);

      const overview = overviewRows[0];
      if (!overview) {
        throw new Error("Proxy analytics aggregate query returned no result");
      }
      const cacheCounts = {
        HIT: "0",
        MISS: "0",
        BYPASS: "0",
        EXPIRED: "0",
      };
      for (const row of cacheRows) {
        switch (row.cacheStatus) {
          case "HIT":
            cacheCounts.HIT = row.requestCount;
            break;
          case "MISS":
            cacheCounts.MISS = row.requestCount;
            break;
          case "BYPASS":
            cacheCounts.BYPASS = row.requestCount;
            break;
          case "EXPIRED":
            cacheCounts.EXPIRED = row.requestCount;
            break;
        }
      }
      const totalRequests = BigInt(overview.totalRequests);
      const hitRatio = totalRequests === 0n
        ? null
        : Number(BigInt(cacheCounts.HIT)) / Number(totalRequests);

      return {
        range: {
          type: range,
          from: from.toISOString(),
          to: to.toISOString(),
          bucket: bucket.label,
        },
        overview: {
          totalRequests: overview.totalRequests,
          incomingBytes: overview.incomingBytes,
          outgoingBytes: overview.outgoingBytes,
          originResponseTimeMs: average(
            overview.originLatencyTotalMs,
            overview.originLatencyCount,
          ),
          processingLatencyMs: average(
            overview.processingLatencyTotalMs,
            overview.processingLatencyCount,
          ),
        },
        series: seriesRows.map((row) => ({
          bucketAt: row.bucketAt.toISOString(),
          requests: row.totalRequests,
          incomingBytes: row.incomingBytes,
          outgoingBytes: row.outgoingBytes,
          originResponseTimeMs: average(
            row.originLatencyTotalMs,
            row.originLatencyCount,
          ),
          processingLatencyMs: average(
            row.processingLatencyTotalMs,
            row.processingLatencyCount,
          ),
        })),
        cache: {
          counts: cacheCounts,
          hitRatio,
        },
        statusDistribution: statusRows.map((row) => ({
          statusCode: row.statusCode,
          requests: row.requestCount,
        })),
        hostnames: {
          limit: hostnameLimit,
          offset: hostnameOffset,
          hasMore: hostnameRows.length > hostnameLimit,
          items: hostnameRows.slice(0, hostnameLimit).map((row) => ({
            hostname: row.hostname,
            requests: row.totalRequests,
            incomingBytes: row.incomingBytes,
            outgoingBytes: row.outgoingBytes,
            originResponseTimeMs: average(
              row.originLatencyTotalMs,
              row.originLatencyCount,
            ),
          })),
        },
      };
    },
  );
}
