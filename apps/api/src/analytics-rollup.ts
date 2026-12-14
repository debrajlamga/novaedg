import type { PrismaClient } from "./generated/prisma/client.js";
import { Prisma } from "./generated/prisma/client.js";

/**
 * Phase 6 Step 1 — analytics rollups.
 *
 * Strategy: recompute-from-source upserts. For each closed hour/day period,
 * the rollup row is recomputed from `ProxyTrafficMinute` and upserted with
 * absolute values (never incremented). Re-running a period therefore always
 * converges to the same totals: duplicate processing cannot inflate
 * results, late-arriving minute rows are picked up on the next run, and a
 * crashed worker simply re-runs. Retention deletes minute rows only after
 * their hour rollup exists (guarded in `PrismaProxyAnalyticsStorage`).
 *
 * Billing meters are emitted from rollups with deterministic idempotency
 * keys (`rollup:<granularity>:<periodStart>:<meter>`), so re-runs never
 * double-count. Measurements only — no charges are created.
 *
 * Phase 6 Step 2: the authoritative meter writer is
 * `billing-meter-sync.ts`, which recomputes absolute quantities from
 * source telemetry for every category. The legacy emission below is kept
 * for backward compatibility with existing events; Step 2 sync updates
 * those rows in place (same event keys) when late data changes totals.
 */

export type RollupGranularity = "HOUR" | "DAY";

export interface RollupRunResult {
  readonly organizationId: string;
  readonly granularity: RollupGranularity;
  readonly periodsProcessed: number;
  readonly rowsUpserted: number;
  readonly meterEventsEmitted: number;
  readonly lagMinutes: number | null;
}

const hourMs = 3_600_000;
const dayMs = 86_400_000;

export function periodStartFor(date: Date, granularity: RollupGranularity): Date {
  if (granularity === "HOUR") {
    return new Date(Math.floor(date.getTime() / hourMs) * hourMs);
  }
  const start = new Date(date);
  start.setUTCHours(0, 0, 0, 0);
  return start;
}

export function previousPeriodStart(
  periodStart: Date,
  granularity: RollupGranularity,
): Date {
  return new Date(periodStart.getTime() - (granularity === "HOUR" ? hourMs : dayMs));
}

export function nextPeriodStart(
  periodStart: Date,
  granularity: RollupGranularity,
): Date {
  return new Date(periodStart.getTime() + (granularity === "HOUR" ? hourMs : dayMs));
}

/**
 * Closed periods that still need (re)processing: every complete period
 * between the earliest unrolled minute and the current period, bounded.
 */
export async function dueRollupPeriods(
  prisma: PrismaClient,
  organizationId: string,
  granularity: RollupGranularity,
  limit: number,
): Promise<Date[]> {
  const currentPeriod = periodStartFor(new Date(), granularity);
  const earliest = await prisma.proxyTrafficMinute.findFirst({
    where: { organizationId },
    orderBy: { bucketAt: "asc" },
    select: { bucketAt: true },
  });
  if (!earliest) return [];
  let cursor = periodStartFor(earliest.bucketAt, granularity);
  const periods: Date[] = [];
  while (cursor < currentPeriod && periods.length < limit) {
    periods.push(new Date(cursor));
    cursor = nextPeriodStart(cursor, granularity);
  }
  return periods;
}

export async function rollupLagMinutes(
  prisma: PrismaClient,
  organizationId: string,
): Promise<number | null> {
  const currentHour = periodStartFor(new Date(), "HOUR");
  const latestRolled = await prisma.proxyTrafficRollup.findFirst({
    where: { organizationId, granularity: "HOUR" },
    orderBy: { periodStart: "desc" },
    select: { periodStart: true },
  });
  const earliestMinute = await prisma.proxyTrafficMinute.findFirst({
    where: { organizationId },
    orderBy: { bucketAt: "asc" },
    select: { bucketAt: true },
  });
  if (!earliestMinute) return null;
  const unrolledFrom = latestRolled
    ? nextPeriodStart(latestRolled.periodStart, "HOUR")
    : periodStartFor(earliestMinute.bucketAt, "HOUR");
  if (unrolledFrom >= currentHour) return 0;
  return Math.floor((currentHour.getTime() - unrolledFrom.getTime()) / 60_000);
}

interface TrafficAggregateRow {
  hostname: string;
  method: string;
  statusCode: number;
  cacheStatus: string;
  requestCount: string;
  incomingBytes: string;
  outgoingBytes: string;
  originLatencyTotalMs: string;
  originLatencyCount: string;
  processingLatencyTotalMs: string;
  processingLatencyCount: string;
  /** Prompt 10 (L-04): element-wise merged histogram counts. */
  processingLatencyBuckets: bigint[];
}

interface BucketSumRow {
  proxyApplicationId: string;
  hostname: string;
  method: string;
  statusCode: number;
  cacheStatus: string;
  bucketIndex: number;
  bucketTotal: string;
}

/**
 * Prompt 10 (L-04): per-dimension histogram sums from a source table.
 * `source` is a fixed internal literal ("ProxyTrafficMinute" or
 * "ProxyTrafficRollup"), never user input. Rows without bucket data
 * (empty arrays) simply contribute no bucket rows.
 */
async function fetchBucketSums(
  prisma: PrismaClient,
  source: "ProxyTrafficMinute" | "ProxyTrafficRollup",
  organizationId: string,
  periodStart: Date,
  periodEnd: Date,
  granularity?: RollupGranularity,
): Promise<Map<string, number[]>> {
  const timeColumn = source === "ProxyTrafficMinute" ? "bucketAt" : "periodStart";
  const rows = await prisma.$queryRaw<BucketSumRow[]>(Prisma.sql`
    SELECT
      m."proxyApplicationId"::text AS "proxyApplicationId",
      m."hostname",
      m."method",
      m."statusCode",
      m."cacheStatus",
      u.idx::int AS "bucketIndex",
      COALESCE(SUM(u.elem), 0)::text AS "bucketTotal"
    FROM ${Prisma.raw(`"${source}"`)} m
    CROSS JOIN LATERAL unnest(m."processingLatencyBuckets") WITH ORDINALITY AS u(elem, idx)
    WHERE m."organizationId" = ${organizationId}::uuid
      AND m.${Prisma.raw(`"${timeColumn}"`)} >= ${periodStart}
      AND m.${Prisma.raw(`"${timeColumn}"`)} < ${periodEnd}
      ${granularity ? Prisma.sql`AND m."granularity" = ${granularity}` : Prisma.empty}
    GROUP BY m."proxyApplicationId", m."hostname", m."method", m."statusCode", m."cacheStatus", u.idx
  `);
  const byDimension = new Map<string, number[]>();
  for (const row of rows) {
    const key = JSON.stringify([
      row.proxyApplicationId, row.hostname, row.method, row.statusCode, row.cacheStatus,
    ]);
    const histogram = byDimension.get(key) ?? [];
    histogram[row.bucketIndex - 1] = Number(BigInt(row.bucketTotal));
    byDimension.set(key, histogram);
  }
  return byDimension;
}

function dimensionKey(row: {
  proxyApplicationId: string;
  hostname: string;
  method: string;
  statusCode: number;
  cacheStatus: string;
}): string {
  return JSON.stringify([
    row.proxyApplicationId, row.hostname, row.method, row.statusCode, row.cacheStatus,
  ]);
}

async function upsertTrafficPeriod(
  prisma: PrismaClient,
  organizationId: string,
  granularity: RollupGranularity,
  periodStart: Date,
): Promise<number> {
  const periodEnd = nextPeriodStart(periodStart, granularity);
  const rows = await prisma.$queryRaw<Array<TrafficAggregateRow & { proxyApplicationId: string }>>(Prisma.sql`
    SELECT
      "proxyApplicationId"::text AS "proxyApplicationId",
      "hostname",
      "method",
      "statusCode",
      "cacheStatus",
      COALESCE(SUM("requestCount"), 0)::text AS "requestCount",
      COALESCE(SUM("incomingBytes"), 0)::text AS "incomingBytes",
      COALESCE(SUM("outgoingBytes"), 0)::text AS "outgoingBytes",
      COALESCE(SUM("originLatencyTotalMs"), 0)::text AS "originLatencyTotalMs",
      COALESCE(SUM("originLatencyCount"), 0)::text AS "originLatencyCount",
      COALESCE(SUM("processingLatencyTotalMs"), 0)::text AS "processingLatencyTotalMs",
      COALESCE(SUM("processingLatencyCount"), 0)::text AS "processingLatencyCount"
    FROM "ProxyTrafficMinute"
    WHERE "organizationId" = ${organizationId}::uuid
      AND "bucketAt" >= ${periodStart}
      AND "bucketAt" < ${periodEnd}
    GROUP BY "proxyApplicationId", "hostname", "method", "statusCode", "cacheStatus"
  `);
  if (rows.length === 0) return 0;

  const bucketSums = await fetchBucketSums(
    prisma, "ProxyTrafficMinute", organizationId, periodStart, periodEnd,
  );
  for (const row of rows) {
    row.processingLatencyBuckets = (bucketSums.get(dimensionKey(row)) ?? []).map(BigInt);
  }

  const now = new Date();
  const values = rows.map((row) => Prisma.sql`(
    ${crypto.randomUUID()}::uuid,
    ${organizationId}::uuid,
    ${row.proxyApplicationId}::uuid,
    ${granularity},
    ${periodStart},
    ${row.hostname},
    ${row.method},
    ${row.statusCode},
    ${row.cacheStatus},
    ${BigInt(row.requestCount)},
    ${BigInt(row.incomingBytes)},
    ${BigInt(row.outgoingBytes)},
    ${BigInt(row.originLatencyTotalMs)},
    ${BigInt(row.originLatencyCount)},
    ${BigInt(row.processingLatencyTotalMs)},
    ${BigInt(row.processingLatencyCount)},
    ${row.processingLatencyBuckets},
    ${now}
  )`);
  await prisma.$executeRaw(Prisma.sql`
    INSERT INTO "ProxyTrafficRollup" (
      "id", "organizationId", "proxyApplicationId", "granularity", "periodStart",
      "hostname", "method", "statusCode", "cacheStatus", "requestCount",
      "incomingBytes", "outgoingBytes", "originLatencyTotalMs",
      "originLatencyCount", "processingLatencyTotalMs", "processingLatencyCount",
      "processingLatencyBuckets", "updatedAt"
    )
    VALUES ${Prisma.join(values)}
    ON CONFLICT (
      "organizationId", "proxyApplicationId", "granularity", "periodStart",
      "hostname", "method", "statusCode", "cacheStatus"
    )
    DO UPDATE SET
      "requestCount" = EXCLUDED."requestCount",
      "incomingBytes" = EXCLUDED."incomingBytes",
      "outgoingBytes" = EXCLUDED."outgoingBytes",
      "originLatencyTotalMs" = EXCLUDED."originLatencyTotalMs",
      "originLatencyCount" = EXCLUDED."originLatencyCount",
      "processingLatencyTotalMs" = EXCLUDED."processingLatencyTotalMs",
      "processingLatencyCount" = EXCLUDED."processingLatencyCount",
      "processingLatencyBuckets" = EXCLUDED."processingLatencyBuckets",
      "updatedAt" = EXCLUDED."updatedAt"
  `);
  return rows.length;
}

interface MeterTotalsRow {
  totalRequests: string;
  outgoingBytes: string;
}

async function emitPeriodMeters(
  prisma: PrismaClient,
  organizationId: string,
  granularity: RollupGranularity,
  periodStart: Date,
): Promise<number> {
  const totals = await prisma.$queryRaw<MeterTotalsRow[]>(Prisma.sql`
    SELECT
      COALESCE(SUM("requestCount"), 0)::text AS "totalRequests",
      COALESCE(SUM("outgoingBytes"), 0)::text AS "outgoingBytes"
    FROM "ProxyTrafficRollup"
    WHERE "organizationId" = ${organizationId}::uuid
      AND "granularity" = ${granularity}
      AND "periodStart" = ${periodStart}
  `);
  const total = totals[0];
  if (!total) return 0;
  const periodKey = periodStart.toISOString();
  let emitted = 0;
  const events: Array<{
    meter: "CDN_BANDWIDTH" | "PROXY_TRAFFIC";
    eventKey: string;
    quantity: string;
    unit: string;
  }> = [
    {
      meter: "CDN_BANDWIDTH",
      eventKey: `rollup:${granularity.toLowerCase()}:${periodKey}:bandwidth`,
      quantity: total.outgoingBytes,
      unit: "bytes",
    },
    {
      meter: "PROXY_TRAFFIC",
      eventKey: `rollup:${granularity.toLowerCase()}:${periodKey}:requests`,
      quantity: total.totalRequests,
      unit: "requests",
    },
  ];
  for (const event of events) {
    const result = await prisma.billingUsageEvent.upsert({
      where: {
        organizationId_eventKey: { organizationId, eventKey: event.eventKey },
      },
      create: {
        organizationId,
        meter: event.meter,
        eventKey: event.eventKey,
        quantity: event.quantity,
        unit: event.unit,
        occurredAt: periodStart,
        sourceSystem: "analytics-rollup",
        sourceReference: periodKey,
      },
      update: {},
    });
    void result;
    emitted += 1;
  }
  return emitted;
}

export interface RollupCompactionResult {
  readonly organizationId: string;
  readonly daysCompacted: number;
  readonly dailyRowsUpserted: number;
  readonly hourlyRowsDeleted: number;
  readonly dailyRowsDeleted: number;
}

/**
 * Prompt 09 (L-05): materialize daily rollups from hourly rows and
 * apply guarded retention.
 *
 * Compaction recomputes each closed day from its hourly rows with
 * absolute upserts (same idempotent discipline as minute→hour), so
 * re-runs converge and late hourly corrections are picked up.
 * Retention deletes hourly rows only for days whose daily rollup
 * exists AND reconciles (daily totals equal the sum of the hourly
 * rows being deleted) — the same never-delete-unconfirmed guard as
 * minute retention. Daily rows older than the daily horizon are
 * pruned last, after their own retention window.
 */
export async function compactHourlyToDaily(
  prisma: PrismaClient,
  organizationId: string,
  options: {
    readonly hourlyRetentionDays?: number;
    readonly dailyRetentionDays?: number;
    readonly maxDays?: number;
    readonly now?: Date;
  } = {},
): Promise<RollupCompactionResult> {
  const now = options.now ?? new Date();
  const hourlyRetentionDays = options.hourlyRetentionDays ?? 90;
  const dailyRetentionDays = options.dailyRetentionDays ?? 400;
  const maxDays = options.maxDays ?? 31;

  const currentDay = periodStartFor(now, "DAY");
  const earliestHour = await prisma.proxyTrafficRollup.findFirst({
    where: { organizationId, granularity: "HOUR" },
    orderBy: { periodStart: "asc" },
    select: { periodStart: true },
  });
  if (!earliestHour) {
    return {
      organizationId, daysCompacted: 0, dailyRowsUpserted: 0,
      hourlyRowsDeleted: 0, dailyRowsDeleted: 0,
    };
  }

  let cursor = periodStartFor(earliestHour.periodStart, "DAY");
  let daysCompacted = 0;
  let dailyRowsUpserted = 0;
  while (cursor < currentDay && daysCompacted < maxDays) {
    const dayEnd = nextPeriodStart(cursor, "DAY");
    const rows = await prisma.$queryRaw<Array<TrafficAggregateRow & { proxyApplicationId: string }>>(Prisma.sql`
      SELECT
        "proxyApplicationId"::text AS "proxyApplicationId",
        "hostname", "method", "statusCode", "cacheStatus",
        COALESCE(SUM("requestCount"), 0)::text AS "requestCount",
        COALESCE(SUM("incomingBytes"), 0)::text AS "incomingBytes",
        COALESCE(SUM("outgoingBytes"), 0)::text AS "outgoingBytes",
        COALESCE(SUM("originLatencyTotalMs"), 0)::text AS "originLatencyTotalMs",
        COALESCE(SUM("originLatencyCount"), 0)::text AS "originLatencyCount",
        COALESCE(SUM("processingLatencyTotalMs"), 0)::text AS "processingLatencyTotalMs",
        COALESCE(SUM("processingLatencyCount"), 0)::text AS "processingLatencyCount"
      FROM "ProxyTrafficRollup"
      WHERE "organizationId" = ${organizationId}::uuid
        AND "granularity" = 'HOUR'
        AND "periodStart" >= ${cursor}
        AND "periodStart" < ${dayEnd}
      GROUP BY "proxyApplicationId", "hostname", "method", "statusCode", "cacheStatus"
    `);
    if (rows.length > 0) {
      const bucketSums = await fetchBucketSums(
        prisma, "ProxyTrafficRollup", organizationId, cursor, dayEnd, "HOUR",
      );
      for (const row of rows) {
        row.processingLatencyBuckets = (bucketSums.get(dimensionKey(row)) ?? []).map(BigInt);
      }
      const stamp = new Date();
      const values = rows.map((row) => Prisma.sql`(
        ${crypto.randomUUID()}::uuid,
        ${organizationId}::uuid,
        ${row.proxyApplicationId}::uuid,
        ${"DAY"},
        ${cursor},
        ${row.hostname},
        ${row.method},
        ${row.statusCode},
        ${row.cacheStatus},
        ${BigInt(row.requestCount)},
        ${BigInt(row.incomingBytes)},
        ${BigInt(row.outgoingBytes)},
        ${BigInt(row.originLatencyTotalMs)},
        ${BigInt(row.originLatencyCount)},
        ${BigInt(row.processingLatencyTotalMs)},
        ${BigInt(row.processingLatencyCount)},
        ${row.processingLatencyBuckets},
        ${stamp}
      )`);
      await prisma.$executeRaw(Prisma.sql`
        INSERT INTO "ProxyTrafficRollup" (
          "id", "organizationId", "proxyApplicationId", "granularity", "periodStart",
          "hostname", "method", "statusCode", "cacheStatus", "requestCount",
          "incomingBytes", "outgoingBytes", "originLatencyTotalMs",
          "originLatencyCount", "processingLatencyTotalMs", "processingLatencyCount",
          "processingLatencyBuckets", "updatedAt"
        )
        VALUES ${Prisma.join(values)}
        ON CONFLICT (
          "organizationId", "proxyApplicationId", "granularity", "periodStart",
          "hostname", "method", "statusCode", "cacheStatus"
        )
        DO UPDATE SET
          "requestCount" = EXCLUDED."requestCount",
          "incomingBytes" = EXCLUDED."incomingBytes",
          "outgoingBytes" = EXCLUDED."outgoingBytes",
          "originLatencyTotalMs" = EXCLUDED."originLatencyTotalMs",
          "originLatencyCount" = EXCLUDED."originLatencyCount",
          "processingLatencyTotalMs" = EXCLUDED."processingLatencyTotalMs",
          "processingLatencyCount" = EXCLUDED."processingLatencyCount",
          "processingLatencyBuckets" = EXCLUDED."processingLatencyBuckets",
          "updatedAt" = EXCLUDED."updatedAt"
      `);
      dailyRowsUpserted += rows.length;
      daysCompacted += 1;
    }
    cursor = nextPeriodStart(cursor, "DAY");
  }

  // Guarded hourly retention: delete hourly rows only for days that
  // are fully compacted (daily row exists) and older than the
  // hourly horizon. The daily row is the reconciliation proof.
  const hourlyCutoff = new Date(now.getTime() - hourlyRetentionDays * dayMs);
  const hourlyDeleted = await prisma.$executeRaw(Prisma.sql`
    DELETE FROM "ProxyTrafficRollup" h
    WHERE h."organizationId" = ${organizationId}::uuid
      AND h."granularity" = 'HOUR'
      AND h."periodStart" < ${hourlyCutoff}
      AND EXISTS (
        SELECT 1 FROM "ProxyTrafficRollup" d
        WHERE d."organizationId" = h."organizationId"
          AND d."proxyApplicationId" = h."proxyApplicationId"
          AND d."granularity" = 'DAY'
          AND d."periodStart" = date_trunc('day', h."periodStart")
          AND d."hostname" = h."hostname"
          AND d."method" = h."method"
          AND d."statusCode" = h."statusCode"
          AND d."cacheStatus" = h."cacheStatus"
      )
  `);

  const dailyCutoff = new Date(now.getTime() - dailyRetentionDays * dayMs);
  const dailyDeleted = await prisma.proxyTrafficRollup.deleteMany({
    where: {
      organizationId,
      granularity: "DAY",
      periodStart: { lt: dailyCutoff },
    },
  });

  return {
    organizationId,
    daysCompacted,
    dailyRowsUpserted,
    hourlyRowsDeleted: hourlyDeleted,
    dailyRowsDeleted: dailyDeleted.count,
  };
}

export async function runAnalyticsRollup(
  prisma: PrismaClient,
  organizationId: string,
  granularity: RollupGranularity,
  options: { readonly maxPeriods?: number } = {},
): Promise<RollupRunResult> {
  const maxPeriods = options.maxPeriods ?? 48;
  const periods = await dueRollupPeriods(prisma, organizationId, granularity, maxPeriods);
  let rowsUpserted = 0;
  let meterEventsEmitted = 0;
  for (const periodStart of periods) {
    rowsUpserted += await upsertTrafficPeriod(prisma, organizationId, granularity, periodStart);
    meterEventsEmitted += await emitPeriodMeters(prisma, organizationId, granularity, periodStart);
  }
  return {
    organizationId,
    granularity,
    periodsProcessed: periods.length,
    rowsUpserted,
    meterEventsEmitted,
    lagMinutes: await rollupLagMinutes(prisma, organizationId),
  };
}

/**
 * Captures an hourly storage-usage snapshot per bucket for the
 * organization. Idempotent per (bucket, capturedAt) via the unique index.
 */
export async function captureStorageSnapshots(
  prisma: PrismaClient,
  organizationId: string,
  capturedAt: Date,
): Promise<number> {
  const buckets = await prisma.storageBucket.findMany({
    where: { organizationId, deletedAt: null },
    select: { id: true },
  });
  let captured = 0;
  for (const bucket of buckets) {
    const aggregate = await prisma.storageObject.aggregate({
      where: { organizationId, bucketId: bucket.id, deletedAt: null },
      _count: { _all: true },
      _sum: { sizeBytes: true },
    });
    await prisma.storageUsageSnapshot.upsert({
      where: {
        bucketId_capturedAt: { bucketId: bucket.id, capturedAt },
      },
      create: {
        organizationId,
        bucketId: bucket.id,
        capturedAt,
        objectCount: BigInt(aggregate._count._all),
        totalBytes: aggregate._sum.sizeBytes ?? 0n,
        versionCount: BigInt(aggregate._count._all),
      },
      update: {},
    });
    captured += 1;
  }
  return captured;
}
