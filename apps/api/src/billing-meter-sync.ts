import type { PrismaClient } from "./generated/prisma/client.js";
import { Prisma } from "./generated/prisma/client.js";
import {
  nextPeriodStart,
  periodStartFor,
  previousPeriodStart,
  type RollupGranularity,
} from "./analytics-rollup.js";

/**
 * Phase 6 Step 2 — automated billing-meter writers.
 *
 * Every supported usage category is derived from persisted telemetry
 * (traffic rollups, DNS/API/storage-transfer minutes, storage objects)
 * and written to `BillingUsageEvent` with a deterministic event key per
 * (organization, meter, period). Writes are absolute-value upserts inside
 * a per-organization advisory-locked transaction: re-processing a period
 * converges to the same quantity and can never inflate totals, concurrent
 * workers serialize on the lock, and a crashed worker simply re-runs.
 * Late telemetry is picked up because each run recomputes from source.
 *
 * Measurements only: no prices, charges, balances, payments, or invoices
 * are created or modified here. Historical events outside the managed
 * source systems are never touched.
 */

export const BILLING_METER_SOURCE_SYSTEM = "billing-meter-sync" as const;
export const LEGACY_ROLLUP_SOURCE_SYSTEM = "analytics-rollup" as const;

export type BillingMeterName =
  | "CDN_BANDWIDTH"
  | "PROXY_TRAFFIC"
  | "DNS_QUERIES"
  | "API_USAGE"
  | "STORAGE"
  | "STORAGE_UPLOAD"
  | "STORAGE_DOWNLOAD";

export interface MeterPeriodTotals {
  readonly periodStart: Date;
  readonly periodEnd: Date;
  readonly cdnBandwidthBytes: bigint;
  readonly proxyRequests: bigint;
  readonly dnsQueries: bigint;
  readonly apiRequests: bigint;
  readonly storageUploadBytes: bigint;
  readonly storageDownloadBytes: bigint;
}

export interface MeterSyncResult {
  readonly organizationId: string;
  readonly trigger: string;
  readonly periodsProcessed: number;
  readonly eventsCreated: number;
  readonly eventsUpdated: number;
  readonly eventsUnchanged: number;
  readonly lagMinutes: number | null;
  readonly runId: string;
}

export interface MeterEventSpec {
  readonly meter: BillingMeterName;
  readonly eventKey: string;
  readonly quantity: string;
  readonly unit: string;
  readonly occurredAt: Date;
  readonly sourceReference: string;
}

const hourMs = 3_600_000;

export function meterEventKey(
  granularity: RollupGranularity,
  periodStart: Date,
  suffix: string,
): string {
  return `meter:${granularity.toLowerCase()}:${periodStart.toISOString()}:${suffix}`;
}

export function meterSpecsForPeriod(
  totals: MeterPeriodTotals,
  granularity: RollupGranularity,
): MeterEventSpec[] {
  const specs: MeterEventSpec[] = [];
  const add = (
    meter: BillingMeterName,
    suffix: string,
    quantity: bigint,
    unit: string,
  ): void => {
    if (quantity <= 0n) return;
    specs.push({
      meter,
      eventKey: meterEventKey(granularity, totals.periodStart, suffix),
      quantity: quantity.toString(),
      unit,
      occurredAt: totals.periodStart,
      sourceReference: totals.periodStart.toISOString(),
    });
  };
  add("CDN_BANDWIDTH", "bandwidth", totals.cdnBandwidthBytes, "bytes");
  add("PROXY_TRAFFIC", "requests", totals.proxyRequests, "requests");
  add("DNS_QUERIES", "dns-queries", totals.dnsQueries, "queries");
  add("API_USAGE", "api-requests", totals.apiRequests, "requests");
  add("STORAGE_UPLOAD", "storage-upload", totals.storageUploadBytes, "bytes");
  add("STORAGE_DOWNLOAD", "storage-download", totals.storageDownloadBytes, "bytes");
  return specs;
}

interface TotalsRow {
  cdnBandwidthBytes: string;
  proxyRequests: string;
  dnsQueries: string;
  apiRequests: string;
  storageUploadBytes: string;
  storageDownloadBytes: string;
}

async function periodTotals(
  prisma: PrismaClient,
  organizationId: string,
  periodStart: Date,
  periodEnd: Date,
): Promise<MeterPeriodTotals> {
  const rows = await prisma.$queryRaw<TotalsRow[]>(Prisma.sql`
    SELECT
      (SELECT COALESCE(SUM("outgoingBytes"), 0)::text FROM "ProxyTrafficRollup"
        WHERE "organizationId" = ${organizationId}::uuid AND "granularity" = 'HOUR'
          AND "periodStart" >= ${periodStart} AND "periodStart" < ${periodEnd}) AS "cdnBandwidthBytes",
      (SELECT COALESCE(SUM("requestCount"), 0)::text FROM "ProxyTrafficRollup"
        WHERE "organizationId" = ${organizationId}::uuid AND "granularity" = 'HOUR'
          AND "periodStart" >= ${periodStart} AND "periodStart" < ${periodEnd}) AS "proxyRequests",
      (SELECT COALESCE(SUM("queryCount"), 0)::text FROM "DnsQueryMinute"
        WHERE "organizationId" = ${organizationId}::uuid
          AND "bucketAt" >= ${periodStart} AND "bucketAt" < ${periodEnd}) AS "dnsQueries",
      (SELECT COALESCE(SUM("requestCount"), 0)::text FROM "ApiUsageMinute"
        WHERE "organizationId" = ${organizationId}::uuid
          AND "bucketAt" >= ${periodStart} AND "bucketAt" < ${periodEnd}) AS "apiRequests",
      (SELECT COALESCE(SUM("bytesTotal"), 0)::text FROM "StorageTransferMinute"
        WHERE "organizationId" = ${organizationId}::uuid
          AND "operation" IN ('PUT', 'MULTIPART')
          AND "bucketAt" >= ${periodStart} AND "bucketAt" < ${periodEnd}) AS "storageUploadBytes",
      (SELECT COALESCE(SUM("bytesTotal"), 0)::text FROM "StorageTransferMinute"
        WHERE "organizationId" = ${organizationId}::uuid
          AND "operation" = 'GET'
          AND "bucketAt" >= ${periodStart} AND "bucketAt" < ${periodEnd}) AS "storageDownloadBytes"
  `);
  const row = rows[0] ?? {
    cdnBandwidthBytes: "0",
    proxyRequests: "0",
    dnsQueries: "0",
    apiRequests: "0",
    storageUploadBytes: "0",
    storageDownloadBytes: "0",
  };
  return {
    periodStart,
    periodEnd,
    cdnBandwidthBytes: BigInt(row.cdnBandwidthBytes),
    proxyRequests: BigInt(row.proxyRequests),
    dnsQueries: BigInt(row.dnsQueries),
    apiRequests: BigInt(row.apiRequests),
    storageUploadBytes: BigInt(row.storageUploadBytes),
    storageDownloadBytes: BigInt(row.storageDownloadBytes),
  };
}

export async function meterLagMinutes(
  prisma: PrismaClient,
  organizationId: string,
): Promise<number | null> {
  const currentHour = periodStartFor(new Date(), "HOUR");
  const [earliestTraffic, earliestDns, earliestApi, earliestTransfer, latestEvent] =
    await Promise.all([
      prisma.proxyTrafficMinute.findFirst({
        where: { organizationId },
        orderBy: { bucketAt: "asc" },
        select: { bucketAt: true },
      }),
      prisma.dnsQueryMinute.findFirst({
        where: { organizationId },
        orderBy: { bucketAt: "asc" },
        select: { bucketAt: true },
      }),
      prisma.apiUsageMinute.findFirst({
        where: { organizationId },
        orderBy: { bucketAt: "asc" },
        select: { bucketAt: true },
      }),
      prisma.storageTransferMinute.findFirst({
        where: { organizationId },
        orderBy: { bucketAt: "asc" },
        select: { bucketAt: true },
      }),
      prisma.billingUsageEvent.findFirst({
        where: { organizationId, sourceSystem: BILLING_METER_SOURCE_SYSTEM },
        orderBy: { occurredAt: "desc" },
        select: { occurredAt: true },
      }),
    ]);
  const earliest = [earliestTraffic, earliestDns, earliestApi, earliestTransfer]
    .map((row) => row?.bucketAt)
    .filter((value): value is Date => value !== undefined)
    .sort((a, b) => a.getTime() - b.getTime())[0];
  if (!earliest) return null;
  const unprocessedFrom = latestEvent
    ? new Date(latestEvent.occurredAt.getTime() + hourMs)
    : periodStartFor(earliest, "HOUR");
  if (unprocessedFrom >= currentHour) return 0;
  return Math.floor((currentHour.getTime() - unprocessedFrom.getTime()) / 60_000);
}

async function dueMeterPeriods(
  prisma: PrismaClient,
  organizationId: string,
  granularity: RollupGranularity,
  limit: number,
): Promise<Date[]> {
  const currentPeriod = periodStartFor(new Date(), granularity);
  const [earliestTraffic, earliestDns, earliestApi, earliestTransfer] =
    await Promise.all([
      prisma.proxyTrafficMinute.findFirst({
        where: { organizationId },
        orderBy: { bucketAt: "asc" },
        select: { bucketAt: true },
      }),
      prisma.dnsQueryMinute.findFirst({
        where: { organizationId },
        orderBy: { bucketAt: "asc" },
        select: { bucketAt: true },
      }),
      prisma.apiUsageMinute.findFirst({
        where: { organizationId },
        orderBy: { bucketAt: "asc" },
        select: { bucketAt: true },
      }),
      prisma.storageTransferMinute.findFirst({
        where: { organizationId },
        orderBy: { bucketAt: "asc" },
        select: { bucketAt: true },
      }),
    ]);
  const candidates = [earliestTraffic, earliestDns, earliestApi, earliestTransfer]
    .map((row) => row?.bucketAt)
    .filter((value): value is Date => value !== undefined)
    .sort((a, b) => a.getTime() - b.getTime());
  if (candidates.length === 0) return [];
  let cursor = periodStartFor(candidates[0]!, granularity);
  const periods: Date[] = [];
  while (cursor < currentPeriod && periods.length < limit) {
    periods.push(new Date(cursor));
    cursor = nextPeriodStart(cursor, granularity);
  }
  return periods;
}

interface UpsertOutcome {
  created: number;
  updated: number;
  unchanged: number;
}

async function upsertMeterEvent(
  tx: Prisma.TransactionClient,
  organizationId: string,
  spec: MeterEventSpec,
): Promise<"created" | "updated" | "unchanged"> {
  const existing = await tx.billingUsageEvent.findUnique({
    where: {
      organizationId_eventKey: { organizationId, eventKey: spec.eventKey },
    },
    select: { id: true, quantity: true, meter: true, unit: true },
  });
  if (!existing) {
    await tx.billingUsageEvent.create({
      data: {
        organizationId,
        meter: spec.meter,
        eventKey: spec.eventKey,
        quantity: spec.quantity,
        unit: spec.unit,
        occurredAt: spec.occurredAt,
        sourceSystem: BILLING_METER_SOURCE_SYSTEM,
        sourceReference: spec.sourceReference,
      },
    });
    return "created";
  }
  if (
    existing.meter === spec.meter &&
    existing.unit === spec.unit &&
    existing.quantity.toString() === new Prisma.Decimal(spec.quantity).toString()
  ) {
    return "unchanged";
  }
  await tx.billingUsageEvent.update({
    where: { id: existing.id },
    data: {
      meter: spec.meter,
      quantity: spec.quantity,
      unit: spec.unit,
      occurredAt: spec.occurredAt,
      sourceSystem: BILLING_METER_SOURCE_SYSTEM,
      sourceReference: spec.sourceReference,
    },
  });
  return "updated";
}

export async function syncBillingMetersForOrganization(
  prisma: PrismaClient,
  organizationId: string,
  options: {
    readonly granularity?: RollupGranularity;
    readonly maxPeriods?: number;
    readonly trigger?: string;
    readonly periods?: readonly Date[];
  } = {},
): Promise<MeterSyncResult> {
  const granularity = options.granularity ?? "HOUR";
  const maxPeriods = options.maxPeriods ?? 48;
  const trigger = options.trigger ?? "manual";
  const run = await prisma.billingMeterSyncRun.create({
    data: { organizationId, trigger, status: "RUNNING" },
  });
  try {
    const periods =
      options.periods ??
      (await dueMeterPeriods(prisma, organizationId, granularity, maxPeriods));
    const outcome: UpsertOutcome = { created: 0, updated: 0, unchanged: 0 };
    for (const periodStart of periods) {
      const periodEnd = nextPeriodStart(periodStart, granularity);
      const totals = await periodTotals(prisma, organizationId, periodStart, periodEnd);
      const specs = meterSpecsForPeriod(totals, granularity);
      await prisma.$transaction(async (tx) => {
        await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`billing-meter:${organizationId}`}))`;
        for (const spec of specs) {
          const result = await upsertMeterEvent(tx, organizationId, spec);
          if (result === "created") outcome.created += 1;
          else if (result === "updated") outcome.updated += 1;
          else outcome.unchanged += 1;
        }
      });
    }
    const lagMinutes = await meterLagMinutes(prisma, organizationId);
    await prisma.billingMeterSyncRun.update({
      where: { id: run.id },
      data: {
        status: "SUCCEEDED",
        periodsProcessed: periods.length,
        eventsCreated: outcome.created,
        eventsUpdated: outcome.updated,
        eventsUnchanged: outcome.unchanged,
        lagMinutes,
        completedAt: new Date(),
      },
    });
    return {
      organizationId,
      trigger,
      periodsProcessed: periods.length,
      eventsCreated: outcome.created,
      eventsUpdated: outcome.updated,
      eventsUnchanged: outcome.unchanged,
      lagMinutes,
      runId: run.id,
    };
  } catch (error) {
    await prisma.billingMeterSyncRun
      .update({
        where: { id: run.id },
        data: {
          status: "FAILED",
          errorCode: (error instanceof Error ? error.name : "UnknownError").slice(0, 80),
          completedAt: new Date(),
        },
      })
      .catch(() => undefined);
    throw error;
  }
}

export async function syncStorageConsumptionMeter(
  prisma: PrismaClient,
  organizationId: string,
  capturedAt: Date,
): Promise<{ created: boolean }> {
  const hourStart = periodStartFor(capturedAt, "HOUR");
  const aggregate = await prisma.storageObject.aggregate({
    where: { organizationId, deletedAt: null },
    _sum: { sizeBytes: true },
  });
  const totalBytes = aggregate._sum.sizeBytes ?? 0n;
  const eventKey = meterEventKey("HOUR", hourStart, "storage-consumption");
  let created = false;
  await prisma.$transaction(async (tx) => {
    await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`billing-meter:${organizationId}`}))`;
    const existing = await tx.billingUsageEvent.findUnique({
      where: { organizationId_eventKey: { organizationId, eventKey } },
      select: { id: true, quantity: true },
    });
    if (!existing) {
      await tx.billingUsageEvent.create({
        data: {
          organizationId,
          meter: "STORAGE",
          eventKey,
          quantity: totalBytes.toString(),
          unit: "bytes",
          occurredAt: hourStart,
          sourceSystem: BILLING_METER_SOURCE_SYSTEM,
          sourceReference: hourStart.toISOString(),
        },
      });
      created = true;
    } else if (existing.quantity.toString() !== totalBytes.toString()) {
      await tx.billingUsageEvent.update({
        where: { id: existing.id },
        data: {
          quantity: totalBytes.toString(),
          occurredAt: hourStart,
          sourceSystem: BILLING_METER_SOURCE_SYSTEM,
          sourceReference: hourStart.toISOString(),
        },
      });
    }
  });
  return { created };
}

export function previousClosedHour(now = new Date()): Date {
  return previousPeriodStart(periodStartFor(now, "HOUR"), "HOUR");
}
