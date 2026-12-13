import type { PrismaClient } from "./generated/prisma/client.js";
import { Prisma } from "./generated/prisma/client.js";
import {
  BILLING_METER_SOURCE_SYSTEM,
  LEGACY_ROLLUP_SOURCE_SYSTEM,
  meterSpecsForPeriod,
  type MeterPeriodTotals,
} from "./billing-meter-sync.js";
import {
  nextPeriodStart,
  periodStartFor,
  type RollupGranularity,
} from "./analytics-rollup.js";

/**
 * Phase 6 Step 2 — usage reconciliation.
 *
 * Compares source telemetry (traffic rollups, DNS/API/storage-transfer
 * minutes, storage objects) against managed `BillingUsageEvent`s and
 * `BillingUsageAggregate`s for an organization. Managed events are
 * repaired to the recomputed source totals (absolute values, never
 * increments); unmanaged historical events are reported but never
 * modified. Aggregates are recomputed from events and repaired only
 * when they disagree. Every run is recorded in
 * `BillingReconciliationRun` with a bounded discrepancy detail list.
 * Measurements only — no charges are created or altered.
 */

export interface ReconciliationDiscrepancy {
  readonly kind:
    | "missing_event"
    | "quantity_mismatch"
    | "duplicate_event_key"
    | "aggregate_mismatch"
    | "aggregate_missing_events";
  readonly meter: string;
  readonly periodStart: string;
  readonly expected?: string;
  readonly actual?: string;
  readonly eventKey?: string;
}

export interface ReconciliationResult {
  readonly organizationId: string;
  readonly trigger: string;
  readonly status: "SUCCEEDED" | "DISCREPANCIES_FOUND";
  readonly periodsChecked: number;
  readonly discrepancies: number;
  readonly eventsRepaired: number;
  readonly aggregatesChecked: number;
  readonly aggregatesRepaired: number;
  readonly details: ReconciliationDiscrepancy[];
  readonly runId: string;
}

const managedMeters = [
  "CDN_BANDWIDTH",
  "PROXY_TRAFFIC",
  "DNS_QUERIES",
  "API_USAGE",
  "STORAGE",
  "STORAGE_UPLOAD",
  "STORAGE_DOWNLOAD",
] as const;

interface TotalsRow {
  cdnBandwidthBytes: string;
  proxyRequests: string;
  dnsQueries: string;
  apiRequests: string;
  storageUploadBytes: string;
  storageDownloadBytes: string;
}

async function sourceTotals(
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

async function checkedPeriods(
  prisma: PrismaClient,
  organizationId: string,
  granularity: RollupGranularity,
  limit: number,
): Promise<Date[]> {
  const currentPeriod = periodStartFor(new Date(), granularity);
  const [earliestTraffic, earliestDns, earliestApi, earliestTransfer, earliestEvent] =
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
        where: {
          organizationId,
          sourceSystem: { in: [BILLING_METER_SOURCE_SYSTEM, LEGACY_ROLLUP_SOURCE_SYSTEM] },
        },
        orderBy: { occurredAt: "asc" },
        select: { occurredAt: true },
      }),
    ]);
  const candidates = [
    earliestTraffic?.bucketAt,
    earliestDns?.bucketAt,
    earliestApi?.bucketAt,
    earliestTransfer?.bucketAt,
    earliestEvent?.occurredAt,
  ]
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

export async function reconcileOrganizationUsage(
  prisma: PrismaClient,
  organizationId: string,
  options: {
    readonly granularity?: RollupGranularity;
    readonly maxPeriods?: number;
    readonly trigger?: string;
    readonly repair?: boolean;
  } = {},
): Promise<ReconciliationResult> {
  const granularity = options.granularity ?? "HOUR";
  const maxPeriods = options.maxPeriods ?? 48;
  const trigger = options.trigger ?? "manual";
  const repair = options.repair ?? true;
  const run = await prisma.billingReconciliationRun.create({
    data: { organizationId, trigger, status: "RUNNING" },
  });
  const details: ReconciliationDiscrepancy[] = [];
  let eventsRepaired = 0;
  let aggregatesChecked = 0;
  let aggregatesRepaired = 0;
  try {
    const periods = await checkedPeriods(prisma, organizationId, granularity, maxPeriods);

    // Duplicate managed event keys (defense in depth; the unique index
    // normally prevents this, but report if data was written bypassing it).
    const duplicates = await prisma.$queryRaw<Array<{ eventKey: string; count: string }>>(Prisma.sql`
      SELECT "eventKey", COUNT(*)::text AS "count"
      FROM "BillingUsageEvent"
      WHERE "organizationId" = ${organizationId}::uuid
        AND "sourceSystem" IN (${BILLING_METER_SOURCE_SYSTEM}, ${LEGACY_ROLLUP_SOURCE_SYSTEM})
      GROUP BY "eventKey"
      HAVING COUNT(*) > 1
      LIMIT 50
    `);
    for (const row of duplicates) {
      details.push({
        kind: "duplicate_event_key",
        meter: "UNKNOWN",
        periodStart: "",
        actual: row.count,
        eventKey: row.eventKey,
      });
    }

    for (const periodStart of periods) {
      const periodEnd = nextPeriodStart(periodStart, granularity);
      const totals = await sourceTotals(prisma, organizationId, periodStart, periodEnd);
      const specs = meterSpecsForPeriod(totals, granularity);
      for (const spec of specs) {
        const existing = await prisma.billingUsageEvent.findUnique({
          where: {
            organizationId_eventKey: { organizationId, eventKey: spec.eventKey },
          },
          select: { id: true, quantity: true, meter: true, sourceSystem: true },
        });
        if (!existing) {
          details.push({
            kind: "missing_event",
            meter: spec.meter,
            periodStart: periodStart.toISOString(),
            expected: spec.quantity,
            eventKey: spec.eventKey,
          });
          if (repair) {
            await prisma.$transaction(async (tx) => {
              await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`billing-meter:${organizationId}`}))`;
              await tx.billingUsageEvent.upsert({
                where: {
                  organizationId_eventKey: { organizationId, eventKey: spec.eventKey },
                },
                create: {
                  organizationId,
                  meter: spec.meter,
                  eventKey: spec.eventKey,
                  quantity: spec.quantity,
                  unit: spec.unit,
                  occurredAt: spec.occurredAt,
                  sourceSystem: BILLING_METER_SOURCE_SYSTEM,
                  sourceReference: spec.sourceReference,
                },
                update: {
                  meter: spec.meter,
                  quantity: spec.quantity,
                  unit: spec.unit,
                  occurredAt: spec.occurredAt,
                  sourceSystem: BILLING_METER_SOURCE_SYSTEM,
                  sourceReference: spec.sourceReference,
                },
              });
            });
            eventsRepaired += 1;
          }
          continue;
        }
        const expected = new Prisma.Decimal(spec.quantity).toString();
        const actual = existing.quantity.toString();
        if (existing.meter !== spec.meter || actual !== expected) {
          details.push({
            kind: "quantity_mismatch",
            meter: spec.meter,
            periodStart: periodStart.toISOString(),
            expected,
            actual,
            eventKey: spec.eventKey,
          });
          if (repair) {
            await prisma.$transaction(async (tx) => {
              await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${`billing-meter:${organizationId}`}))`;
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
            });
            eventsRepaired += 1;
          }
        }
      }
    }

    // Aggregates: recompute from events per (meter, period) and repair
    // managed-meter aggregates that disagree. Aggregates whose events
    // were deleted are reported, never silently zeroed.
    const aggregates = await prisma.billingUsageAggregate.findMany({
      where: { organizationId, meter: { in: [...managedMeters] } },
      select: { id: true, meter: true, periodStart: true, periodEnd: true, quantity: true, unit: true },
      take: 500,
    });
    for (const aggregate of aggregates) {
      aggregatesChecked += 1;
      // Supersede-aware sum (mirrors the meter summary API): legacy
      // Step 1 rollup events are excluded when a managed Step 2 event
      // exists for the same meter+period, so migration overlap never
      // double-counts.
      const events = await prisma.$queryRaw<Array<{ quantity: string; unit: string }>>(Prisma.sql`
        SELECT e."quantity"::text AS "quantity", e."unit" AS "unit"
        FROM "BillingUsageEvent" e
        WHERE e."organizationId" = ${organizationId}::uuid
          AND e."meter" = ${aggregate.meter}
          AND e."occurredAt" >= ${aggregate.periodStart}
          AND e."occurredAt" < ${aggregate.periodEnd}
          AND NOT (
            e."sourceSystem" = 'analytics-rollup'
            AND EXISTS (
              SELECT 1 FROM "BillingUsageEvent" m
              WHERE m."organizationId" = e."organizationId"
                AND m."meter" = e."meter"
                AND m."occurredAt" = e."occurredAt"
                AND m."sourceSystem" = 'billing-meter-sync'
            )
          )
      `);
      if (events.length === 0) {
        details.push({
          kind: "aggregate_missing_events",
          meter: aggregate.meter,
          periodStart: aggregate.periodStart.toISOString(),
          actual: aggregate.quantity.toString(),
        });
        continue;
      }
      const expected = events.reduce(
        (sum, event) => sum + Number(event.quantity),
        0,
      );
      if (Math.abs(expected - Number(aggregate.quantity)) > 1e-9) {
        details.push({
          kind: "aggregate_mismatch",
          meter: aggregate.meter,
          periodStart: aggregate.periodStart.toISOString(),
          expected: String(expected),
          actual: aggregate.quantity.toString(),
        });
        if (repair) {
          await prisma.billingUsageAggregate.update({
            where: { id: aggregate.id },
            data: { quantity: expected, unit: events[0]?.unit ?? aggregate.unit },
          });
          aggregatesRepaired += 1;
        }
      }
    }

    const status = details.length > 0 ? "DISCREPANCIES_FOUND" : "SUCCEEDED";
    await prisma.billingReconciliationRun.update({
      where: { id: run.id },
      data: {
        status,
        periodsChecked: periods.length,
        discrepancies: details.length,
        eventsRepaired,
        aggregatesChecked,
        aggregatesRepaired,
        detailsJson: details.slice(0, 200) as unknown as Prisma.InputJsonValue,
        completedAt: new Date(),
      },
    });
    return {
      organizationId,
      trigger,
      status,
      periodsChecked: periods.length,
      discrepancies: details.length,
      eventsRepaired,
      aggregatesChecked,
      aggregatesRepaired,
      details: details.slice(0, 200),
      runId: run.id,
    };
  } catch (error) {
    await prisma.billingReconciliationRun
      .update({
        where: { id: run.id },
        data: {
          status: "FAILED",
          errorCode: (error instanceof Error ? error.name : "UnknownError").slice(0, 80),
          discrepancies: details.length,
          eventsRepaired,
          aggregatesChecked,
          aggregatesRepaired,
          detailsJson: details.slice(0, 200) as unknown as Prisma.InputJsonValue,
          completedAt: new Date(),
        },
      })
      .catch(() => undefined);
    throw error;
  }
}
