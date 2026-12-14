import { randomUUID } from "node:crypto";
import { Prisma } from "./generated/prisma/client.js";
import type { PrismaClient } from "./generated/prisma/client.js";
import {
  emptyLatencyHistogram,
  latencyBucketIndex,
  mergeLatencyHistograms,
} from "./latency-histogram.js";

export type ProxyAnalyticsCacheStatus =
  | "HIT"
  | "MISS"
  | "BYPASS"
  | "EXPIRED";

export interface ProxyAnalyticsEvent {
  readonly organizationId: string;
  readonly applicationId: string;
  readonly hostname: string;
  readonly method: string;
  readonly statusCode: number;
  readonly cacheStatus: ProxyAnalyticsCacheStatus;
  readonly timestampMs: number;
  readonly incomingBytes: number;
  readonly outgoingBytes: number;
  readonly originLatencyMs: number | null;
  readonly processingLatencyMs: number;
}

export interface ProxyAnalyticsSink {
  record(event: ProxyAnalyticsEvent): void;
}

export interface ProxyAnalyticsBucket {
  readonly id: string;
  readonly organizationId: string;
  readonly applicationId: string;
  readonly bucketAt: Date;
  readonly hostname: string;
  readonly method: string;
  readonly statusCode: number;
  readonly cacheStatus: ProxyAnalyticsCacheStatus;
  readonly requestCount: number;
  readonly incomingBytes: number;
  readonly outgoingBytes: number;
  readonly originLatencyTotalMs: number;
  readonly originLatencyCount: number;
  readonly processingLatencyTotalMs: number;
  readonly processingLatencyCount: number;
  /** Prompt 10 (L-04): fixed-bucket processing-latency counts. */
  readonly processingLatencyBuckets: readonly number[];
}

export interface ProxyAnalyticsStorage {
  writeBatch(records: readonly ProxyAnalyticsBucket[]): Promise<void>;
  deleteExpired(before: Date, limit: number): Promise<number>;
  close(): Promise<void>;
}

export interface ProxyAnalyticsLogger {
  readonly info: (message: string, fields: Record<string, string | number | boolean>) => void;
  readonly error: (message: string, fields: Record<string, string | number | boolean>) => void;
}

export class PrismaProxyAnalyticsStorage implements ProxyAnalyticsStorage {
  constructor(private readonly prisma: PrismaClient) {}

  async writeBatch(records: readonly ProxyAnalyticsBucket[]): Promise<void> {
    if (records.length === 0) return;
    const updatedAt = new Date();
    const values = records.map((record) => Prisma.sql`(
      ${record.id}::uuid,
      ${record.organizationId}::uuid,
      ${record.applicationId}::uuid,
      ${record.bucketAt},
      ${record.hostname},
      ${record.method},
      ${record.statusCode},
      ${record.cacheStatus},
      ${BigInt(record.requestCount)},
      ${BigInt(record.incomingBytes)},
      ${BigInt(record.outgoingBytes)},
      ${BigInt(record.originLatencyTotalMs)},
      ${BigInt(record.originLatencyCount)},
      ${BigInt(record.processingLatencyTotalMs)},
      ${BigInt(record.processingLatencyCount)},
      ${record.processingLatencyBuckets.map((count) => BigInt(count))},
      ${updatedAt}
    )`);
    await this.prisma.$executeRaw(Prisma.sql`
      INSERT INTO "ProxyTrafficMinute" (
        "id", "organizationId", "proxyApplicationId", "bucketAt", "hostname",
        "method", "statusCode", "cacheStatus", "requestCount", "incomingBytes",
        "outgoingBytes", "originLatencyTotalMs", "originLatencyCount",
        "processingLatencyTotalMs", "processingLatencyCount",
        "processingLatencyBuckets", "updatedAt"
      )
      VALUES ${Prisma.join(values)}
      ON CONFLICT (
        "organizationId", "proxyApplicationId", "bucketAt", "hostname",
        "method", "statusCode", "cacheStatus"
      )
      DO UPDATE SET
        "requestCount" = "ProxyTrafficMinute"."requestCount" + EXCLUDED."requestCount",
        "incomingBytes" = "ProxyTrafficMinute"."incomingBytes" + EXCLUDED."incomingBytes",
        "outgoingBytes" = "ProxyTrafficMinute"."outgoingBytes" + EXCLUDED."outgoingBytes",
        "originLatencyTotalMs" = "ProxyTrafficMinute"."originLatencyTotalMs" + EXCLUDED."originLatencyTotalMs",
        "originLatencyCount" = "ProxyTrafficMinute"."originLatencyCount" + EXCLUDED."originLatencyCount",
        "processingLatencyTotalMs" = "ProxyTrafficMinute"."processingLatencyTotalMs" + EXCLUDED."processingLatencyTotalMs",
        "processingLatencyCount" = "ProxyTrafficMinute"."processingLatencyCount" + EXCLUDED."processingLatencyCount",
        "processingLatencyBuckets" = (
          SELECT COALESCE(array_agg(COALESCE(t.a, 0) + COALESCE(e.b, 0) ORDER BY COALESCE(t.idx, e.idx)), '{}'::bigint[])
          FROM unnest("ProxyTrafficMinute"."processingLatencyBuckets") WITH ORDINALITY AS t(a, idx)
          FULL JOIN unnest(EXCLUDED."processingLatencyBuckets") WITH ORDINALITY AS e(b, idx)
            ON t.idx = e.idx
        ),
        "updatedAt" = EXCLUDED."updatedAt"
    `);
  }

  async deleteExpired(before: Date, limit: number): Promise<number> {
    // Phase 6 Step 1 retention guard: a minute row may only be deleted
    // once its hour has been rolled up into ProxyTrafficRollup. Minutes
    // whose hour has no rollup yet are retained regardless of age, so
    // retention can never destroy un-aggregated source data.
    return this.prisma.$executeRaw(Prisma.sql`
      DELETE FROM "ProxyTrafficMinute"
      WHERE "id" IN (
        SELECT m."id"
        FROM "ProxyTrafficMinute" m
        WHERE m."bucketAt" < ${before}
          AND EXISTS (
            SELECT 1
            FROM "ProxyTrafficRollup" r
            WHERE r."organizationId" = m."organizationId"
              AND r."proxyApplicationId" = m."proxyApplicationId"
              AND r."granularity" = 'HOUR'
              AND r."periodStart" = date_trunc('hour', m."bucketAt")
          )
        ORDER BY m."bucketAt" ASC
        LIMIT ${limit}
      )
    `);
  }

  async close(): Promise<void> {
    await this.prisma.$disconnect();
  }
}

type PendingBucket = {
  -readonly [Key in keyof Omit<ProxyAnalyticsBucket, "id">]: Omit<
    ProxyAnalyticsBucket,
    "id"
  >[Key];
} & { readonly key: string };

export interface ProxyAnalyticsWriterOptions {
  readonly flushIntervalMs?: number;
  readonly maxPendingBuckets?: number;
  readonly maxBatchSize?: number;
  readonly shutdownAttempts?: number;
  readonly retentionDays?: number;
  readonly retentionCleanupIntervalMs?: number;
  readonly retentionBatchSize?: number;
  readonly retentionMaxBatches?: number;
}

const allowedMethods = new Set([
  "GET",
  "HEAD",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "OPTIONS",
  "OTHER",
]);
const allowedCacheStatuses = new Set<ProxyAnalyticsCacheStatus>([
  "HIT",
  "MISS",
  "BYPASS",
  "EXPIRED",
]);

function safeNonNegativeInteger(value: number): boolean {
  return Number.isSafeInteger(value) && value >= 0;
}

function validEvent(event: ProxyAnalyticsEvent): boolean {
  return event.organizationId.length > 0 &&
    event.applicationId.length > 0 &&
    event.hostname.length > 0 &&
    event.hostname.length <= 253 &&
    allowedMethods.has(event.method) &&
    Number.isInteger(event.statusCode) &&
    event.statusCode >= 100 &&
    event.statusCode <= 599 &&
    allowedCacheStatuses.has(event.cacheStatus) &&
    Number.isSafeInteger(event.timestampMs) &&
    safeNonNegativeInteger(event.incomingBytes) &&
    safeNonNegativeInteger(event.outgoingBytes) &&
    (event.originLatencyMs === null ||
      safeNonNegativeInteger(event.originLatencyMs)) &&
    safeNonNegativeInteger(event.processingLatencyMs);
}

function bucketKey(bucket: Omit<ProxyAnalyticsBucket, "id">): string {
  return JSON.stringify([
    bucket.organizationId,
    bucket.applicationId,
    bucket.bucketAt.toISOString(),
    bucket.hostname,
    bucket.method,
    bucket.statusCode,
    bucket.cacheStatus,
  ]);
}

function mergeBucket(target: PendingBucket, source: PendingBucket): void {
  target.requestCount += source.requestCount;
  target.incomingBytes += source.incomingBytes;
  target.outgoingBytes += source.outgoingBytes;
  target.originLatencyTotalMs += source.originLatencyTotalMs;
  target.originLatencyCount += source.originLatencyCount;
  target.processingLatencyTotalMs += source.processingLatencyTotalMs;
  target.processingLatencyCount += source.processingLatencyCount;
  target.processingLatencyBuckets = mergeLatencyHistograms(
    target.processingLatencyBuckets,
    source.processingLatencyBuckets,
  );
}

function storedBucket(bucket: PendingBucket): ProxyAnalyticsBucket {
  return {
    id: randomUUID(),
    organizationId: bucket.organizationId,
    applicationId: bucket.applicationId,
    bucketAt: bucket.bucketAt,
    hostname: bucket.hostname,
    method: bucket.method,
    statusCode: bucket.statusCode,
    cacheStatus: bucket.cacheStatus,
    requestCount: bucket.requestCount,
    incomingBytes: bucket.incomingBytes,
    outgoingBytes: bucket.outgoingBytes,
    originLatencyTotalMs: bucket.originLatencyTotalMs,
    originLatencyCount: bucket.originLatencyCount,
    processingLatencyTotalMs: bucket.processingLatencyTotalMs,
    processingLatencyCount: bucket.processingLatencyCount,
    processingLatencyBuckets: [...bucket.processingLatencyBuckets],
  };
}

export class ProxyAnalyticsWriter implements ProxyAnalyticsSink {
  private readonly pending = new Map<string, PendingBucket>();
  private readonly flushIntervalMs: number;
  private readonly maxPendingBuckets: number;
  private readonly maxBatchSize: number;
  private readonly shutdownAttempts: number;
  private readonly retentionDays: number;
  private readonly retentionCleanupIntervalMs: number;
  private readonly retentionBatchSize: number;
  private readonly retentionMaxBatches: number;
  private flushTimer: NodeJS.Timeout;
  private retentionTimer: NodeJS.Timeout;
  private flushInFlight: Promise<boolean> | null = null;
  private retentionInFlight: Promise<void> | null = null;
  private accepting = true;
  private droppedEvents = 0;

  constructor(
    private readonly storage: ProxyAnalyticsStorage,
    private readonly logger: ProxyAnalyticsLogger,
    options: ProxyAnalyticsWriterOptions = {},
  ) {
    this.flushIntervalMs = options.flushIntervalMs ?? 1_000;
    this.maxPendingBuckets = options.maxPendingBuckets ?? 4_096;
    this.maxBatchSize = options.maxBatchSize ?? 500;
    this.shutdownAttempts = options.shutdownAttempts ?? 3;
    this.retentionDays = options.retentionDays ?? 90;
    this.retentionCleanupIntervalMs =
      options.retentionCleanupIntervalMs ?? 6 * 60 * 60 * 1_000;
    this.retentionBatchSize = options.retentionBatchSize ?? 1_000;
    this.retentionMaxBatches = options.retentionMaxBatches ?? 20;

    if (
      !safeNonNegativeInteger(this.flushIntervalMs) ||
      this.flushIntervalMs === 0 ||
      !safeNonNegativeInteger(this.maxPendingBuckets) ||
      this.maxPendingBuckets === 0 ||
      !safeNonNegativeInteger(this.maxBatchSize) ||
      this.maxBatchSize === 0 ||
      !safeNonNegativeInteger(this.shutdownAttempts) ||
      this.shutdownAttempts === 0 ||
      !safeNonNegativeInteger(this.retentionDays) ||
      this.retentionDays === 0 ||
      this.retentionDays > 3_650 ||
      !safeNonNegativeInteger(this.retentionCleanupIntervalMs) ||
      this.retentionCleanupIntervalMs === 0 ||
      !safeNonNegativeInteger(this.retentionBatchSize) ||
      this.retentionBatchSize === 0 ||
      !safeNonNegativeInteger(this.retentionMaxBatches) ||
      this.retentionMaxBatches === 0
    ) {
      throw new Error("Proxy analytics writer limits must be positive integers");
    }

    this.flushTimer = setInterval(() => {
      void this.flush();
    }, this.flushIntervalMs);
    this.flushTimer.unref();
    this.retentionTimer = setInterval(() => {
      void this.cleanupRetention();
    }, this.retentionCleanupIntervalMs);
    this.retentionTimer.unref();
    void this.cleanupRetention();
  }

  record(event: ProxyAnalyticsEvent): void {
    if (!this.accepting) return;
    if (!validEvent(event)) {
      this.logger.error("Invalid proxy analytics event was dropped", {
        droppedEvents: ++this.droppedEvents,
      });
      return;
    }

    const bucketAt = new Date(
      Math.floor(event.timestampMs / 60_000) * 60_000,
    );
    const bucket = {
      organizationId: event.organizationId,
      applicationId: event.applicationId,
      bucketAt,
      hostname: event.hostname,
      method: event.method,
      statusCode: event.statusCode,
      cacheStatus: event.cacheStatus,
      requestCount: 1,
      incomingBytes: event.incomingBytes,
      outgoingBytes: event.outgoingBytes,
      originLatencyTotalMs: event.originLatencyMs ?? 0,
      originLatencyCount: event.originLatencyMs === null ? 0 : 1,
      processingLatencyTotalMs: event.processingLatencyMs,
      processingLatencyCount: 1,
      processingLatencyBuckets: (() => {
        const histogram = emptyLatencyHistogram();
        histogram[latencyBucketIndex(event.processingLatencyMs)] = 1;
        return histogram;
      })(),
    };
    const key = bucketKey(bucket);
    const current = this.pending.get(key);
    if (current) {
      mergeBucket(current, { ...bucket, key });
      return;
    }
    if (this.pending.size >= this.maxPendingBuckets) {
      this.droppedEvents += 1;
      if (this.droppedEvents === 1 || this.droppedEvents % 100 === 0) {
        this.logger.error("Proxy analytics queue is full; records are being dropped", {
          droppedEvents: this.droppedEvents,
          pendingBuckets: this.pending.size,
        });
      }
      return;
    }
    this.pending.set(key, { ...bucket, key });
  }

  get pendingBucketCount(): number {
    return this.pending.size;
  }

  get droppedEventCount(): number {
    return this.droppedEvents;
  }

  async flush(): Promise<boolean> {
    if (this.flushInFlight) return this.flushInFlight;
    if (this.pending.size === 0) return true;

    const batch = [...this.pending.entries()].slice(0, this.maxBatchSize);
    for (const [key] of batch) this.pending.delete(key);
    const records = batch.map(([, bucket]) => storedBucket(bucket));

    const flushing = Promise.resolve()
      .then(() => this.storage.writeBatch(records))
      .then(() => true)
      .catch((error: unknown) => {
        for (const [, bucket] of batch) {
          const existing = this.pending.get(bucket.key);
          if (existing) mergeBucket(existing, bucket);
          else this.pending.set(bucket.key, { ...bucket });
        }
        this.logger.error("Proxy analytics batch persistence failed", {
          errorType: error instanceof Error ? error.name : "UnknownError",
          batchSize: records.length,
          pendingBuckets: this.pending.size,
        });
        return false;
      })
      .finally(() => {
        if (this.flushInFlight === flushing) this.flushInFlight = null;
      });
    this.flushInFlight = flushing;
    return flushing;
  }

  async close(): Promise<void> {
    this.accepting = false;
    clearInterval(this.flushTimer);
    clearInterval(this.retentionTimer);
    await this.retentionInFlight;

    for (let attempt = 0; this.pending.size > 0 &&
      attempt < this.shutdownAttempts; attempt += 1) {
      if (this.flushInFlight) await this.flushInFlight;
      const succeeded = await this.flush();
      if (!succeeded && attempt + 1 < this.shutdownAttempts) {
        await new Promise((resolve) => setTimeout(resolve, 25 * (attempt + 1)));
      }
    }
    if (this.pending.size > 0) {
      this.logger.error("Proxy analytics records could not be flushed before shutdown", {
        pendingBuckets: this.pending.size,
      });
      this.pending.clear();
    }
    await this.storage.close();
  }

  private async cleanupRetention(): Promise<void> {
    if (this.retentionInFlight) return this.retentionInFlight;
    const cleanup = (async () => {
      const before = new Date(
        Date.now() - this.retentionDays * 24 * 60 * 60 * 1_000,
      );
      let deleted = 0;
      try {
        for (let batch = 0; batch < this.retentionMaxBatches; batch += 1) {
          const removed = await this.storage.deleteExpired(
            before,
            this.retentionBatchSize,
          );
          deleted += removed;
          if (removed < this.retentionBatchSize) break;
        }
        if (deleted > 0) {
          this.logger.info("Expired proxy analytics aggregates were removed", {
            deletedRecords: deleted,
          });
        }
      } catch (error) {
        this.logger.error("Proxy analytics retention cleanup failed", {
          errorType: error instanceof Error ? error.name : "UnknownError",
          deletedRecords: deleted,
        });
      }
    })().finally(() => {
      if (this.retentionInFlight === cleanup) this.retentionInFlight = null;
    });
    this.retentionInFlight = cleanup;
    return cleanup;
  }
}
