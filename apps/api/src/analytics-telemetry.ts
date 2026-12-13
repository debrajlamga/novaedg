import { Prisma } from "./generated/prisma/client.js";
import type { PrismaClient } from "./generated/prisma/client.js";

/**
 * Phase 6 Step 1 — bounded telemetry writers.
 *
 * Both writers follow the proxy-analytics pattern: bounded in-memory
 * aggregation flushed on an interval, drop-on-overflow with a counter,
 * never blocking the serving path. Flush failures re-queue the batch
 * (bounded by the pending map cap) and are logged.
 */

export interface TelemetryLogger {
  readonly error: (message: string, fields: Record<string, string | number | boolean>) => void;
}

export interface DnsQueryEvent {
  readonly organizationId: string;
  readonly zoneName: string;
  readonly queryType: string;
  readonly rcode: string;
  readonly timestampMs: number;
}

interface DnsPending {
  organizationId: string;
  zoneName: string;
  bucketAt: Date;
  queryType: string;
  rcode: string;
  queryCount: number;
}

export class DnsAnalyticsWriter {
  private readonly pending = new Map<string, DnsPending>();
  private readonly timer: NodeJS.Timeout;
  private flushInFlight: Promise<boolean> | null = null;
  private accepting = true;
  private dropped = 0;

  constructor(
    private readonly prisma: PrismaClient,
    private readonly logger: TelemetryLogger,
    private readonly options: {
      readonly flushIntervalMs?: number;
      readonly maxPendingKeys?: number;
    } = {},
  ) {
    this.timer = setInterval(() => {
      void this.flush();
    }, options.flushIntervalMs ?? 5_000);
    this.timer.unref();
  }

  record(event: DnsQueryEvent): void {
    if (!this.accepting) return;
    if (
      !event.organizationId ||
      !event.zoneName ||
      event.zoneName.length > 253 ||
      !event.queryType ||
      event.queryType.length > 16 ||
      !event.rcode ||
      event.rcode.length > 16 ||
      !Number.isSafeInteger(event.timestampMs)
    ) {
      this.dropped += 1;
      return;
    }
    const bucketAt = new Date(Math.floor(event.timestampMs / 60_000) * 60_000);
    const key = [
      event.organizationId,
      event.zoneName,
      bucketAt.toISOString(),
      event.queryType,
      event.rcode,
    ].join("\0");
    const current = this.pending.get(key);
    if (current) {
      current.queryCount += 1;
      return;
    }
    const maxPending = this.options.maxPendingKeys ?? 4_096;
    if (this.pending.size >= maxPending) {
      this.dropped += 1;
      if (this.dropped === 1 || this.dropped % 100 === 0) {
        this.logger.error("DNS analytics queue is full; records are being dropped", {
          droppedEvents: this.dropped,
          pendingKeys: this.pending.size,
        });
      }
      return;
    }
    this.pending.set(key, {
      organizationId: event.organizationId,
      zoneName: event.zoneName,
      bucketAt,
      queryType: event.queryType,
      rcode: event.rcode,
      queryCount: 1,
    });
  }

  get droppedEventCount(): number {
    return this.dropped;
  }

  get pendingKeyCount(): number {
    return this.pending.size;
  }

  async flush(): Promise<boolean> {
    if (this.flushInFlight) return this.flushInFlight;
    if (this.pending.size === 0) return true;
    const batch = [...this.pending.entries()];
    this.pending.clear();
    const now = new Date();
    const flushing = (async () => {
      try {
        const values = batch.map(([, row]) => Prisma.sql`(
          ${crypto.randomUUID()}::uuid,
          ${row.organizationId}::uuid,
          ${row.zoneName},
          ${row.bucketAt},
          ${row.queryType},
          ${row.rcode},
          ${BigInt(row.queryCount)},
          ${now}
        )`);
        await this.prisma.$executeRaw(Prisma.sql`
          INSERT INTO "DnsQueryMinute" (
            "id", "organizationId", "zoneName", "bucketAt", "queryType",
            "rcode", "queryCount", "updatedAt"
          )
          VALUES ${Prisma.join(values)}
          ON CONFLICT ("organizationId", "zoneName", "bucketAt", "queryType", "rcode")
          DO UPDATE SET
            "queryCount" = "DnsQueryMinute"."queryCount" + EXCLUDED."queryCount",
            "updatedAt" = EXCLUDED."updatedAt"
        `);
        return true;
      } catch (error) {
        for (const [key, row] of batch) {
          const existing = this.pending.get(key);
          if (existing) existing.queryCount += row.queryCount;
          else this.pending.set(key, row);
        }
        this.logger.error("DNS analytics batch persistence failed", {
          errorType: error instanceof Error ? error.name : "UnknownError",
          batchSize: batch.length,
        });
        return false;
      }
    })().finally(() => {
      if (this.flushInFlight === flushing) this.flushInFlight = null;
    });
    this.flushInFlight = flushing;
    return flushing;
  }

  async close(): Promise<void> {
    this.accepting = false;
    clearInterval(this.timer);
    for (let attempt = 0; this.pending.size > 0 && attempt < 3; attempt += 1) {
      if (this.flushInFlight) await this.flushInFlight;
      const ok = await this.flush();
      if (!ok) await new Promise((resolve) => setTimeout(resolve, 25 * (attempt + 1)));
    }
    if (this.pending.size > 0) {
      this.logger.error("DNS analytics records could not be flushed before shutdown", {
        pendingKeys: this.pending.size,
      });
      this.pending.clear();
    }
  }
}

export interface ApiUsageEvent {
  readonly organizationId: string;
  readonly routeGroup: string;
  readonly method: string;
  readonly statusCode: number;
  readonly latencyMs: number;
  readonly timestampMs: number;
}

interface ApiPending {
  organizationId: string;
  bucketAt: Date;
  routeGroup: string;
  method: string;
  statusClass: string;
  requestCount: number;
  latencyTotalMs: number;
  latencyCount: number;
}

export function statusClassFor(statusCode: number): string {
  if (statusCode >= 200 && statusCode < 300) return "2xx";
  if (statusCode >= 300 && statusCode < 400) return "3xx";
  if (statusCode >= 400 && statusCode < 500) return "4xx";
  if (statusCode >= 500) return "5xx";
  return "1xx";
}

/**
 * Derives a stable, low-cardinality route group from a Fastify route
 * pattern (e.g. `/api/v1/organizations/:organizationId/storage/buckets`
 * → `storage.buckets`). Falls back to the first two path segments.
 */
export function routeGroupFor(routeUrl: string | undefined, url: string): string {
  const pattern = routeUrl ?? url.split("?", 1)[0] ?? "";
  const segments = pattern.split("/").filter((segment) => segment.length > 0);
  const named = segments.filter((segment) => !segment.startsWith(":") && segment !== "*");
  const group = named.slice(0, 3).join(".");
  return (group.length > 0 ? group : "root").slice(0, 128);
}

export class ApiUsageWriter {
  private readonly pending = new Map<string, ApiPending>();
  private readonly timer: NodeJS.Timeout;
  private flushInFlight: Promise<boolean> | null = null;
  private accepting = true;
  private dropped = 0;

  constructor(
    private readonly prisma: PrismaClient,
    private readonly logger: TelemetryLogger,
    private readonly options: {
      readonly flushIntervalMs?: number;
      readonly maxPendingKeys?: number;
    } = {},
  ) {
    this.timer = setInterval(() => {
      void this.flush();
    }, options.flushIntervalMs ?? 5_000);
    this.timer.unref();
  }

  record(event: ApiUsageEvent): void {
    if (!this.accepting) return;
    if (
      !event.organizationId ||
      !event.routeGroup ||
      event.routeGroup.length > 128 ||
      !event.method ||
      event.method.length > 10 ||
      !Number.isInteger(event.statusCode) ||
      !Number.isSafeInteger(event.latencyMs) ||
      event.latencyMs < 0 ||
      !Number.isSafeInteger(event.timestampMs)
    ) {
      this.dropped += 1;
      return;
    }
    const bucketAt = new Date(Math.floor(event.timestampMs / 60_000) * 60_000);
    const statusClass = statusClassFor(event.statusCode);
    const key = [
      event.organizationId,
      bucketAt.toISOString(),
      event.routeGroup,
      event.method,
      statusClass,
    ].join("\0");
    const current = this.pending.get(key);
    if (current) {
      current.requestCount += 1;
      current.latencyTotalMs += event.latencyMs;
      current.latencyCount += 1;
      return;
    }
    const maxPending = this.options.maxPendingKeys ?? 4_096;
    if (this.pending.size >= maxPending) {
      this.dropped += 1;
      if (this.dropped === 1 || this.dropped % 100 === 0) {
        this.logger.error("API usage queue is full; records are being dropped", {
          droppedEvents: this.dropped,
          pendingKeys: this.pending.size,
        });
      }
      return;
    }
    this.pending.set(key, {
      organizationId: event.organizationId,
      bucketAt,
      routeGroup: event.routeGroup,
      method: event.method,
      statusClass,
      requestCount: 1,
      latencyTotalMs: event.latencyMs,
      latencyCount: 1,
    });
  }

  get droppedEventCount(): number {
    return this.dropped;
  }

  get pendingKeyCount(): number {
    return this.pending.size;
  }

  async flush(): Promise<boolean> {
    if (this.flushInFlight) return this.flushInFlight;
    if (this.pending.size === 0) return true;
    const batch = [...this.pending.entries()];
    this.pending.clear();
    const now = new Date();
    const flushing = (async () => {
      try {
        const values = batch.map(([, row]) => Prisma.sql`(
          ${crypto.randomUUID()}::uuid,
          ${row.organizationId}::uuid,
          ${row.bucketAt},
          ${row.routeGroup},
          ${row.method},
          ${row.statusClass},
          ${BigInt(row.requestCount)},
          ${BigInt(row.latencyTotalMs)},
          ${BigInt(row.latencyCount)},
          ${now}
        )`);
        await this.prisma.$executeRaw(Prisma.sql`
          INSERT INTO "ApiUsageMinute" (
            "id", "organizationId", "bucketAt", "routeGroup", "method",
            "statusClass", "requestCount", "latencyTotalMs", "latencyCount",
            "updatedAt"
          )
          VALUES ${Prisma.join(values)}
          ON CONFLICT ("organizationId", "bucketAt", "routeGroup", "method", "statusClass")
          DO UPDATE SET
            "requestCount" = "ApiUsageMinute"."requestCount" + EXCLUDED."requestCount",
            "latencyTotalMs" = "ApiUsageMinute"."latencyTotalMs" + EXCLUDED."latencyTotalMs",
            "latencyCount" = "ApiUsageMinute"."latencyCount" + EXCLUDED."latencyCount",
            "updatedAt" = EXCLUDED."updatedAt"
        `);
        return true;
      } catch (error) {
        for (const [key, row] of batch) {
          const existing = this.pending.get(key);
          if (existing) {
            existing.requestCount += row.requestCount;
            existing.latencyTotalMs += row.latencyTotalMs;
            existing.latencyCount += row.latencyCount;
          } else {
            this.pending.set(key, row);
          }
        }
        this.logger.error("API usage batch persistence failed", {
          errorType: error instanceof Error ? error.name : "UnknownError",
          batchSize: batch.length,
        });
        return false;
      }
    })().finally(() => {
      if (this.flushInFlight === flushing) this.flushInFlight = null;
    });
    this.flushInFlight = flushing;
    return flushing;
  }

  async close(): Promise<void> {
    this.accepting = false;
    clearInterval(this.timer);
    for (let attempt = 0; this.pending.size > 0 && attempt < 3; attempt += 1) {
      if (this.flushInFlight) await this.flushInFlight;
      const ok = await this.flush();
      if (!ok) await new Promise((resolve) => setTimeout(resolve, 25 * (attempt + 1)));
    }
    if (this.pending.size > 0) {
      this.logger.error("API usage records could not be flushed before shutdown", {
        pendingKeys: this.pending.size,
      });
      this.pending.clear();
    }
  }
}

export interface StorageTransferEvent {
  readonly organizationId: string;
  readonly bucketId: string;
  readonly operation: "PUT" | "GET" | "DELETE" | "MULTIPART";
  readonly bytes: number;
  readonly timestampMs: number;
}

interface StoragePending {
  organizationId: string;
  bucketId: string;
  bucketAt: Date;
  operation: string;
  requestCount: number;
  bytesTotal: number;
}

export class StorageTransferWriter {
  private readonly pending = new Map<string, StoragePending>();
  private readonly timer: NodeJS.Timeout;
  private flushInFlight: Promise<boolean> | null = null;
  private accepting = true;
  private dropped = 0;

  constructor(
    private readonly prisma: PrismaClient,
    private readonly logger: TelemetryLogger,
    private readonly options: {
      readonly flushIntervalMs?: number;
      readonly maxPendingKeys?: number;
    } = {},
  ) {
    this.timer = setInterval(() => {
      void this.flush();
    }, options.flushIntervalMs ?? 5_000);
    this.timer.unref();
  }

  record(event: StorageTransferEvent): void {
    if (!this.accepting) return;
    if (
      !event.organizationId ||
      !event.bucketId ||
      !Number.isSafeInteger(event.bytes) ||
      event.bytes < 0 ||
      !Number.isSafeInteger(event.timestampMs)
    ) {
      this.dropped += 1;
      return;
    }
    const bucketAt = new Date(Math.floor(event.timestampMs / 60_000) * 60_000);
    const key = [
      event.organizationId,
      event.bucketId,
      bucketAt.toISOString(),
      event.operation,
    ].join("\0");
    const current = this.pending.get(key);
    if (current) {
      current.requestCount += 1;
      current.bytesTotal += event.bytes;
      return;
    }
    const maxPending = this.options.maxPendingKeys ?? 4_096;
    if (this.pending.size >= maxPending) {
      this.dropped += 1;
      if (this.dropped === 1 || this.dropped % 100 === 0) {
        this.logger.error("Storage transfer queue is full; records are being dropped", {
          droppedEvents: this.dropped,
          pendingKeys: this.pending.size,
        });
      }
      return;
    }
    this.pending.set(key, {
      organizationId: event.organizationId,
      bucketId: event.bucketId,
      bucketAt,
      operation: event.operation,
      requestCount: 1,
      bytesTotal: event.bytes,
    });
  }

  get droppedEventCount(): number {
    return this.dropped;
  }

  get pendingKeyCount(): number {
    return this.pending.size;
  }

  async flush(): Promise<boolean> {
    if (this.flushInFlight) return this.flushInFlight;
    if (this.pending.size === 0) return true;
    const batch = [...this.pending.entries()];
    this.pending.clear();
    const now = new Date();
    const flushing = (async () => {
      try {
        const values = batch.map(([, row]) => Prisma.sql`(
          ${crypto.randomUUID()}::uuid,
          ${row.organizationId}::uuid,
          ${row.bucketId}::uuid,
          ${row.bucketAt},
          ${row.operation},
          ${BigInt(row.requestCount)},
          ${BigInt(row.bytesTotal)},
          ${now}
        )`);
        await this.prisma.$executeRaw(Prisma.sql`
          INSERT INTO "StorageTransferMinute" (
            "id", "organizationId", "bucketId", "bucketAt", "operation",
            "requestCount", "bytesTotal", "updatedAt"
          )
          VALUES ${Prisma.join(values)}
          ON CONFLICT ("organizationId", "bucketId", "bucketAt", "operation")
          DO UPDATE SET
            "requestCount" = "StorageTransferMinute"."requestCount" + EXCLUDED."requestCount",
            "bytesTotal" = "StorageTransferMinute"."bytesTotal" + EXCLUDED."bytesTotal",
            "updatedAt" = EXCLUDED."updatedAt"
        `);
        return true;
      } catch (error) {
        for (const [key, row] of batch) {
          const existing = this.pending.get(key);
          if (existing) {
            existing.requestCount += row.requestCount;
            existing.bytesTotal += row.bytesTotal;
          } else {
            this.pending.set(key, row);
          }
        }
        this.logger.error("Storage transfer batch persistence failed", {
          errorType: error instanceof Error ? error.name : "UnknownError",
          batchSize: batch.length,
        });
        return false;
      }
    })().finally(() => {
      if (this.flushInFlight === flushing) this.flushInFlight = null;
    });
    this.flushInFlight = flushing;
    return flushing;
  }

  async close(): Promise<void> {
    this.accepting = false;
    clearInterval(this.timer);
    for (let attempt = 0; this.pending.size > 0 && attempt < 3; attempt += 1) {
      if (this.flushInFlight) await this.flushInFlight;
      const ok = await this.flush();
      if (!ok) await new Promise((resolve) => setTimeout(resolve, 25 * (attempt + 1)));
    }
    if (this.pending.size > 0) {
      this.logger.error("Storage transfer records could not be flushed before shutdown", {
        pendingKeys: this.pending.size,
      });
      this.pending.clear();
    }
  }
}
