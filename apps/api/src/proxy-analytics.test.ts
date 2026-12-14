import assert from "node:assert/strict";
import test from "node:test";
import {
  ProxyAnalyticsWriter,
  type ProxyAnalyticsBucket,
  type ProxyAnalyticsEvent,
  type ProxyAnalyticsLogger,
  type ProxyAnalyticsStorage,
} from "./proxy-analytics.js";

class MemoryAnalyticsStorage implements ProxyAnalyticsStorage {
  readonly batches: ProxyAnalyticsBucket[][] = [];
  deleteCalls: Array<{ before: Date; limit: number }> = [];
  failWrites = 0;
  closeCalls = 0;
  deleteResult = 0;

  async writeBatch(records: readonly ProxyAnalyticsBucket[]): Promise<void> {
    if (this.failWrites > 0) {
      this.failWrites -= 1;
      throw new Error("storage unavailable");
    }
    this.batches.push(records.map((record) => ({ ...record })));
  }

  async deleteExpired(before: Date, limit: number): Promise<number> {
    this.deleteCalls.push({ before, limit });
    return this.deleteResult;
  }

  async close(): Promise<void> {
    this.closeCalls += 1;
  }
}

class MemoryAnalyticsLogger implements ProxyAnalyticsLogger {
  readonly infos: Array<{ message: string; fields: Record<string, string | number | boolean> }> = [];
  readonly errors: Array<{ message: string; fields: Record<string, string | number | boolean> }> = [];

  info(message: string, fields: Record<string, string | number | boolean>): void {
    this.infos.push({ message, fields });
  }

  error(message: string, fields: Record<string, string | number | boolean>): void {
    this.errors.push({ message, fields });
  }
}

const baseEvent: ProxyAnalyticsEvent = {
  organizationId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  applicationId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
  hostname: "app.example.test",
  method: "GET",
  statusCode: 200,
  cacheStatus: "MISS",
  timestampMs: Date.UTC(2026, 11, 2, 12, 34, 56),
  incomingBytes: 12,
  outgoingBytes: 180,
  originLatencyMs: 42,
  processingLatencyMs: 45,
};

function makeWriter(
  storage: MemoryAnalyticsStorage,
  logger: MemoryAnalyticsLogger,
  options: ConstructorParameters<typeof ProxyAnalyticsWriter>[2] = {},
): ProxyAnalyticsWriter {
  return new ProxyAnalyticsWriter(storage, logger, {
    flushIntervalMs: 60_000,
    retentionCleanupIntervalMs: 60_000,
    ...options,
  });
}

test("analytics writer batches minute aggregates without retaining request details", async () => {
  const storage = new MemoryAnalyticsStorage();
  const logger = new MemoryAnalyticsLogger();
  const writer = makeWriter(storage, logger);

  writer.record(baseEvent);
  writer.record({
    ...baseEvent,
    timestampMs: baseEvent.timestampMs + 2_000,
    incomingBytes: 4,
    outgoingBytes: 20,
    originLatencyMs: null,
    processingLatencyMs: 8,
  });
  assert.equal(writer.pendingBucketCount, 1);
  assert.equal(await writer.flush(), true);

  assert.equal(storage.batches.length, 1);
  const persisted = storage.batches[0]?.[0];
  assert.ok(persisted);
  const { id, ...aggregate } = persisted;
  assert.match(id, /^[0-9a-f-]{36}$/i);
  assert.deepEqual(aggregate, {
    organizationId: baseEvent.organizationId,
    applicationId: baseEvent.applicationId,
    bucketAt: new Date(Date.UTC(2026, 11, 2, 12, 34)),
    hostname: baseEvent.hostname,
    method: "GET",
    statusCode: 200,
    cacheStatus: "MISS",
    requestCount: 2,
    incomingBytes: 16,
    outgoingBytes: 200,
    originLatencyTotalMs: 42,
    originLatencyCount: 1,
    processingLatencyTotalMs: 53,
    processingLatencyCount: 2,
    // 45ms -> bucket (25,50] index 5; 8ms -> bucket (5,10] index 3.
    processingLatencyBuckets: [0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
  });
  assert.equal(Object.keys(persisted).includes("requestTarget"), false);
  await writer.close();
  assert.equal(storage.closeCalls, 1);
});

test("analytics writer bounds unique pending buckets and reports dropped events", async () => {
  const storage = new MemoryAnalyticsStorage();
  const logger = new MemoryAnalyticsLogger();
  const writer = makeWriter(storage, logger, { maxPendingBuckets: 1 });

  writer.record(baseEvent);
  writer.record({ ...baseEvent, method: "HEAD" });

  assert.equal(writer.pendingBucketCount, 1);
  assert.equal(writer.droppedEventCount, 1);
  assert.equal(logger.errors.some((entry) => entry.message.includes("queue is full")), true);
  await writer.close();
  assert.equal(storage.batches[0]?.[0]?.requestCount, 1);
});

test("analytics writer requeues failed batches and flushes them on retry", async () => {
  const storage = new MemoryAnalyticsStorage();
  const logger = new MemoryAnalyticsLogger();
  const writer = makeWriter(storage, logger);
  storage.failWrites = 1;
  writer.record(baseEvent);

  assert.equal(await writer.flush(), false);
  assert.equal(writer.pendingBucketCount, 1);
  assert.equal(await writer.flush(), true);
  assert.equal(storage.batches.length, 1);
  assert.equal(storage.batches[0]?.[0]?.requestCount, 1);
  assert.equal(logger.errors.some((entry) => entry.message.includes("persistence failed")), true);
  await writer.close();
});

test("analytics writer rejects invalid records and bounds retention cleanup", async () => {
  const storage = new MemoryAnalyticsStorage();
  const logger = new MemoryAnalyticsLogger();
  storage.deleteResult = 2;
  const writer = makeWriter(storage, logger, {
    retentionDays: 30,
    retentionBatchSize: 2,
    retentionMaxBatches: 2,
  });
  writer.record({ ...baseEvent, statusCode: 99 });
  await writer.close();

  assert.equal(writer.droppedEventCount, 1);
  assert.equal(storage.deleteCalls.length, 2);
  assert.equal(storage.deleteCalls.every((call) => call.limit === 2), true);
  assert.equal(storage.closeCalls, 1);
});
