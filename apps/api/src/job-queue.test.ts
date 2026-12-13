import assert from "node:assert/strict";
import test from "node:test";
import {
  calculateQueueRetryDelay,
  parseQueueJobPayload,
  QueueExecutionError,
  QueueIdempotencyConflictError,
} from "./job-queue.js";
import { withQueueDatabaseRetry } from "./queue-worker-retry.js";
import {
  createQueueWorkerToken,
  hashQueueWorkerToken,
} from "./queue-worker-auth.js";

test("queue payload validation is type-specific and rejects extra fields", () => {
  assert.deepEqual(
    parseQueueJobPayload("DOMAIN_MONITOR", {
      monitoringJobId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0",
    }),
    { monitoringJobId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0" },
  );
  assert.throws(() => parseQueueJobPayload("DOMAIN_MONITOR", {
    monitoringJobId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0",
    command: "untrusted",
  }));
  assert.throws(() => parseQueueJobPayload("TLS_RENEWAL_DISPATCH", {
    verificationId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0",
  }));
  assert.deepEqual(
    parseQueueJobPayload("NATIVE_STORAGE_REPLICATION", {
      version: 1,
      requestId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0",
      sourceNodeId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0",
      targetNodeId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0",
      organizationId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0",
      applicationId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0",
      objectId: "a".repeat(64),
      operation: "DELETE",
      generation: 2,
      fencingToken: 3,
      bodySha256: "b".repeat(64),
      bodyLength: 0,
    }),
    {
      version: 1,
      requestId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0",
      sourceNodeId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0",
      targetNodeId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0",
      organizationId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0",
      applicationId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0",
      objectId: "a".repeat(64),
      operation: "DELETE",
      generation: 2,
      fencingToken: 3,
      bodySha256: "b".repeat(64),
      bodyLength: 0,
    },
  );
  assert.throws(() => parseQueueJobPayload("NATIVE_STORAGE_REPLICATION", {
    version: 1,
    requestId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0",
    sourceNodeId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0",
    targetNodeId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0",
    organizationId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0",
    applicationId: "2f43ab48-2633-42f3-a960-3ab76cc45ec0",
    objectId: "../../outside",
    operation: "PUT",
    generation: 2,
    fencingToken: 3,
    bodySha256: "b".repeat(64),
    bodyLength: 0,
  }));
});

test("queue retry delay uses bounded exponential backoff and jitter", () => {
  assert.equal(calculateQueueRetryDelay(1, () => 0), 800);
  assert.equal(calculateQueueRetryDelay(1, () => 1), 1_200);
  assert.equal(calculateQueueRetryDelay(10, () => 0.5), 300_000);
  assert.equal(calculateQueueRetryDelay(0, () => 0.5), 1_000);
});

test("queue execution errors explicitly classify retryability", () => {
  const transient = new QueueExecutionError("database_unavailable", true);
  const permanent = new QueueExecutionError("invalid_job_payload", false);
  assert.equal(transient.retryable, true);
  assert.equal(permanent.retryable, false);
  assert.equal(new QueueIdempotencyConflictError().name, "QueueIdempotencyConflictError");
});

test("database retry is bounded and uses exponential jitter", async () => {
  let attempts = 0;
  const delays: number[] = [];
  await assert.rejects(
    withQueueDatabaseRetry(
      async () => {
        attempts += 1;
        throw Object.assign(new Error("database unavailable"), { code: "P1001" });
      },
      {
        maxAttempts: 3,
        baseDelayMs: 100,
        maxDelayMs: 500,
        random: () => 0,
        sleep: async (milliseconds) => {
          delays.push(milliseconds);
        },
      },
    ),
  );
  assert.equal(attempts, 3);
  assert.deepEqual(delays, [80, 160]);

  let permanentAttempts = 0;
  await assert.rejects(
    withQueueDatabaseRetry(
      async () => {
        permanentAttempts += 1;
        throw new Error("permanent application failure");
      },
      { maxAttempts: 4 },
    ),
  );
  assert.equal(permanentAttempts, 1);
});

test("database retry recognizes transient PostgreSQL codes wrapped by Prisma raw-query errors", async () => {
  let attempts = 0;
  const result = await withQueueDatabaseRetry(
    async () => {
      attempts += 1;
      if (attempts === 1) {
        throw Object.assign(new Error("raw query failed"), {
          code: "P2010",
          meta: { code: "57P01" },
        });
      }
      return "recovered";
    },
    { maxAttempts: 3, baseDelayMs: 0, maxDelayMs: 0, sleep: async () => {} },
  );
  assert.equal(result, "recovered");
  assert.equal(attempts, 2);

  let unreachableAttempts = 0;
  const adapterRecovered = await withQueueDatabaseRetry(
    async () => {
      unreachableAttempts += 1;
      if (unreachableAttempts === 1) {
        throw Object.assign(new Error("raw query failed"), {
          code: "P2010",
          meta: {
            driverAdapterError: {
              cause: { kind: "DatabaseNotReachable" },
            },
          },
        });
      }
      return "recovered";
    },
    { maxAttempts: 3, baseDelayMs: 0, maxDelayMs: 0, sleep: async () => {} },
  );
  assert.equal(adapterRecovered, "recovered");
  assert.equal(unreachableAttempts, 2);

  let permanentAttempts = 0;
  await assert.rejects(
    withQueueDatabaseRetry(
      async () => {
        permanentAttempts += 1;
        throw Object.assign(new Error("raw query failed"), {
          code: "P2010",
          meta: { code: "23505" },
        });
      },
      { maxAttempts: 3, baseDelayMs: 0, maxDelayMs: 0, sleep: async () => {} },
    ),
  );
  assert.equal(permanentAttempts, 1);

  let permanentAdapterAttempts = 0;
  await assert.rejects(
    withQueueDatabaseRetry(
      async () => {
        permanentAdapterAttempts += 1;
        throw Object.assign(new Error("raw query failed"), {
          code: "P2010",
          meta: {
            driverAdapterError: {
              cause: { kind: "postgres", code: "42P01" },
            },
          },
        });
      },
      { maxAttempts: 3, baseDelayMs: 0, maxDelayMs: 0, sleep: async () => {} },
    ),
  );
  assert.equal(permanentAdapterAttempts, 1);
});

test("worker credentials are high-entropy and only stored as digests", () => {
  const token = createQueueWorkerToken();
  assert.match(token, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(hashQueueWorkerToken(token).length, 64);
  assert.notEqual(hashQueueWorkerToken(token), token);
  assert.equal(hashQueueWorkerToken(token), hashQueueWorkerToken(token));
});
