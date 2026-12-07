import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { performance } from "node:perf_hooks";
import test from "node:test";
import { createPrismaClient } from "./database.js";
import {
  claimNextPersistentJob,
  completePersistentJob,
  enqueuePersistentJob,
  failPersistentJob,
  QueueExecutionError,
  recoverExpiredPersistentJobs,
} from "./job-queue.js";
import {
  getTestDatabaseUrl,
  verifyTestDatabaseIdentity,
} from "./test-database-safety.js";
import {
  issueQueueWorkerIdentity,
  revokeQueueWorkerIdentity,
  type QueueWorkerCredentials,
} from "./queue-worker-auth.js";

function boundedInteger(name: string, fallback: number, maximum: number): number {
  const raw = process.env[name];
  if (raw === undefined) return fallback;
  if (!/^[1-9]\d*$/.test(raw)) throw new Error(`${name} must be a positive integer`);
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value > maximum) {
    throw new Error(`${name} must not exceed ${maximum}`);
  }
  return value;
}

function latencySummary(values: number[]) {
  const sorted = [...values].sort((a, b) => a - b);
  const percentile = (fraction: number) =>
    sorted[Math.max(0, Math.ceil(sorted.length * fraction) - 1)] ?? 0;
  return {
    p50Ms: Number(percentile(0.5).toFixed(3)),
    p95Ms: Number(percentile(0.95).toFixed(3)),
    p99Ms: Number(percentile(0.99).toFixed(3)),
  };
}

const jobCount = boundedInteger("M17_PERF_JOBS", 100, 250);
const consumerCount = boundedInteger("M17_PERF_CONSUMERS", 2, 4);

test("bounded PostgreSQL queue throughput and recovery measurements", {
  timeout: 120_000,
}, async () => {
  const databaseUrl = getTestDatabaseUrl();
  const clients = Array.from({ length: consumerCount }, () =>
    createPrismaClient(databaseUrl));
  const primary = clients[0]!;
  const organizationId = randomUUID();
  let organizationCreated = false;
  let workerCredentials: QueueWorkerCredentials | undefined;
  let workerId: string | undefined;

  try {
    await Promise.all(clients.map((client) => client.$connect()));
    await Promise.all(
      clients.map((client) => verifyTestDatabaseIdentity(client, databaseUrl)),
    );
    await verifyTestDatabaseIdentity(primary, databaseUrl);
    await primary.organization.create({
      data: {
        id: organizationId,
        name: "M17 queue performance",
        slug: `m17-perf-${randomUUID().slice(0, 8)}`,
      },
    });
    organizationCreated = true;
    const issuedWorker = await issueQueueWorkerIdentity(
      primary,
      `m17-performance-${randomUUID().slice(0, 8)}`,
    );
    workerCredentials = {
      workerId: issuedWorker.workerId,
      token: issuedWorker.token,
    };
    workerId = issuedWorker.workerId;

    const cpuStart = process.cpuUsage();
    const enqueueLatencies: number[] = [];
    let nextJob = 0;
    const enqueueStartedAt = performance.now();
    await Promise.all(clients.map(async () => {
      while (nextJob < jobCount) {
        const index = nextJob++;
        const operationStartedAt = performance.now();
        const result = await enqueuePersistentJob(primary, {
          organizationId,
          jobType: "DOMAIN_MONITOR",
          payload: { monitoringJobId: randomUUID() },
          idempotencyKey: `m17-perf:${organizationId}:${index}`,
          priority: 10,
        });
        assert.equal(result.created, true);
        enqueueLatencies.push(performance.now() - operationStartedAt);
      }
    }));
    const enqueueDurationMs = performance.now() - enqueueStartedAt;

    const claimLatencies: number[] = [];
    let processedJobs = 0;
    const processingStartedAt = performance.now();
    await Promise.all(clients.map(async (client) => {
      while (true) {
        const claimStartedAt = performance.now();
        const job = await claimNextPersistentJob(
          client,
          workerCredentials!,
          30_000,
        );
        if (!job) break;
        claimLatencies.push(performance.now() - claimStartedAt);
        assert.equal(
          await completePersistentJob(client, workerCredentials!, job, { processed: true }),
          true,
        );
        processedJobs += 1;
      }
    }));
    const processingDurationMs = performance.now() - processingStartedAt;
    assert.equal(processedJobs, jobCount);

    const retryJob = await enqueuePersistentJob(primary, {
      organizationId,
      jobType: "DOMAIN_MONITOR",
      payload: { monitoringJobId: randomUUID() },
      idempotencyKey: `m17-perf:${organizationId}:retry`,
      maxAttempts: 2,
      priority: 10,
    });
    const retryStartedAt = performance.now();
    const firstAttempt = await claimNextPersistentJob(primary, workerCredentials!, 30_000);
    assert.equal(firstAttempt?.id, retryJob.job.id);
    assert.equal(
      await failPersistentJob(
        primary,
        workerCredentials!,
        firstAttempt!,
        new QueueExecutionError("m17_performance_retry", true),
      ),
      "RETRY_SCHEDULED",
    );
    await verifyTestDatabaseIdentity(primary, databaseUrl);
    await primary.persistentJob.update({
      where: { id: retryJob.job.id },
      data: { availableAt: new Date(Date.now() - 1_000) },
    });
    const secondAttempt = await claimNextPersistentJob(primary, workerCredentials!, 30_000);
    assert.equal(secondAttempt?.id, retryJob.job.id);
    assert.equal(
      await failPersistentJob(
        primary,
        workerCredentials!,
        secondAttempt!,
        new QueueExecutionError("m17_performance_retry", true),
      ),
      "DEAD_LETTER",
    );
    const retryDurationMs = performance.now() - retryStartedAt;

    const expiredJob = await enqueuePersistentJob(primary, {
      organizationId,
      jobType: "DOMAIN_MONITOR",
      payload: { monitoringJobId: randomUUID() },
      idempotencyKey: `m17-perf:${organizationId}:expired`,
    });
    const expiredAttempt = await claimNextPersistentJob(
      primary,
      workerCredentials!,
      30_000,
    );
    assert.equal(expiredAttempt?.id, expiredJob.job.id);
    await verifyTestDatabaseIdentity(primary, databaseUrl);
    await primary.persistentJob.update({
      where: { id: expiredJob.job.id },
      data: { leaseUntil: new Date(Date.now() - 1_000) },
    });
    const recoveryStartedAt = performance.now();
    assert.equal(await recoverExpiredPersistentJobs(primary, workerCredentials!), 1);
    const leaseRecoveryDurationMs = performance.now() - recoveryStartedAt;
    await verifyTestDatabaseIdentity(primary, databaseUrl);
    await primary.persistentJob.update({
      where: { id: expiredJob.job.id },
      data: { availableAt: new Date(Date.now() - 1_000) },
    });
    const recovered = await claimNextPersistentJob(
      primary,
      workerCredentials!,
      30_000,
    );
    assert.equal(recovered?.id, expiredJob.job.id);
    assert.equal(await completePersistentJob(primary, workerCredentials!, recovered!, { recovered: true }), true);

    const [databaseMetrics] = await primary.$queryRaw<Array<{
      connections: number;
      waitingSessions: number;
      databaseBytes: bigint;
      lockCount: number;
    }>>`
      SELECT
        count(*)::int AS connections,
        count(*) FILTER (WHERE wait_event_type = 'Lock')::int AS "waitingSessions",
        pg_database_size(current_database()) AS "databaseBytes",
        (
          SELECT count(*)::int
          FROM pg_locks
          WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database())
        ) AS "lockCount"
      FROM pg_stat_activity
      WHERE datname = current_database()
        AND backend_type = 'client backend'
    `;
    assert.ok(databaseMetrics);
    const cpu = process.cpuUsage(cpuStart);
    const processingSeconds = processingDurationMs / 1_000;
    const enqueueSeconds = enqueueDurationMs / 1_000;
    const maxRssMiB = process.resourceUsage().maxRSS / 1_024;
    const pendingJobs = await primary.persistentJob.count({
      where: {
        organizationId,
        status: { in: ["QUEUED", "RUNNING", "RETRY_SCHEDULED"] },
      },
    });
    assert.equal(pendingJobs, 0);

    process.stdout.write(`${JSON.stringify({
      kind: "M17_QUEUE_PERFORMANCE",
      workload: {
        jobs: jobCount,
        consumers: consumerCount,
        maximumJobs: 250,
        maximumConsumers: 4,
      },
      enqueue: {
        throughputPerSecond: Number((jobCount / enqueueSeconds).toFixed(2)),
        durationMs: Number(enqueueDurationMs.toFixed(3)),
        ...latencySummary(enqueueLatencies),
      },
      processing: {
        completed: processedJobs,
        throughputPerSecond: Number((processedJobs / processingSeconds).toFixed(2)),
        durationMs: Number(processingDurationMs.toFixed(3)),
        claimLatency: latencySummary(claimLatencies),
      },
      retry: {
        retryAndDeadLetterDurationMs: Number(retryDurationMs.toFixed(3)),
        maximumAttempts: 2,
        backoffWaitSkippedForBoundedMeasurement: true,
      },
      recovery: {
        leaseRecoveryDurationMs: Number(leaseRecoveryDurationMs.toFixed(3)),
        expiredLeaseRecovered: true,
        requiresWorkerRestartSimulation: false,
      },
      resources: {
        harnessProcessCpuUserMs: Number((cpu.user / 1_000).toFixed(3)),
        harnessProcessCpuSystemMs: Number((cpu.system / 1_000).toFixed(3)),
        benchmarkProcessMaxRssMiB: Number(maxRssMiB.toFixed(2)),
        databaseConnections: databaseMetrics.connections,
        databaseWaitingSessions: databaseMetrics.waitingSessions,
        databaseLocks: databaseMetrics.lockCount,
        databaseSizeMiB: Number(
          (Number(databaseMetrics.databaseBytes) / (1024 * 1024)).toFixed(2),
        ),
      },
      backlogAfterProcessing: pendingJobs,
    })}\n`);
  } finally {
    if (workerId) {
      await verifyTestDatabaseIdentity(primary, databaseUrl);
      await revokeQueueWorkerIdentity(primary, workerId);
    }
    if (organizationCreated) {
      await verifyTestDatabaseIdentity(primary, databaseUrl);
      await primary.organization.delete({ where: { id: organizationId } });
    }
    await Promise.all(clients.map((client) => client.$disconnect()));
  }
});
