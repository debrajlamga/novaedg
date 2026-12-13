import { performance } from "node:perf_hooks";
import { createPrismaClient } from "./database.js";
import {
  claimNextPersistentJob,
  completePersistentJob,
  renewPersistentJobLease,
} from "./job-queue.js";
import {
  assertQueueWorkerAuthenticated,
  requireQueueWorkerAuthenticated,
} from "./queue-worker-auth.js";
import { getTestDatabaseUrl, verifyTestDatabaseIdentity } from "./test-database-safety.js";

function boundedWorkDuration(): number {
  const raw = process.env.QUEUE_BENCHMARK_WORK_MS ?? "1200";
  if (!/^[1-9]\d*$/.test(raw)) throw new Error("Benchmark work duration must be positive");
  const value = Number(raw);
  if (!Number.isInteger(value) || value < 1_000 || value > 2_000) {
    throw new Error("Benchmark work duration must be between 1000 and 2000 ms");
  }
  return value;
}

function percentile(values: number[], fraction: number): number {
  const sorted = [...values].sort((a, b) => a - b);
  return Number((sorted[Math.max(0, Math.ceil(sorted.length * fraction) - 1)] ?? 0).toFixed(3));
}

async function main(): Promise<void> {
  const workerId = process.env.QUEUE_WORKER_FIXTURE_ID;
  const token = process.env.QUEUE_WORKER_FIXTURE_TOKEN;
  if (!workerId || !token) throw new Error("Worker fixture credentials are required");
  const databaseUrl = getTestDatabaseUrl();
  const workerDatabaseUrl = new URL(databaseUrl);
  workerDatabaseUrl.searchParams.set("application_name", `queue-worker-${workerId}`);
  const prisma = createPrismaClient(workerDatabaseUrl.toString());
  const credentials = { workerId, token };
  const workMs = boundedWorkDuration();
  const leaseDurationMs = 5_000;
  const claimLatencies: number[] = [];
  const renewalLatencies: number[] = [];
  const cpuStart = process.cpuUsage();
  const startedAt = performance.now();
  let completedJobs = 0;
  let renewalCount = 0;
  let errors = 0;
  await prisma.$connect();
  await verifyTestDatabaseIdentity(prisma, databaseUrl);
  await requireQueueWorkerAuthenticated(prisma, credentials);
  await prisma.$transaction(async (transaction) => {
    await assertQueueWorkerAuthenticated(transaction, credentials);
    await transaction.queueWorkerHeartbeat.upsert({
      where: { id: workerId },
      create: {
        id: workerId,
        status: "RUNNING",
        concurrency: 1,
        activeJobs: 0,
        processId: process.pid,
      },
      update: {
        status: "RUNNING",
        concurrency: 1,
        activeJobs: 0,
        processId: process.pid,
        lastHeartbeatAt: new Date(),
      },
    });
  });
  process.stdout.write(`${JSON.stringify({
    kind: "M171_WORKER_BENCHMARK_READY",
    workerId,
    processId: process.pid,
  })}\n`);

  while (true) {
    const claimStartedAt = performance.now();
    const job = await claimNextPersistentJob(prisma, credentials, leaseDurationMs);
    if (!job) break;
    claimLatencies.push(performance.now() - claimStartedAt);
    let leaseLost = false;
    let renewalPending: Promise<void> | undefined;
    const renewal = setInterval(() => {
      if (renewalPending) return;
      renewalPending = (async () => {
        const renewStartedAt = performance.now();
        try {
          const renewed = await renewPersistentJobLease(
            prisma,
            credentials,
            job,
            leaseDurationMs,
          );
          renewalLatencies.push(performance.now() - renewStartedAt);
          renewalCount += 1;
          if (!renewed) leaseLost = true;
        } catch {
          errors += 1;
          leaseLost = true;
        }
      })().finally(() => {
        renewalPending = undefined;
      });
    }, 1_000);
    renewal.unref();
    await new Promise((resolve) => setTimeout(resolve, workMs));
    clearInterval(renewal);
    if (renewalPending) await renewalPending;
    if (leaseLost) {
      errors += 1;
      continue;
    }
    const completed = await completePersistentJob(
      prisma,
      credentials,
      job,
      { workerProcess: workerId },
    );
    if (!completed) {
      errors += 1;
      continue;
    }
    completedJobs += 1;
  }

  const durationMs = performance.now() - startedAt;
  const cpu = process.cpuUsage(cpuStart);
  const cpuMs = (cpu.user + cpu.system) / 1_000;
  const maxRssMiB = process.resourceUsage().maxRSS / 1_024;
  await prisma.$transaction(async (transaction) => {
    await assertQueueWorkerAuthenticated(transaction, credentials);
    await transaction.queueWorkerHeartbeat.updateMany({
      where: { id: workerId, processId: process.pid },
      data: {
        status: "STOPPED",
        activeJobs: 0,
        lastHeartbeatAt: new Date(),
      },
    });
  });
  process.stdout.write(`${JSON.stringify({
    kind: "QUEUE_WORKER_BENCHMARK_RESULT",
    workerId,
    processId: process.pid,
    completedJobs,
    durationMs: Number(durationMs.toFixed(3)),
    throughputJobsPerSecond: Number((completedJobs / (durationMs / 1_000)).toFixed(3)),
    claimLatencyMs: {
      p50: percentile(claimLatencies, 0.5),
      p95: percentile(claimLatencies, 0.95),
      p99: percentile(claimLatencies, 0.99),
    },
    leaseRenewals: renewalCount,
    leaseRenewalLatencyMs: {
      p50: percentile(renewalLatencies, 0.5),
      p95: percentile(renewalLatencies, 0.95),
      p99: percentile(renewalLatencies, 0.99),
    },
    cpuMs: Number(cpuMs.toFixed(3)),
    cpuUtilizationPercent: Number((cpuMs / durationMs * 100).toFixed(2)),
    maxRssMiB: Number(maxRssMiB.toFixed(2)),
    errors,
    retries: 0,
    workDurationMs: workMs,
  })}\n`);
  await prisma.$disconnect();
}

void main().catch((error: unknown) => {
  process.stderr.write(JSON.stringify({
    kind: "M171_WORKER_BENCHMARK_ERROR",
    errorType: error instanceof Error ? error.name : "UnknownError",
  }) + "\n");
  process.exitCode = 1;
});
