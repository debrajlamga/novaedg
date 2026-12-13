import { createPrismaClient } from "./database.js";
import {
  claimNextPersistentJob,
  completePersistentJob,
  renewPersistentJobLease,
} from "./job-queue.js";
import { requireQueueWorkerAuthenticated } from "./queue-worker-auth.js";
import { getTestDatabaseUrl, verifyTestDatabaseIdentity } from "./test-database-safety.js";
import { withQueueDatabaseRetry } from "./queue-worker-retry.js";

function reportProgress(stage: string): void {
  process.stderr.write(`${JSON.stringify({
    kind: "QUEUE_WORKER_OUTAGE_FIXTURE_PROGRESS",
    stage,
  })}\n`);
}

function safeErrorMetadata(error: unknown, depth = 0): unknown {
  if (depth > 4 || error === null || error === undefined) return undefined;
  if (typeof error === "string") {
    return error
      .replace(/\bpostgres(?:ql)?:\/\/[^@\s]+@/gi, "postgresql://[REDACTED]@")
      .replace(/((?:password|token|secret)=)[^\s&]+/gi, "$1[REDACTED]")
      .slice(0, 400);
  }
  if (typeof error !== "object") return undefined;
  if (Array.isArray(error)) {
    return error.slice(0, 4).map((value) => safeErrorMetadata(value, depth + 1));
  }
  const record = error as Record<string, unknown>;
  const allowedFields = new Set([
    "code",
    "kind",
    "severity",
    "message",
    "driverAdapterError",
    "cause",
  ]);
  return Object.fromEntries(
    Object.entries(record)
      .filter(([key]) => allowedFields.has(key))
      .map(([key, value]) => [key, safeErrorMetadata(value, depth + 1)]),
  );
}

async function main(): Promise<void> {
  const workerId = process.env.QUEUE_WORKER_FIXTURE_ID;
  const token = process.env.QUEUE_WORKER_FIXTURE_TOKEN;
  if (!workerId || !token) throw new Error("Worker fixture credentials are required");
  const databaseUrl = getTestDatabaseUrl();
  const workerDatabaseUrl = new URL(databaseUrl);
  workerDatabaseUrl.searchParams.set("application_name", `queue-worker-${workerId}`);
  const prisma = createPrismaClient(workerDatabaseUrl.toString());
  await prisma.$connect();
  await verifyTestDatabaseIdentity(prisma, databaseUrl);
  const credentials = { workerId, token };
  await requireQueueWorkerAuthenticated(prisma, credentials);
  const job = await claimNextPersistentJob(prisma, credentials, 5_000);
  if (!job) {
    process.stdout.write(`${JSON.stringify({ kind: "QUEUE_WORKER_OUTAGE_FIXTURE", claimed: false })}\n`);
    await prisma.$disconnect();
    return;
  }
  process.stdout.write(`${JSON.stringify({
    kind: "QUEUE_WORKER_OUTAGE_FIXTURE",
    claimed: true,
    jobId: job.id,
    workerId,
    leaseToken: job.leaseToken,
    attemptId: job.attemptId,
  })}\n`);
  const renewal = setInterval(() => {
    void renewPersistentJobLease(prisma, credentials, job, 5_000).catch(() => {});
  }, 1_000);
  renewal.unref();
  await new Promise((resolve) => setTimeout(resolve, 3_000));
  clearInterval(renewal);
  reportProgress("completion-started");
  let completed = false;
  let completionError = "none";
  let completionAttempts = 0;
  try {
    completed = await withQueueDatabaseRetry(
      () => {
        completionAttempts += 1;
        return completePersistentJob(prisma, credentials, job, { reconnectResumed: true });
      },
      { maxAttempts: 5, baseDelayMs: 100, maxDelayMs: 500 },
    );
  } catch (error) {
    const code = (error as { code?: unknown })?.code;
    const metaCode = (error as { meta?: { code?: unknown } })?.meta?.code;
    completionError = `${error instanceof Error ? error.name : "UnknownError"}:${String(code ?? metaCode ?? "none")}`;
  }
  reportProgress("completion-retries-finished");
  await new Promise((resolve) => setTimeout(resolve, 5_000));
  reportProgress("resume-probe-started");
  // The outage terminated this process's pooled backends; rebuild the
  // pool so the probe uses fresh connections like a restarted worker.
  await prisma.$disconnect().catch(() => undefined);
  await prisma.$connect();
  const resumedAfterRestore = await withQueueDatabaseRetry(
    async () => {
      await prisma.$queryRaw`SELECT 1`;
      return true;
    },
    { maxAttempts: 5, baseDelayMs: 100, maxDelayMs: 500 },
  );
  reportProgress("resume-probe-finished");
  process.stdout.write(`${JSON.stringify({
    kind: "QUEUE_WORKER_OUTAGE_COMPLETION",
    jobId: job.id,
    completed,
    completionError,
    completionAttempts,
    resumedAfterRestore,
  })}\n`);
  await prisma.$disconnect();
}

void main().catch((error: unknown) => {
  const errorCode =
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    typeof error.code === "string"
      ? error.code
      : undefined;
  const errorMetadata = safeErrorMetadata(error);
  process.stderr.write(JSON.stringify({
    kind: "QUEUE_WORKER_OUTAGE_FIXTURE_ERROR",
    errorType: error instanceof Error ? error.name : "UnknownError",
    ...(errorCode ? { errorCode } : {}),
    ...(errorMetadata ? { errorMetadata } : {}),
  }) + "\n");
  process.exitCode = 1;
});
