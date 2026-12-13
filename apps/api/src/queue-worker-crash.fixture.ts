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
  const leaseDurationMs = 5_000;
  const job = await claimNextPersistentJob(prisma, credentials, leaseDurationMs);
  if (!job) {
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
    process.stdout.write(`${JSON.stringify({ kind: "QUEUE_WORKER_CRASH_FIXTURE", claimed: false })}\n`);
    await prisma.$disconnect();
    return;
  }
  process.stdout.write(`${JSON.stringify({
    kind: "QUEUE_WORKER_CRASH_FIXTURE",
    claimed: true,
    jobId: job.id,
    workerId,
    leaseToken: job.leaseToken,
    attemptId: job.attemptId,
  })}\n`);
  if (process.env.QUEUE_WORKER_FIXTURE_COMPLETE === "true") {
    const completed = await completePersistentJob(
      prisma,
      credentials,
      job,
      { workerProcessCompleted: true },
    );
    process.stdout.write(`${JSON.stringify({
      kind: "QUEUE_WORKER_CRASH_FIXTURE_COMPLETE",
      jobId: job.id,
      completed,
    })}\n`);
    await prisma.$disconnect();
    return;
  }
  await prisma.$transaction(async (transaction) => {
    await assertQueueWorkerAuthenticated(transaction, credentials);
    await transaction.queueWorkerHeartbeat.upsert({
      where: { id: workerId },
      create: {
        id: workerId,
        status: "RUNNING",
        concurrency: 1,
        activeJobs: 1,
        processId: process.pid,
      },
      update: {
        status: "RUNNING",
        concurrency: 1,
        activeJobs: 1,
        processId: process.pid,
        lastHeartbeatAt: new Date(),
      },
    });
  });
  const renewal = setInterval(() => {
    void Promise.all([
      renewPersistentJobLease(prisma, credentials, job, leaseDurationMs),
      prisma.$transaction(async (transaction) => {
        await assertQueueWorkerAuthenticated(transaction, credentials);
        await transaction.queueWorkerHeartbeat.updateMany({
          where: { id: workerId, processId: process.pid },
          data: { activeJobs: 1, lastHeartbeatAt: new Date() },
        });
      }),
    ]).catch(() => {});
  }, 1_000);
  renewal.unref();
  await new Promise(() => {});
}

void main().catch((error: unknown) => {
  process.stderr.write(JSON.stringify({
    kind: "QUEUE_WORKER_CRASH_FIXTURE_ERROR",
    errorType: error instanceof Error ? error.name : "UnknownError",
  }) + "\n");
  process.exitCode = 1;
});
