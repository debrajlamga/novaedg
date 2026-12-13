import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { createAppServer } from "./app.js";
import { readConfig } from "./config.js";
import { createPrismaClient } from "./database.js";
import {
  claimNextPersistentJob,
  completePersistentJob,
  enqueuePersistentJob,
  failPersistentJob,
  QueueExecutionError,
  QueueIdempotencyConflictError,
  recoverExpiredPersistentJobs,
} from "./job-queue.js";
import { startPersistentQueueWorker } from "./job-queue-worker.js";
import {
  issueQueueWorkerIdentity,
  requireQueueWorkerAuthenticated,
  revokeQueueWorkerCredential,
  rotateQueueWorkerCredential,
  revokeQueueWorkerIdentity,
  type QueueWorkerCredentials,
} from "./queue-worker-auth.js";
import { ACCESS_COOKIE, digestToken } from "./security.js";
import {
  getTestDatabaseUrl,
  verifyTestDatabaseIdentity,
} from "./test-database-safety.js";

test("persistent queue claims are atomic, idempotent, retryable, and recover expired leases", async () => {
  const databaseUrl = getTestDatabaseUrl();
  const primary = createPrismaClient(databaseUrl);
  const secondary = createPrismaClient(databaseUrl);
  const organizationId = randomUUID();
  const otherOrganizationId = randomUUID();
  const runId = randomUUID();
  const globalWorkerId = `m23-global-${runId.slice(0, 8)}`;
  let organizationCreated = false;
  let otherOrganizationCreated = false;
  let globalWorkerCreated = false;
  let userId: string | undefined;
  let app: ReturnType<typeof createAppServer> | undefined;
  let queueWorker: ReturnType<typeof startPersistentQueueWorker> | undefined;
  let queueWorkerId: string | undefined;
  let workerCredentials: QueueWorkerCredentials | undefined;

  try {
    await Promise.all([primary.$connect(), secondary.$connect()]);
    await Promise.all([
      verifyTestDatabaseIdentity(primary, databaseUrl),
      verifyTestDatabaseIdentity(secondary, databaseUrl),
    ]);
    const issuedWorker = await issueQueueWorkerIdentity(primary, `m17-integration-${runId.slice(0, 8)}`);
    workerCredentials = {
      workerId: issuedWorker.workerId,
      token: issuedWorker.token,
    };
    queueWorkerId = issuedWorker.workerId;
    await requireQueueWorkerAuthenticated(primary, workerCredentials);
    await assert.rejects(
      requireQueueWorkerAuthenticated(primary, {
        workerId: issuedWorker.workerId,
        token: "A".repeat(43),
      }),
      /Queue worker authentication failed/,
    );
    const rotatedWorker = await rotateQueueWorkerCredential(primary, issuedWorker.workerId);
    await requireQueueWorkerAuthenticated(primary, workerCredentials);
    await requireQueueWorkerAuthenticated(primary, {
      workerId: rotatedWorker.workerId,
      token: rotatedWorker.token,
    });
    const storedCredential = await primary.queueWorkerCredential.findUniqueOrThrow({
      where: { id: rotatedWorker.credentialId },
      select: { tokenHash: true },
    });
    assert.notEqual(storedCredential.tokenHash, rotatedWorker.token);
    assert.equal(await revokeQueueWorkerCredential(primary, issuedWorker.credentialId), true);
    await assert.rejects(
      requireQueueWorkerAuthenticated(primary, workerCredentials),
      /Queue worker authentication failed/,
    );
    await assert.rejects(
      claimNextPersistentJob(primary, workerCredentials, 30_000),
      /Queue worker authentication failed/,
    );
    workerCredentials = {
      workerId: rotatedWorker.workerId,
      token: rotatedWorker.token,
    };

    await verifyTestDatabaseIdentity(primary, databaseUrl);
    await primary.organization.create({
      data: {
        id: organizationId,
        name: "M17 queue integration",
        slug: `m17-${runId.slice(0, 8)}`,
      },
    });
    organizationCreated = true;
    await verifyTestDatabaseIdentity(primary, databaseUrl);
    await primary.organization.create({
      data: {
        id: otherOrganizationId,
        name: "M17 queue tenant isolation",
        slug: `m17-other-${runId.slice(0, 8)}`,
      },
    });
    otherOrganizationCreated = true;

    const duplicateInput = {
      organizationId,
      jobType: "DOMAIN_MONITOR" as const,
      payload: { monitoringJobId: randomUUID() },
      idempotencyKey: `m17:${runId}:duplicate`,
      priority: 10,
    };
    const first = await enqueuePersistentJob(primary, duplicateInput);
    const duplicate = await enqueuePersistentJob(primary, duplicateInput);
    assert.equal(first.created, true);
    assert.equal(duplicate.created, false);
    assert.equal(first.job.id, duplicate.job.id);
    const duplicateClaim = await claimNextPersistentJob(primary, workerCredentials!, 30_000);
    assert.equal(duplicateClaim?.id, first.job.id);
    assert.equal(
      await completePersistentJob(primary, workerCredentials!, duplicateClaim!, { processed: true }),
      true,
    );
    await assert.rejects(
      enqueuePersistentJob(primary, {
        ...duplicateInput,
        payload: { monitoringJobId: randomUUID() },
      }),
      QueueIdempotencyConflictError,
    );

    const atomicJobs = await Promise.all(
      Array.from({ length: 16 }, (_, index) =>
        enqueuePersistentJob(primary, {
          organizationId,
          jobType: "DOMAIN_MONITOR",
          payload: { monitoringJobId: randomUUID() },
          idempotencyKey: `m17:${runId}:claim:${index}`,
          priority: 10,
        }),
      ),
    );
    const expectedIds = new Set(atomicJobs.map(({ job }) => job.id));
    const claimedIds: string[] = [];
    let remaining = expectedIds.size;
    await Promise.all([primary, secondary].map(async (client) => {
      while (remaining > 0) {
        const job = await claimNextPersistentJob(
          client,
          workerCredentials!,
          30_000,
        );
        if (!job) {
          await new Promise((resolve) => setTimeout(resolve, 5));
          continue;
        }
        claimedIds.push(job.id);
        remaining -= 1;
        assert.equal(
          await completePersistentJob(client, workerCredentials!, job, { processed: true }),
          true,
        );
      }
    }));
    assert.equal(claimedIds.length, expectedIds.size);
    assert.equal(new Set(claimedIds).size, expectedIds.size);
    assert.deepEqual(new Set(claimedIds), expectedIds);

    const retryable = await enqueuePersistentJob(primary, {
      organizationId,
      jobType: "DOMAIN_MONITOR",
      payload: { monitoringJobId: randomUUID() },
      idempotencyKey: `m17:${runId}:retry`,
      maxAttempts: 2,
      priority: 10,
    });
    const firstAttempt = await claimNextPersistentJob(primary, workerCredentials!, 30_000);
    assert.equal(firstAttempt?.id, retryable.job.id);
    assert.equal(
      await failPersistentJob(
        primary,
        workerCredentials!,
        firstAttempt!,
        new QueueExecutionError("transient_test_failure", true),
      ),
      "RETRY_SCHEDULED",
    );
    await primary.persistentJob.update({
      where: { id: retryable.job.id },
      data: { availableAt: new Date(Date.now() - 1_000) },
    });
    const secondAttempt = await claimNextPersistentJob(primary, workerCredentials!, 30_000);
    assert.equal(secondAttempt?.id, retryable.job.id);
    assert.equal(
      await failPersistentJob(
        primary,
        workerCredentials!,
        secondAttempt!,
        new QueueExecutionError("transient_test_failure", true),
      ),
      "DEAD_LETTER",
    );
    assert.equal(
      (await primary.persistentJob.findUniqueOrThrow({
        where: { id: retryable.job.id },
        select: { status: true, attemptCount: true },
      })).status,
      "DEAD_LETTER",
    );

    const user = await primary.user.create({
      data: {
        email: `m17-${runId.slice(0, 8)}@example.test`,
        passwordHash: "integration-test-only",
      },
    });
    userId = user.id;
    await primary.organizationMember.create({
      data: { organizationId, userId, role: "VIEWER" },
    });
    const familyId = randomUUID();
    const accessToken = randomUUID();
    await primary.refreshToken.create({
      data: {
        userId,
        familyId,
        tokenHash: digestToken(accessToken),
        expiresAt: new Date(Date.now() + 60_000),
      },
    });
    const config = readConfig({
      ...process.env,
      NODE_ENV: "test",
      EMAIL_VERIFICATION_REQUIRED: "false",
      DATABASE_URL: databaseUrl,
      JWT_SECRET: "m17-test-jwt-secret-that-is-at-least-32-bytes",
      CORS_ORIGINS: "http://localhost:3000",
      PROXY_SYNC_DIR: `/tmp/novaedge-m17-queue-${runId}`,
      DNS_RESOLVERS: "127.0.0.1",
      DNS_LOOKUP_TIMEOUT_MS: "100",
      DNSSEC_MASTER_KEY: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      CERTIFICATE_MASTER_KEY: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    });
    app = createAppServer(config, primary);
    await app.ready();
    const sessionCookie = app.jwt.sign(
      { sub: userId, sid: familyId, tokenType: "access" },
      { expiresIn: "1m" },
    );
    const headers = { cookie: `${ACCESS_COOKIE}=${sessionCookie}` };
    const writeHeaders = { ...headers, origin: "http://localhost:3000" };
    const listResponse = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${organizationId}/jobs`,
      headers,
    });
    assert.equal(listResponse.statusCode, 200);
    assert.ok(
      listResponse.json<{ jobs: Array<{ id: string }> }>().jobs.some(
        ({ id }) => id === retryable.job.id,
      ),
    );
    await verifyTestDatabaseIdentity(primary, databaseUrl);
    await primary.queueWorkerHeartbeat.create({
      data: {
        id: globalWorkerId,
        concurrency: 4,
        activeJobs: 3,
        processId: 23,
      },
    });
    globalWorkerCreated = true;
    const overviewResponse = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${organizationId}/jobs/overview`,
      headers,
    });
    assert.equal(overviewResponse.statusCode, 200);
    const overview = overviewResponse.json<{
      counts: Record<string, number>;
      workers?: unknown;
    }>();
    const counts = overview.counts;
    assert.equal(Object.keys(counts).length, 7);
    assert.equal(counts.QUEUED, 0);
    assert.equal(counts.RUNNING, 0);
    assert.equal(counts.RETRY_SCHEDULED, 0);
    assert.equal(counts.FAILED, 0);
    assert.equal(counts.CANCELLED, 0);
    assert.equal("workers" in overview, false);
    assert.equal(JSON.stringify(overview).includes(globalWorkerId), false);
    assert.equal(
      (await app.inject({
        method: "GET",
        url: `/api/v1/organizations/${otherOrganizationId}/jobs`,
        headers,
      })).statusCode,
      404,
    );
    assert.equal(
      (await app.inject({
        method: "GET",
        url: `/api/v1/organizations/${otherOrganizationId}/jobs/${first.job.id}`,
        headers,
      })).statusCode,
      404,
    );
    assert.equal(
      (await app.inject({
        method: "GET",
        url: `/api/v1/organizations/${organizationId}/jobs/${first.job.id}`,
        headers,
      })).statusCode,
      200,
    );
    const detail = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${organizationId}/jobs/${first.job.id}`,
      headers,
    });
    assert.equal(detail.statusCode, 200);
    assert.equal("leaseToken" in detail.json<{ job: Record<string, unknown> }>().job, false);

    const deniedReprocess = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/jobs/${retryable.job.id}/reprocess`,
      headers: writeHeaders,
    });
    assert.equal(deniedReprocess.statusCode, 403);
    const ownerMembership = await primary.organizationMember.update({
      where: { organizationId_userId: { organizationId, userId } },
      data: { role: "OWNER" },
    });
    assert.equal(ownerMembership.role, "OWNER");
    const reprocess = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/jobs/${retryable.job.id}/reprocess`,
      headers: writeHeaders,
    });
    assert.equal(reprocess.statusCode, 202, JSON.stringify(reprocess.json()));
    const reprocessedClaim = await claimNextPersistentJob(
      primary,
      workerCredentials!,
      30_000,
    );
    assert.equal(reprocessedClaim?.id, retryable.job.id);
    assert.equal(
      await completePersistentJob(primary, workerCredentials!, reprocessedClaim!, { reprocessed: true }),
      true,
    );

    const cancellable = await enqueuePersistentJob(primary, {
      organizationId,
      jobType: "DOMAIN_MONITOR",
      payload: { monitoringJobId: randomUUID() },
      idempotencyKey: `m17:${runId}:cancel`,
    });
    const cancelled = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/jobs/${cancellable.job.id}/cancel`,
      headers: writeHeaders,
    });
    assert.equal(cancelled.statusCode, 204);

    const workerProbe = await enqueuePersistentJob(primary, {
      organizationId,
      jobType: "DOMAIN_MONITOR",
      payload: { monitoringJobId: randomUUID() },
      idempotencyKey: `m17:${runId}:worker-probe`,
    });
    queueWorker = startPersistentQueueWorker(app, {
      credentials: workerCredentials!,
      concurrency: 1,
      pollIntervalMs: 1_000,
      leaseDurationMs: 5_000,
    });
    const workerDeadline = Date.now() + 5_000;
    let workerJobStatus = "QUEUED";
    while (Date.now() < workerDeadline && workerJobStatus !== "SUCCEEDED") {
      workerJobStatus = (await primary.persistentJob.findUniqueOrThrow({
        where: { id: workerProbe.job.id },
        select: { status: true },
      })).status;
      if (workerJobStatus !== "SUCCEEDED") {
        await new Promise((resolve) => setTimeout(resolve, 25));
      }
    }
    assert.equal(workerJobStatus, "SUCCEEDED");
    await queueWorker.stop();
    queueWorker = undefined;
    const heartbeat = await primary.queueWorkerHeartbeat.findUniqueOrThrow({
      where: { id: workerCredentials!.workerId },
      select: { status: true, concurrency: true, activeJobs: true },
    });
    assert.deepEqual(heartbeat, {
      status: "STOPPED",
      concurrency: 1,
      activeJobs: 0,
    });
    await verifyTestDatabaseIdentity(primary, databaseUrl);
    await primary.queueWorkerHeartbeat.delete({ where: { id: workerCredentials!.workerId } });

    const crashedMonitoringJobId = randomUUID();
    const crashed = await enqueuePersistentJob(primary, {
      organizationId,
      jobType: "DOMAIN_MONITOR",
      payload: { monitoringJobId: crashedMonitoringJobId },
      idempotencyKey: `m17:${runId}:crash`,
      maxAttempts: 3,
    });
    // Worker sweeps may have queued their own jobs meanwhile; claim this
    // exact job by payload so the assertion stays deterministic.
    const crashedFilter = { payloadContains: { monitoringJobId: crashedMonitoringJobId } };
    const crashedAttempt = await claimNextPersistentJob(primary, workerCredentials!, 30_000, crashedFilter);
    assert.equal(crashedAttempt?.id, crashed.job.id);
    await verifyTestDatabaseIdentity(primary, databaseUrl);
    await primary.persistentJob.update({
      where: { id: crashed.job.id },
      data: { leaseUntil: new Date(Date.now() - 1_000) },
    });
    assert.equal(await recoverExpiredPersistentJobs(secondary, workerCredentials!), 1);
    const recovered = await primary.persistentJob.findUniqueOrThrow({
      where: { id: crashed.job.id },
      include: { attempts: true },
    });
    assert.equal(recovered.status, "RETRY_SCHEDULED");
    assert.equal(recovered.attempts[0]?.status, "LEASE_EXPIRED");

    await verifyTestDatabaseIdentity(primary, databaseUrl);
    await primary.persistentJob.update({
      where: { id: crashed.job.id },
      data: { availableAt: new Date(Date.now() - 1_000) },
    });
    const recoveredClaim = await claimNextPersistentJob(primary, workerCredentials!, 30_000, crashedFilter);
    assert.equal(recoveredClaim?.id, crashed.job.id);
    assert.equal(await completePersistentJob(primary, workerCredentials!, recoveredClaim!, { recovered: true }), true);

    const revokedWorker = await issueQueueWorkerIdentity(
      primary,
      `m17-revoked-${runId.slice(0, 8)}`,
    );
    await revokeQueueWorkerIdentity(primary, revokedWorker.workerId);
    let revokedWorkerStopped = false;
    const rejectedWorker = startPersistentQueueWorker(app, {
      credentials: {
        workerId: revokedWorker.workerId,
        token: revokedWorker.token,
      },
      concurrency: 1,
      pollIntervalMs: 250,
      leaseDurationMs: 5_000,
      onAuthenticationFailure: () => {
        revokedWorkerStopped = true;
      },
    });
    const revokeDeadline = Date.now() + 2_000;
    while (!revokedWorkerStopped && Date.now() < revokeDeadline) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    assert.equal(revokedWorkerStopped, true);
    await rejectedWorker.stop();
    assert.equal(
      await primary.queueWorkerHeartbeat.findUnique({
        where: { id: revokedWorker.workerId },
      }),
      null,
    );

    const isolated = await secondary.persistentJob.findFirst({
      where: {
        id: first.job.id,
        organizationId: otherOrganizationId,
      },
    });
    assert.equal(isolated, null);
  } finally {
    try {
      if (queueWorker) await queueWorker.stop();
      if (globalWorkerCreated) {
        await verifyTestDatabaseIdentity(primary, databaseUrl);
        await primary.queueWorkerHeartbeat.delete({
          where: { id: globalWorkerId },
        });
      }
      if (queueWorkerId) {
        await verifyTestDatabaseIdentity(primary, databaseUrl);
        await revokeQueueWorkerIdentity(primary, queueWorkerId);
      }
      if (app) await app.close();
      if (userId) {
        await verifyTestDatabaseIdentity(primary, databaseUrl);
        await primary.user.delete({ where: { id: userId } });
      }
      if (organizationCreated || otherOrganizationCreated) {
        await verifyTestDatabaseIdentity(primary, databaseUrl);
        if (otherOrganizationCreated) {
          await primary.organization.delete({ where: { id: otherOrganizationId } });
        }
        if (organizationCreated) {
          await primary.organization.delete({ where: { id: organizationId } });
        }
      }
    } finally {
      await Promise.all([primary.$disconnect(), secondary.$disconnect()]);
    }
  }
});
