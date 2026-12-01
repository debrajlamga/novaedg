import type { FastifyInstance } from "fastify";
import { recordAudit } from "./common.js";
import {
  applyOriginHealthResult,
  runOriginHealthCheck,
  type OriginHealthCheckOptions,
  type OriginHealthCheckTarget,
} from "./proxy-origin-health.js";

const maximumImmediateRetries = 3;
const retryBaseMs = 10_000;
const maximumRetryDelayMs = 60_000;
const attemptRetentionDays = 30;
const attemptLimitPerOrigin = 500;
const reconciliationBatchSize = 500;

export function calculateOriginHealthRetryDelay(
  retryNumber: number,
  baseMs = retryBaseMs,
  maximumMs = maximumRetryDelayMs,
): number {
  if (!Number.isSafeInteger(retryNumber) || retryNumber < 1) return baseMs;
  return Math.min(maximumMs, baseMs * (2 ** Math.min(retryNumber - 1, 8)));
}

async function reconcileJobs(server: FastifyInstance): Promise<void> {
  await server.prisma.$executeRaw`
    UPDATE "ProxyOriginHealthJob" AS job
    SET "status" = 'DISABLED',
        "nextCheckAt" = NULL,
        "runningAt" = NULL,
        "leaseUntil" = NULL,
        "updatedAt" = CURRENT_TIMESTAMP
    FROM "ProxyOrigin" AS origin
    JOIN "ProxyApplication" AS application
      ON application."organizationId" = origin."organizationId"
     AND application."id" = origin."proxyApplicationId"
    WHERE job."proxyOriginId" = origin."id"
      AND job."status" = 'ENABLED'
      AND (
        origin."monitoringEnabled" = false
        OR origin."removedAt" IS NOT NULL
        OR application."archivedAt" IS NOT NULL
      )
      AND (
        job."status" <> 'DISABLED'
        OR job."nextCheckAt" IS NOT NULL
        OR job."leaseUntil" IS NOT NULL
      )
  `;
  await server.prisma.$executeRaw`
    INSERT INTO "ProxyOriginHealthJob" (
      "id", "organizationId", "proxyOriginId", "status", "nextCheckAt",
      "configurationVersion", "createdAt", "updatedAt"
    )
    SELECT gen_random_uuid(), origin."organizationId", origin."id", 'ENABLED',
           CURRENT_TIMESTAMP, origin."healthConfigVersion",
           CURRENT_TIMESTAMP, CURRENT_TIMESTAMP
    FROM "ProxyOrigin" AS origin
    JOIN "ProxyApplication" AS application
      ON application."organizationId" = origin."organizationId"
     AND application."id" = origin."proxyApplicationId"
    WHERE origin."monitoringEnabled" = true
      AND origin."removedAt" IS NULL
      AND application."archivedAt" IS NULL
      AND NOT EXISTS (
        SELECT 1
        FROM "ProxyOriginHealthJob" AS existing
        WHERE existing."proxyOriginId" = origin."id"
          AND existing."status" = 'ENABLED'
          AND existing."configurationVersion" = origin."healthConfigVersion"
          AND existing."nextCheckAt" IS NOT NULL
      )
    ORDER BY origin."createdAt", origin."id"
    LIMIT ${reconciliationBatchSize}
    ON CONFLICT ("proxyOriginId") DO UPDATE
    SET "status" = 'ENABLED',
        "nextCheckAt" = CASE
          WHEN "ProxyOriginHealthJob"."status" = 'DISABLED'
            OR "ProxyOriginHealthJob"."configurationVersion" <> EXCLUDED."configurationVersion"
            THEN CURRENT_TIMESTAMP
          ELSE COALESCE("ProxyOriginHealthJob"."nextCheckAt", CURRENT_TIMESTAMP)
        END,
        "retryCount" = CASE
          WHEN "ProxyOriginHealthJob"."status" = 'DISABLED'
            OR "ProxyOriginHealthJob"."configurationVersion" <> EXCLUDED."configurationVersion"
            THEN 0
          ELSE "ProxyOriginHealthJob"."retryCount"
        END,
        "attemptType" = CASE
          WHEN "ProxyOriginHealthJob"."configurationVersion" <> EXCLUDED."configurationVersion"
            THEN 'SCHEDULED'::"ProxyOriginHealthAttemptType"
          ELSE "ProxyOriginHealthJob"."attemptType"
        END,
        "configurationVersion" = EXCLUDED."configurationVersion",
        "updatedAt" = CURRENT_TIMESTAMP
  `;
}

async function pruneAttempts(server: FastifyInstance): Promise<void> {
  const cutoff = new Date(Date.now() - attemptRetentionDays * 86_400_000);
  await server.prisma.$executeRaw`
    DELETE FROM "ProxyOriginHealthAttempt"
    WHERE "createdAt" < ${cutoff}
       OR "id" IN (
         SELECT "id"
         FROM (
           SELECT "id",
                  ROW_NUMBER() OVER (
                    PARTITION BY "proxyOriginId"
                    ORDER BY "createdAt" DESC, "id" DESC
                  ) AS position
           FROM "ProxyOriginHealthAttempt"
         ) AS ranked
         WHERE ranked.position > ${attemptLimitPerOrigin}
       )
  `;
}

async function runClaimedJob(
  server: FastifyInstance,
  dueJob: {
    readonly id: string;
    readonly organizationId: string;
    readonly proxyOriginId: string;
    readonly retryCount: number;
    readonly attemptType: "SCHEDULED" | "MANUAL";
    readonly configurationVersion: number;
  },
  leaseUntil: Date,
  maxRetries: number,
  testOnlyCheckOptions: OriginHealthCheckOptions,
): Promise<void> {
  const job = await server.prisma.proxyOriginHealthJob.findUnique({
    where: { id: dueJob.id },
    select: {
      id: true,
      organizationId: true,
      proxyOriginId: true,
      attemptType: true,
      configurationVersion: true,
      leaseUntil: true,
      origin: {
        select: {
          id: true,
          organizationId: true,
          proxyApplicationId: true,
          originHostname: true,
          originPort: true,
          protocol: true,
          originBasePath: true,
          monitoringEnabled: true,
          monitorIntervalMs: true,
          monitorTimeoutMs: true,
          healthCheckPath: true,
          expectedStatusCodes: true,
          failureThreshold: true,
          recoveryThreshold: true,
          healthConfigVersion: true,
          healthStatus: true,
          consecutiveFailures: true,
          consecutiveSuccesses: true,
          lastCheckAt: true,
          lastSuccessAt: true,
          lastFailureAt: true,
          failureReason: true,
          responseTimeMs: true,
          removedAt: true,
          application: { select: { archivedAt: true } },
        },
      },
    },
  });
  if (!job) return;

  const origin = job.origin;
  if (
    !origin.monitoringEnabled ||
    origin.removedAt !== null ||
    origin.application.archivedAt !== null ||
    origin.healthConfigVersion !== job.configurationVersion
  ) {
    await server.prisma.proxyOriginHealthJob.updateMany({
      where: { id: job.id, leaseUntil: job.leaseUntil },
      data: {
        status: origin.monitoringEnabled && origin.removedAt === null &&
            origin.application.archivedAt === null
          ? "ENABLED"
          : "DISABLED",
        nextCheckAt: origin.monitoringEnabled && origin.removedAt === null &&
            origin.application.archivedAt === null
          ? new Date()
          : null,
        runningAt: null,
        leaseUntil: null,
      },
    });
    return;
  }

  const target: OriginHealthCheckTarget = {
    originHostname: origin.originHostname,
    originPort: origin.originPort,
    protocol: origin.protocol,
    originBasePath: origin.originBasePath,
    healthCheckPath: origin.healthCheckPath,
    monitorTimeoutMs: origin.monitorTimeoutMs,
    expectedStatusCodes: origin.expectedStatusCodes,
  };
  const result = await runOriginHealthCheck(target, testOnlyCheckOptions);
  const checkedAt = new Date();
  const nextRetryCount = result.outcome === "SUCCEEDED" ? 0 : dueJob.retryCount + 1;
  const nextCheckAt = result.outcome === "SUCCEEDED" ||
      nextRetryCount > maxRetries
    ? new Date(checkedAt.getTime() + origin.monitorIntervalMs)
    : new Date(
      checkedAt.getTime() + calculateOriginHealthRetryDelay(nextRetryCount),
    );

  await server.prisma.$transaction(async (transaction) => {
    const attempt = await transaction.proxyOriginHealthAttempt.create({
      data: {
        organizationId: origin.organizationId,
        proxyOriginId: origin.id,
        outcome: result.outcome,
        attemptType: job.attemptType,
        configurationVersion: origin.healthConfigVersion,
        httpStatusCode: result.httpStatusCode,
        responseTimeMs: result.responseTimeMs,
        failureCategory: result.failureCategory,
        safeErrorSummary: result.safeErrorSummary,
        createdAt: checkedAt,
      },
    });

    const updated = applyOriginHealthResult(
      {
        healthStatus: origin.healthStatus,
        consecutiveFailures: origin.consecutiveFailures,
        consecutiveSuccesses: origin.consecutiveSuccesses,
        lastCheckAt: origin.lastCheckAt,
        lastSuccessAt: origin.lastSuccessAt,
        lastFailureAt: origin.lastFailureAt,
        failureReason: origin.failureReason,
        responseTimeMs: origin.responseTimeMs,
      },
      result,
      checkedAt,
      {
        failureThreshold: origin.failureThreshold,
        recoveryThreshold: origin.recoveryThreshold,
      },
    );

    const stateUpdate = await transaction.proxyOrigin.updateMany({
      where: {
        id: origin.id,
        organizationId: origin.organizationId,
        healthConfigVersion: origin.healthConfigVersion,
        monitoringEnabled: true,
        removedAt: null,
      },
      data: updated,
    });
    if (stateUpdate.count === 1 && updated.healthStatus !== origin.healthStatus) {
      await recordAudit(transaction, {
        organizationId: origin.organizationId,
        action: updated.healthStatus === "UNHEALTHY"
          ? "proxy_origin.became_unhealthy"
          : updated.healthStatus === "HEALTHY"
            ? "proxy_origin.recovered"
            : updated.healthStatus === "DEGRADED"
              ? "proxy_origin.degraded"
              : "proxy_origin.health_status_changed",
        resourceType: "proxy_origin",
        resourceId: origin.id,
        requestId: `proxy-origin-health:${origin.id}:${checkedAt.toISOString()}`,
        metadata: {
          previousStatus: origin.healthStatus,
          currentStatus: updated.healthStatus,
          attemptType: job.attemptType,
          configurationVersion: origin.healthConfigVersion,
          attemptId: attempt.id,
        },
      });
    }

    const completed = await transaction.proxyOriginHealthJob.updateMany({
      where: {
        id: job.id,
        status: "ENABLED",
        configurationVersion: origin.healthConfigVersion,
        leaseUntil: job.leaseUntil,
      },
      data: {
        nextCheckAt,
        retryCount: nextRetryCount > maxRetries ? 0 : nextRetryCount,
        attemptType: "SCHEDULED",
        runningAt: null,
        leaseUntil: null,
      },
    });
    if (completed.count === 0) {
      await transaction.proxyOriginHealthJob.updateMany({
        where: { id: job.id, leaseUntil: job.leaseUntil },
        data: { runningAt: null, leaseUntil: null },
      });
    }
  });
}

async function runSweep(
  server: FastifyInstance,
  concurrency: number,
  maxRetries: number,
  testOnlyCheckOptions: OriginHealthCheckOptions,
): Promise<void> {
  await reconcileJobs(server);
  const now = new Date();
  const dueJobs = await server.prisma.proxyOriginHealthJob.findMany({
    where: {
      status: "ENABLED",
      nextCheckAt: { lte: now },
      OR: [{ leaseUntil: null }, { leaseUntil: { lte: now } }],
    },
    orderBy: [{ nextCheckAt: "asc" }, { id: "asc" }],
    take: concurrency,
    select: {
      id: true,
      organizationId: true,
      proxyOriginId: true,
      retryCount: true,
      attemptType: true,
      configurationVersion: true,
    },
  });

  await Promise.all(dueJobs.map(async (dueJob) => {
    const claimedAt = new Date();
    const leaseUntil = new Date(claimedAt.getTime() + 30_000);
    const claim = await server.prisma.proxyOriginHealthJob.updateMany({
      where: {
        id: dueJob.id,
        status: "ENABLED",
        configurationVersion: dueJob.configurationVersion,
        nextCheckAt: { lte: now },
        OR: [{ leaseUntil: null }, { leaseUntil: { lte: now } }],
      },
      data: {
        attemptNumber: { increment: 1 },
        runningAt: claimedAt,
        leaseUntil,
      },
    });
    if (claim.count !== 1) return;
    try {
      await runClaimedJob(
        server,
        dueJob,
        leaseUntil,
        maxRetries,
        testOnlyCheckOptions,
      );
    } catch (error) {
      server.log.error({
        errorType: error instanceof Error ? error.name : "UnknownError",
      }, "Proxy origin health check worker failed");
    }
  }));
}

export function startProxyOriginHealthWorker(
  server: FastifyInstance,
  intervalMs: number,
  concurrency = 4,
  maxRetries = maximumImmediateRetries,
  testOnlyCheckOptions: OriginHealthCheckOptions = {},
): { readonly stop: () => Promise<void> } {
  let stopping = false;
  let inFlight: Promise<void> | null = null;
  let sweepCount = 0;

  const tick = (): void => {
    if (stopping || inFlight) return;
    inFlight = runSweep(
      server,
      concurrency,
      Math.min(maximumImmediateRetries, maxRetries),
      testOnlyCheckOptions,
    )
      .then(async () => {
        sweepCount += 1;
        if (sweepCount >= 60) {
          sweepCount = 0;
          await pruneAttempts(server);
        }
      })
      .catch((error: unknown) => {
        server.log.error({
          errorType: error instanceof Error ? error.name : "UnknownError",
        }, "Proxy origin health worker sweep failed");
      })
      .finally(() => {
        inFlight = null;
      });
  };

  tick();
  const timer = setInterval(tick, intervalMs);
  timer.unref();
  server.log.info({
    intervalMs,
    concurrency,
    maximumImmediateRetries: Math.min(maximumImmediateRetries, maxRetries),
  }, "Proxy origin health worker started");

  return {
    stop: async () => {
      stopping = true;
      clearInterval(timer);
      await inFlight;
    },
  };
}
