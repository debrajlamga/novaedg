import type { FastifyInstance } from "fastify";
import { lookupDns } from "./dns-lookup.js";
import { verifyDnsChallenge, verifyHttpChallenge } from "./domain-verification.js";
import { runDnssecSigningJobs } from "./dnssec-signing-jobs.js";

export function isLeaseExpired(
  leaseUntil: Date | null,
  now = new Date(),
): boolean {
  return leaseUntil === null || leaseUntil.getTime() <= now.getTime();
}

export function calculateVerificationRetryDelay(
  attemptNumber: number,
  baseMs = 30_000,
  maximumMs = 86_400_000,
): number {
  if (attemptNumber < 1) return baseMs;
  return Math.min(
    maximumMs,
    baseMs * (2 ** Math.min(attemptNumber - 1, 12)),
  );
}

export function startDomainMonitor(
  server: FastifyInstance,
  intervalMs: number,
  concurrency = 4,
  maxRetries = 8,
): {
  readonly stop: () => Promise<void>;
} {
  let activeSweeps = 0;
  let stopping = false;
  const runSweep = async (): Promise<void> => {
    if (stopping) return;
    activeSweeps += 1;
    try {
    const now = new Date();
    await runDnssecSigningJobs(server, concurrency, maxRetries);
    const verificationJobs = await server.prisma.domainVerification.findMany({
      where: {
        AND: [
          {
            OR: [
              { status: "PENDING", expiresAt: { gt: now } },
              {
                status: "RETRY_SCHEDULED",
                retryAt: { lte: now },
                expiresAt: { gt: now },
              },
            ],
          },
          { OR: [{ leaseUntil: null }, { leaseUntil: { lt: now } }] },
        ],
      },
      include: { domain: { select: { id: true, domain: true, organizationId: true } } },
      take: concurrency,
    });

    for (const dueJob of verificationJobs) {
      const leaseUntil = new Date(
        Date.now() + Math.max(30_000, server.appConfig.domainVerificationTimeoutMs * 15),
      );
      const claimed = await server.prisma.domainVerification.updateMany({
        where: {
          id: dueJob.id,
          status: dueJob.status,
          expiresAt: { gt: now },
          OR: [{ leaseUntil: null }, { leaseUntil: { lt: now } }],
        },
        data: {
          status: "RUNNING",
          runningAt: now,
          leaseUntil,
          attemptNumber: { increment: 1 },
          lastCheckedAt: now,
        },
      });
      if (claimed.count !== 1) continue;

      let verified = false;
      let errorCode: string | null = null;
      try {
        verified =
          dueJob.method === "HTTP" || dueJob.method === "HTTPS"
            ? await verifyHttpChallenge(
                dueJob.domain.domain,
                dueJob.tokenHash,
                server.appConfig.domainVerificationResolvers,
                server.appConfig.domainVerificationTimeoutMs,
                undefined,
                undefined,
                dueJob.method,
              )
            : await verifyDnsChallenge(
                dueJob.method,
                dueJob.domain.domain,
                dueJob.tokenHash,
                server.appConfig.domainVerificationResolvers,
                server.appConfig.domainVerificationTimeoutMs,
              );
      } catch (error) {
        errorCode =
          error instanceof Error && "code" in error &&
          typeof error.code === "string"
            ? error.code
            : error instanceof Error
              ? error.name
              : "UNKNOWN";
      }

      const completedAt = new Date();
      if (verified) {
        await server.prisma.$transaction(async (transaction) => {
          await transaction.domainVerification.update({
            where: { id: dueJob.id },
            data: {
              status: "VERIFIED",
              runningAt: null,
              leaseUntil: null,
              retryAt: null,
              completedAt,
              errorCode: null,
              verifiedAt: completedAt,
            },
          });
          await transaction.managedDomain.update({
            where: { id: dueJob.domainId },
            data: { lastCheckedAt: completedAt },
          });
        });
      } else {
        const attemptNumber = dueJob.attemptNumber + 1;
        if (dueJob.expiresAt <= completedAt) {
          await server.prisma.domainVerification.update({
            where: { id: dueJob.id },
            data: {
              status: "EXPIRED",
              runningAt: null,
              leaseUntil: null,
              retryAt: null,
              completedAt,
              errorCode: errorCode ?? "CHALLENGE_NOT_FOUND",
            },
          });
        } else if (attemptNumber >= maxRetries) {
          await server.prisma.domainVerification.update({
            where: { id: dueJob.id },
            data: {
              status: "FAILED",
              runningAt: null,
              leaseUntil: null,
              retryAt: null,
              completedAt,
              errorCode: errorCode ?? "CHALLENGE_NOT_FOUND",
            },
          });
        } else {
          const retryDelay = calculateVerificationRetryDelay(attemptNumber);
          await server.prisma.domainVerification.update({
            where: { id: dueJob.id },
            data: {
              status: "RETRY_SCHEDULED",
              runningAt: null,
              leaseUntil: null,
              retryAt: new Date(Date.now() + retryDelay),
              errorCode,
            },
          });
        }
      }
    }

    const dueJobs = await server.prisma.domainMonitoringJob.findMany({
      where: {
        status: "ENABLED",
        nextCheckAt: { lte: now },
        OR: [{ leaseUntil: null }, { leaseUntil: { lt: now } }],
      },
      include: {
        domain: {
          select: { id: true, domain: true, organizationId: true },
        },
      },
      take: concurrency,
    });

    for (const dueJob of dueJobs) {
      const leaseUntil = new Date(Date.now() + Math.max(30_000, server.appConfig.domainVerificationTimeoutMs * 15));
      const claimed = await server.prisma.domainMonitoringJob.updateMany({
        where: {
          id: dueJob.id,
          status: "ENABLED",
          nextCheckAt: { lte: now },
          OR: [{ leaseUntil: null }, { leaseUntil: { lt: now } }],
        },
        data: { runningAt: now, leaseUntil },
      });
      if (claimed.count !== 1) continue;
      const job = await server.prisma.domainMonitoringJob.findUnique({
        where: { id: dueJob.id },
        include: { domain: { select: { id: true, domain: true, organizationId: true } } },
      });
      if (!job) continue;
      const startedAt = Date.now();
      let status: "SUCCEEDED" | "FAILED" | "TIMEOUT" = "FAILED";
      let responseStatus = "SERVFAIL";
      let errorCode: string | null = null;
      try {
        const ns = await lookupDns(
          job.domain.domain,
          "NS",
          server.appConfig.dnsResolvers,
          server.appConfig.domainVerificationTimeoutMs,
        );
        responseStatus = ns.responseStatus;
        status =
          ns.responseStatus === "NOERROR"
            ? "SUCCEEDED"
            : ns.responseStatus === "TIMEOUT"
              ? "TIMEOUT"
              : "FAILED";
      } catch (error) {
        errorCode =
          error instanceof Error && "code" in error &&
          typeof error.code === "string"
            ? error.code
            : error instanceof Error
              ? error.name
              : "UNKNOWN";
      }

      const durationMs = Math.max(0, Date.now() - startedAt);
      const consecutiveFailures =
        status === "SUCCEEDED" ? 0 : job.consecutiveFailures + 1;
      if (consecutiveFailures > maxRetries) {
        await server.prisma.$transaction(async (transaction) => {
          await transaction.domainMonitorAttempt.create({
            data: {
              domainId: job.domainId,
              status,
              durationMs,
              responseStatus,
              ...(errorCode ? { errorCode } : {}),
            },
          });
          await transaction.domainMonitoringJob.update({
            where: { id: job.id },
            data: {
              status: "ERROR",
              nextCheckAt: new Date(Date.now() + 86_400_000),
              leaseUntil: null,
              runningAt: null,
              lastCheckedAt: new Date(),
              consecutiveFailures,
              failureCount: { increment: 1 },
              lastFailureAt: new Date(),
            },
          });
        });
        continue;
      }
      const retryDelay = Math.min(
        86_400_000,
        job.intervalMs * (2 ** Math.min(consecutiveFailures - 1, 8)),
      );
      const nextCheckAt =
        status === "SUCCEEDED"
          ? new Date(Date.now() + job.intervalMs)
          : new Date(Date.now() + retryDelay);

      await server.prisma.$transaction(async (transaction) => {
        await transaction.domainMonitorAttempt.create({
          data: {
            domainId: job.domainId,
            status,
            durationMs,
            responseStatus,
            ...(errorCode ? { errorCode } : {}),
          },
        });
        await transaction.domainMonitoringJob.update({
          where: { id: job.id },
          data: {
            nextCheckAt,
            lastCheckedAt: new Date(),
            leaseUntil: null,
            runningAt: null,
            ...(status === "SUCCEEDED"
              ? { lastSuccessAt: new Date(), consecutiveFailures: 0 }
              : {
                  consecutiveFailures,
                  failureCount: { increment: 1 },
                  lastFailureAt: new Date(),
                }),
          },
        });
        await transaction.managedDomain.update({
          where: { id: job.domainId },
          data: { lastCheckedAt: new Date() },
        });
      });
    }
    } finally {
      activeSweeps -= 1;
    }
  };

  const timer = setInterval(() => {
    void runSweep().catch((error: unknown) => {
      server.log.error({
        errorType: error instanceof Error ? error.name : "UnknownError",
      }, "Domain monitoring sweep failed");
    });
  }, intervalMs);
  timer.unref();
  void runSweep().catch((error: unknown) => {
    server.log.error({
      errorType: error instanceof Error ? error.name : "UnknownError",
    }, "Initial domain monitoring sweep failed");
  });
  return {
    stop: async () => {
      stopping = true;
      clearInterval(timer);
      while (activeSweeps > 0) {
        await new Promise((resolve) => setTimeout(resolve, 25));
      }
    },
  };
}
