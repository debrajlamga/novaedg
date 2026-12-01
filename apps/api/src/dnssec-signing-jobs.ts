import { createHmac, timingSafeEqual } from "node:crypto";
import type { FastifyInstance, FastifyRequest } from "fastify";
import type { Prisma } from "./generated/prisma/client.js";

const signingTokenHeader = "x-novaedge-dnssec-signing";
const signingActorHeader = "x-novaedge-dnssec-actor";

function signingToken(secret: string, zoneId: string, actorId: string): string {
  return createHmac("sha256", secret)
    .update(`${zoneId}:${actorId}`)
    .digest("hex");
}

export async function enqueueDnssecSigning(
  transaction: Prisma.TransactionClient,
  input: {
    readonly zoneId: string;
    readonly actorId: string;
    readonly requestId: string;
  },
): Promise<void> {
  const state = await transaction.dnssecState.findUnique({
    where: { zoneId: input.zoneId },
    select: { status: true },
  });
  if (!state || state.status === "DISABLED") return;
  await transaction.dnssecSigningJob.upsert({
    where: { zoneId: input.zoneId },
    create: {
      zoneId: input.zoneId,
      requestedById: input.actorId,
      requestId: input.requestId,
      status: "PENDING",
      phase: "SIGN_CURRENT_KEYS",
    },
    update: {
      requestedById: input.actorId,
      requestId: input.requestId,
      status: "PENDING",
      phase: "SIGN_CURRENT_KEYS",
      attempts: 0,
      availableAt: new Date(),
      leaseUntil: null,
      lastError: null,
    },
  });
}

export function isInternalDnssecSigningRequest(
  request: FastifyRequest,
  zoneId: string,
): boolean {
  const actorId = request.headers[signingActorHeader];
  const supplied = request.headers[signingTokenHeader];
  if (typeof actorId !== "string" || typeof supplied !== "string") return false;
  const expected = signingToken(
    request.server.appConfig.jwtSecret,
    zoneId,
    actorId,
  );
  const suppliedBytes = Buffer.from(supplied, "hex");
  const expectedBytes = Buffer.from(expected, "hex");
  return suppliedBytes.length === expectedBytes.length &&
    timingSafeEqual(suppliedBytes, expectedBytes);
}

export async function renewDnssecSigningLease(
  server: FastifyInstance,
  jobId: string,
  attempt: number,
  leaseDurationMs: number,
): Promise<boolean> {
  const renewed = await server.prisma.dnssecSigningJob.updateMany({
    where: { id: jobId, status: "RUNNING", attempts: attempt },
    data: { leaseUntil: new Date(Date.now() + leaseDurationMs) },
  });
  return renewed.count === 1;
}

export function startDnssecSigningLeaseRenewal(
  server: FastifyInstance,
  jobId: string,
  attempt: number,
  leaseDurationMs: number,
): () => void {
  let stopped = false;
  let renewalPending = false;
  const intervalMs = Math.max(1_000, Math.floor(leaseDurationMs / 3));
  const timer = setInterval(() => {
    if (stopped || renewalPending) return;
    renewalPending = true;
    void renewDnssecSigningLease(server, jobId, attempt, leaseDurationMs)
      .then((renewed) => {
        if (!renewed) {
          stopped = true;
          clearInterval(timer);
          server.log.warn(
            { signingJobId: jobId, attempt },
            "DNSSEC signing lease is no longer owned by this worker",
          );
        }
      })
      .catch((error: unknown) => {
        server.log.error(
          {
            signingJobId: jobId,
            attempt,
            errorType: error instanceof Error ? error.name : "UnknownError",
          },
          "DNSSEC signing lease renewal failed",
        );
      })
      .finally(() => {
        renewalPending = false;
      });
  }, intervalMs);
  timer.unref();
  return () => {
    stopped = true;
    clearInterval(timer);
  };
}

export async function runDnssecSigningJobs(
  server: FastifyInstance,
  concurrency: number,
  maxRetries: number,
): Promise<void> {
  const now = new Date();
  const dueJobs = await server.prisma.dnssecSigningJob.findMany({
    where: {
      OR: [
        {
          status: { in: ["PENDING", "RETRY_SCHEDULED", "WAITING_ROLLOVER"] },
          availableAt: { lte: now },
        },
        { status: "RUNNING", leaseUntil: { lt: now } },
      ],
    },
    orderBy: { availableAt: "asc" },
    take: concurrency,
  });
  for (const dueJob of dueJobs) {
    const leaseDurationMs = Math.max(
      60_000,
      server.appConfig.workerPollInterval * 4,
    );
    const leaseUntil = new Date(Date.now() + leaseDurationMs);
    const claimFilter = dueJob.status === "RUNNING"
      ? { status: "RUNNING" as const, leaseUntil: { lt: now } }
      : {
          status: dueJob.status,
          availableAt: { lte: now },
          OR: [{ leaseUntil: null }, { leaseUntil: { lt: now } }],
        };
    const claimed = await server.prisma.dnssecSigningJob.updateMany({
      where: { id: dueJob.id, ...claimFilter },
      data: {
        status: "RUNNING",
        attempts: { increment: 1 },
        leaseUntil,
        lastError: null,
      },
    });
    if (claimed.count !== 1) continue;

    const attempt = dueJob.attempts + 1;
    const stopRenewingLease = startDnssecSigningLeaseRenewal(
      server,
      dueJob.id,
      attempt,
      leaseDurationMs,
    );
    try {
      if (dueJob.phase === "RETIRE_ROLLOVER_KEYS") {
        await server.prisma.dnssecKey.updateMany({
          where: {
            zoneId: dueJob.zoneId,
            role: "ZSK",
            status: "ROLLOVER",
          },
          data: { status: "RETIRED", retiredAt: new Date() },
        });
      }
      let response: Awaited<ReturnType<typeof server.inject>>;
      try {
        response = await server.inject({
          method: "POST",
          url: `/api/v1/dns/zones/${dueJob.zoneId}/dnssec/sign`,
          headers: {
            [signingTokenHeader]: signingToken(
              server.appConfig.jwtSecret,
              dueJob.zoneId,
              dueJob.requestedById,
            ),
            [signingActorHeader]: dueJob.requestedById,
          },
        });
      } catch (error) {
        await recordSigningFailure(
          server,
          dueJob.id,
          attempt,
          maxRetries,
          error instanceof Error ? error.message : "Signing request failed",
        );
        continue;
      }

      if (response.statusCode >= 200 && response.statusCode < 300) {
        if (dueJob.phase === "SIGN_CURRENT_KEYS") {
          const [rolloverKeys, zone] = await Promise.all([
            server.prisma.dnssecKey.count({
              where: {
                zoneId: dueJob.zoneId,
                role: "ZSK",
                status: "ROLLOVER",
              },
            }),
            server.prisma.dnsZone.findUnique({
              where: { id: dueJob.zoneId },
              select: { defaultTtl: true },
            }),
          ]);
          if (rolloverKeys > 0 && zone) {
            const rolloverWaitMs = Math.max(300, zone.defaultTtl) * 1000;
            await server.prisma.dnssecSigningJob.updateMany({
              where: { id: dueJob.id, status: "RUNNING", attempts: attempt },
              data: {
                status: "WAITING_ROLLOVER",
                phase: "RETIRE_ROLLOVER_KEYS",
                availableAt: new Date(Date.now() + rolloverWaitMs),
                leaseUntil: null,
                lastError: null,
              },
            });
          } else {
            await markSigningJobSucceeded(server, dueJob.id, attempt);
          }
        } else {
          await markSigningJobSucceeded(server, dueJob.id, attempt);
        }
      } else {
        let errorMessage = `Signing endpoint returned HTTP ${response.statusCode}`;
        try {
          const body = response.json<{ error?: { message?: string } }>();
          if (body.error?.message) errorMessage = body.error.message;
        } catch {
          errorMessage = `Signing endpoint returned HTTP ${response.statusCode}`;
        }
        await recordSigningFailure(
          server,
          dueJob.id,
          attempt,
          maxRetries,
          errorMessage,
        );
      }
    } catch (error) {
      await recordSigningFailure(
        server,
        dueJob.id,
        attempt,
        maxRetries,
        error instanceof Error ? error.message : "DNSSEC signing worker failed",
      );
    } finally {
      stopRenewingLease();
    }
  }
}

async function markSigningJobSucceeded(
  server: FastifyInstance,
  jobId: string,
  attempt: number,
): Promise<void> {
  await server.prisma.dnssecSigningJob.updateMany({
    where: { id: jobId, status: "RUNNING", attempts: attempt },
    data: {
      status: "SUCCEEDED",
      phase: "SIGN_CURRENT_KEYS",
      leaseUntil: null,
      lastError: null,
    },
  });
}

async function recordSigningFailure(
  server: FastifyInstance,
  jobId: string,
  attempt: number,
  maxRetries: number,
  errorMessage: string,
): Promise<void> {
  const terminal = attempt >= maxRetries;
  const delayMs = Math.min(3_600_000, 30_000 * (2 ** Math.min(attempt - 1, 7)));
  try {
    await server.prisma.dnssecSigningJob.updateMany({
      where: { id: jobId, status: "RUNNING", attempts: attempt },
      data: {
        status: terminal ? "FAILED" : "RETRY_SCHEDULED",
        availableAt: new Date(Date.now() + delayMs),
        leaseUntil: null,
        lastError: errorMessage.slice(0, 500),
      },
    });
  } catch (error) {
    server.log.error(
      {
        signingJobId: jobId,
        attempt,
        errorType: error instanceof Error ? error.name : "UnknownError",
      },
      "DNSSEC signing failure could not be persisted; lease expiry is required for recovery",
    );
    throw error;
  }
  server.log.error(
    { signingJobId: jobId, attempt, terminal },
    "DNSSEC signing attempt failed",
  );
}
