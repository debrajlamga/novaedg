import type { FastifyInstance } from "fastify";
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
      await runDnssecSigningJobs(server, concurrency, maxRetries);
    } finally {
      activeSweeps -= 1;
    }
  };

  const timer = setInterval(() => {
    void runSweep().catch((error: unknown) => {
      server.log.error({
        errorType: error instanceof Error ? error.name : "UnknownError",
      }, "DNSSEC signing worker sweep failed");
    });
  }, intervalMs);
  timer.unref();
  void runSweep().catch((error: unknown) => {
    server.log.error({
      errorType: error instanceof Error ? error.name : "UnknownError",
    }, "Initial DNSSEC signing worker sweep failed");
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
