import { readConfig } from "./config.js";
import { createPrismaClient } from "./database.js";
import { createAppServer } from "./app.js";
import {
  cleanupExpiredSmtpAuthBuckets,
  createSmtpSubmissionServer,
} from "./email-submission.js";
import { log } from "./logger.js";

async function main(): Promise<void> {
  const config = readConfig();
  if (!config.smtpSubmissionEnabled) {
    throw new Error("SMTP_SUBMISSION_ENABLED must be true for the SMTP service");
  }
  const prisma = createPrismaClient(config.databaseUrl, {
    max: config.databasePoolMax,
    idleTimeoutMillis: config.databasePoolIdleTimeoutMs,
    connectionTimeoutMillis: config.databasePoolConnectionTimeoutMs,
    applicationName: config.instanceId,
  });
  await prisma.$connect();
  const app = createAppServer(config, prisma);
  const smtp = await createSmtpSubmissionServer(app, config);
  try {
    await new Promise<void>((resolve, reject) => {
      smtp.once("error", reject);
      smtp.listen(config.smtpSubmissionPort, config.smtpSubmissionHost, () => {
        smtp.off("error", reject);
        resolve();
      });
    });
  } catch (error) {
    await prisma.$disconnect();
    throw error;
  }
  log("info", "NOVAEDGE SMTP submission listener started", {
    host: config.smtpSubmissionHost,
    port: config.smtpSubmissionPort,
  });

  const cleanExpiredAuthBuckets = (): void => {
    void cleanupExpiredSmtpAuthBuckets(app).catch((error: unknown) => {
      log("error", "SMTP authentication rate-limit cleanup failed", {
        errorType: error instanceof Error ? error.name : "UnknownError",
      });
    });
  };
  cleanExpiredAuthBuckets();
  const authBucketCleanupTimer = setInterval(cleanExpiredAuthBuckets, 15 * 60_000);
  authBucketCleanupTimer.unref();

  let stopping = false;
  const shutdown = (): void => {
    if (stopping) return;
    stopping = true;
    clearInterval(authBucketCleanupTimer);
    smtp.close((error?: Error) => {
      if (error) {
        log("error", "SMTP listener shutdown failed", { errorType: error.name });
        process.exitCode = 1;
      }
      void app.close()
        .then(() => prisma.$disconnect())
        .catch((closeError: unknown) => {
          log("error", "SMTP service shutdown failed", {
            errorType: closeError instanceof Error ? closeError.name : "UnknownError",
          });
          process.exitCode = 1;
        });
    });
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
}

main().catch((error: unknown) => {
  log("error", "SMTP service failed to start", {
    errorType: error instanceof Error ? error.name : "UnknownError",
  });
  process.exitCode = 1;
});
