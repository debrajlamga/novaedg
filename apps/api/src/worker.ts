import { readConfig } from "./config.js";
import { createPrismaClient } from "./database.js";
import { createAppServer } from "./app.js";
import { startDomainMonitor } from "./domain-monitor.js";
import { log } from "./logger.js";
import { startProxySynchronizationWorker } from "./proxy-synchronization-worker.js";
import { startProxyOriginHealthWorker } from "./proxy-origin-health-worker.js";
import { startTlsCertificateWorker } from "./tls-certificate-worker.js";
import {
  getTestDatabaseUrl,
  verifyTestDatabaseIdentity,
} from "./test-database-safety.js";

async function main(): Promise<void> {
  const config = readConfig();
  if (!config.workerEnabled) {
    log("info", "Domain verification worker disabled", {});
    return;
  }
  const testDatabaseUrl = config.nodeEnv === "test"
    ? getTestDatabaseUrl()
    : undefined;
  const prisma = createPrismaClient(config.databaseUrl);
  let connected = false;
  for (let attempt = 1; attempt <= 5 && !connected; attempt += 1) {
    try {
      await prisma.$connect();
      connected = true;
    } catch (error) {
      if (attempt === 5) throw error;
      await new Promise((resolve) => setTimeout(resolve, 1_000 * (2 ** (attempt - 1))));
    }
  }
  if (testDatabaseUrl) {
    await verifyTestDatabaseIdentity(prisma, testDatabaseUrl);
  }
  const server = createAppServer(
    { ...config, workerEnabled: true },
    prisma,
  );
  const monitor = startDomainMonitor(
    server,
    config.workerPollInterval,
    config.workerConcurrency,
    config.workerMaxRetries,
  );
  const proxySynchronization = config.proxySyncDirectory
    ? startProxySynchronizationWorker(
      server,
      config.proxySyncDirectory,
      config.workerPollInterval,
      config.workerMaxRetries,
    )
    : null;
  const proxyOriginHealth = startProxyOriginHealthWorker(
    server,
    config.workerPollInterval,
    Math.min(4, config.workerConcurrency),
    config.workerMaxRetries,
  );
  const tlsCertificateWorker = startTlsCertificateWorker(
    server,
    config.workerPollInterval,
  );
  if (!proxySynchronization) {
    log("info", "Proxy runtime synchronization worker disabled: PROXY_SYNC_DIR is unset", {});
  }
  log("info", "Domain verification worker started", {
    concurrency: config.workerConcurrency,
    pollIntervalMs: config.workerPollInterval,
  });

  let shuttingDown = false;
  const shutdown = (signal: NodeJS.Signals): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    void Promise.all([
      monitor.stop(),
      proxySynchronization?.stop() ?? Promise.resolve(),
      proxyOriginHealth.stop(),
      tlsCertificateWorker.stop(),
    ])
      .then(() => server.close())
      .then(() => log("info", "Domain verification worker stopped", { signal }))
      .catch((error: unknown) => {
        log("error", "Domain verification worker shutdown failed", {
          errorType: error instanceof Error ? error.name : "UnknownError",
        });
        process.exitCode = 1;
      });
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
}

main().catch((error: unknown) => {
  log("error", "Domain verification worker failed to start", {
    errorType: error instanceof Error ? error.name : "UnknownError",
    errorMessage:
      error instanceof Error
        ? error.message.slice(0, 300)
        : "Unknown startup error",
    ...(
      error instanceof Error && "code" in error &&
      typeof error.code === "string"
        ? { errorCode: error.code }
        : {}
    ),
  });
  process.exitCode = 1;
});
