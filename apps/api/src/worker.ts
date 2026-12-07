import { readConfig } from "./config.js";
import { createPrismaClient } from "./database.js";
import { createAppServer } from "./app.js";
import {
  closeMetricsServer,
  getServiceMetrics,
  startMetricsServer,
} from "./metrics.js";
import { startDomainMonitor } from "./domain-monitor.js";
import { log } from "./logger.js";
import { startProxySynchronizationWorker } from "./proxy-synchronization-worker.js";
import { startProxyOriginHealthWorker } from "./proxy-origin-health-worker.js";
import { startTlsCertificateWorker } from "./tls-certificate-worker.js";
import { startPersistentQueueWorker } from "./job-queue-worker.js";
import {
  requireQueueWorkerAuthenticated,
  type QueueWorkerCredentials,
} from "./queue-worker-auth.js";
import {
  getTestDatabaseUrl,
  verifyTestDatabaseIdentity,
} from "./test-database-safety.js";
import {
  closeWorkerHealthServer,
  startWorkerHealthServer,
} from "./worker-health-server.js";
import { isClamAvReady } from "./support-attachment-scanner.js";

async function main(): Promise<void> {
  const config = readConfig();
  if (!config.workerEnabled) {
    log("info", "Domain verification worker disabled", {});
    return;
  }
  if (!config.queueWorkerId || !config.queueWorkerToken) {
    throw new Error("Queue worker credentials are required when WORKER_ENABLED=true");
  }
  const credentials: QueueWorkerCredentials = {
    workerId: config.queueWorkerId,
    token: config.queueWorkerToken,
  };
  const testDatabaseUrl = config.nodeEnv === "test"
    ? getTestDatabaseUrl()
    : undefined;
  const prisma = createPrismaClient(config.databaseUrl, {
    max: config.databasePoolMax,
    idleTimeoutMillis: config.databasePoolIdleTimeoutMs,
    connectionTimeoutMillis: config.databasePoolConnectionTimeoutMs,
    applicationName: config.instanceId,
  });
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
    "worker",
  );
  await requireQueueWorkerAuthenticated(prisma, credentials);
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
  const persistentQueueWorker = startPersistentQueueWorker(server, {
    credentials,
    concurrency: config.queueWorkerConcurrency,
    pollIntervalMs: config.queuePollIntervalMs,
    leaseDurationMs: config.queueJobLeaseMs,
    onAuthenticationFailure: () => {
      process.exitCode = 1;
      process.kill(process.pid, "SIGTERM");
    },
  });
  let healthServer: import("node:http").Server | undefined;
  let metricsServer: import("node:http").Server | undefined;
  try {
    healthServer = await startWorkerHealthServer({
      host: config.host,
      port: config.port,
      instanceId: config.instanceId,
      getStatus: () => persistentQueueWorker.getStatus(),
      isAttachmentScannerReady: () => isClamAvReady({
        host: config.clamAvHost,
        port: config.clamAvPort,
        timeoutMs: Math.min(config.clamAvTimeoutMs, 1_000),
      }),
      onReadinessError: (error) => log(
        "error",
        "Worker readiness check failed",
        { error: error instanceof Error ? error.message : "Unknown readiness failure" },
      ),
    });
    if (config.metricsEnabled) {
      const metrics = getServiceMetrics(server);
      if (!metrics || !config.metricsToken) {
        throw new Error("Metrics are enabled without a registry or bearer token");
      }
      metricsServer = await startMetricsServer(metrics, {
        host: config.metricsHost,
        port: config.metricsPort,
        token: config.metricsToken,
        service: "worker",
        instanceId: config.instanceId,
      });
    }
  } catch (error) {
    await Promise.all([
      monitor.stop(),
      proxySynchronization?.stop() ?? Promise.resolve(),
      proxyOriginHealth.stop(),
      tlsCertificateWorker.stop(),
      persistentQueueWorker.stop(),
      healthServer ? closeWorkerHealthServer(healthServer) : Promise.resolve(),
      metricsServer ? closeMetricsServer(metricsServer) : Promise.resolve(),
    ]);
    await server.close();
    await prisma.$disconnect();
    throw error;
  }
  let shuttingDown = false;
  const shutdown = (signal: NodeJS.Signals): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    void Promise.all([
      monitor.stop(),
      proxySynchronization?.stop() ?? Promise.resolve(),
      proxyOriginHealth.stop(),
      tlsCertificateWorker.stop(),
      persistentQueueWorker.stop(),
    ])
      .then(async () => {
        await Promise.all([
          healthServer ? closeWorkerHealthServer(healthServer) : Promise.resolve(),
          metricsServer ? closeMetricsServer(metricsServer) : Promise.resolve(),
        ]);
        await server.close();
        await prisma.$disconnect();
      })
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
  if (!proxySynchronization) {
    log("info", "Proxy runtime synchronization worker disabled: PROXY_SYNC_DIR is unset", {});
  }
  log("info", "Domain verification worker started", {
    instanceId: config.instanceId,
    workerId: credentials.workerId,
    concurrency: config.workerConcurrency,
    pollIntervalMs: config.workerPollInterval,
  });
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
