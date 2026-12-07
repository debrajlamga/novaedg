import { readConfig, type AppConfig } from "./config.js";
import { createAppServer, markServerDraining } from "./app.js";
import { createPrismaClient } from "./database.js";
import { log } from "./logger.js";
import type { FastifyInstance } from "fastify";
import { startDomainMonitor } from "./domain-monitor.js";
import { startProxySynchronizationWorker } from "./proxy-synchronization-worker.js";
import { startTlsCertificateWorker } from "./tls-certificate-worker.js";
import {
  closeMetricsServer,
  getServiceMetrics,
  startMetricsServer,
} from "./metrics.js";
import {
  getTestDatabaseUrl,
  verifyTestDatabaseIdentity,
} from "./test-database-safety.js";

export { createAppServer };

export async function startServer(config: AppConfig): Promise<FastifyInstance> {
  const prisma = createPrismaClient(config.databaseUrl, {
    max: config.databasePoolMax,
    idleTimeoutMillis: config.databasePoolIdleTimeoutMs,
    connectionTimeoutMillis: config.databasePoolConnectionTimeoutMs,
    applicationName: config.instanceId,
  });
  try {
    await prisma.$connect();
    if (config.nodeEnv === "test") {
      await verifyTestDatabaseIdentity(prisma, getTestDatabaseUrl());
    }
  } catch (error) {
    await prisma.$disconnect();
    throw error;
  }
  const server = createAppServer(config, prisma);
  let metricsServer: import("node:http").Server | undefined;
  let monitor: ReturnType<typeof startDomainMonitor> | undefined;
  let proxySynchronization:
    | ReturnType<typeof startProxySynchronizationWorker>
    | undefined;
  let tlsCertificateWorker:
    | ReturnType<typeof startTlsCertificateWorker>
    | undefined;
  server.addHook("onClose", async () => {
    try {
      await Promise.all([
        monitor?.stop() ?? Promise.resolve(),
        proxySynchronization?.stop() ?? Promise.resolve(),
        tlsCertificateWorker?.stop() ?? Promise.resolve(),
        metricsServer ? closeMetricsServer(metricsServer) : Promise.resolve(),
      ]);
    } finally {
      await prisma.$disconnect();
    }
  });
  try {
    await server.listen({ port: config.port, host: config.host });
    if (config.metricsEnabled) {
      const metrics = getServiceMetrics(server);
      if (!metrics || !config.metricsToken) {
        throw new Error("Metrics are enabled without a registry or bearer token");
      }
      metricsServer = await startMetricsServer(metrics, {
        host: config.metricsHost,
        port: config.metricsPort,
        token: config.metricsToken,
        service: "api",
        instanceId: config.instanceId,
      });
    }
  } catch (error) {
    await server.close();
    throw error;
  }
  if (config.workerEnabled) {
    monitor = startDomainMonitor(
      server,
      config.workerPollInterval,
      config.workerConcurrency,
      config.workerMaxRetries,
    );
    tlsCertificateWorker = startTlsCertificateWorker(
      server,
      config.workerPollInterval,
    );
    if (config.proxySyncDirectory) {
      proxySynchronization = startProxySynchronizationWorker(
        server,
        config.proxySyncDirectory,
        config.workerPollInterval,
        config.workerMaxRetries,
      );
    }
  }
  return server;
}

async function main(): Promise<void> {
  const config = readConfig();
  const server = await startServer(config);
  log("info", "API server listening", {
    host: config.host,
    port: config.port,
    instanceId: config.instanceId,
    environment: config.nodeEnv,
  });

  let shuttingDown = false;
  const shutdown = (signal: NodeJS.Signals): void => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    markServerDraining(server);
    log("info", "API server shutting down", { signal });
    setTimeout(() => {
      void server.close().then(() => {
        log("info", "API server stopped", { signal });
      }).catch((error: unknown) => {
        const errorType = error instanceof Error ? error.name : "UnknownError";
        log("error", "API server shutdown failed", { errorType });
        process.exitCode = 1;
      });
    }, config.serverDrainDelayMs);
  };

  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((error: unknown) => {
    const errorType = error instanceof Error ? error.name : "UnknownError";
    log("error", "API server failed to start", { errorType });
    process.exitCode = 1;
  });
}
