import { readConfig, type AppConfig } from "./config.js";
import { createAppServer } from "./app.js";
import { createPrismaClient } from "./database.js";
import { log } from "./logger.js";
import type { FastifyInstance } from "fastify";
import { startDomainMonitor } from "./domain-monitor.js";
import { startProxySynchronizationWorker } from "./proxy-synchronization-worker.js";
import { startTlsCertificateWorker } from "./tls-certificate-worker.js";

export { createAppServer };

export async function startServer(config: AppConfig): Promise<FastifyInstance> {
  const prisma = createPrismaClient(config.databaseUrl);
  await prisma.$connect();
  const server = createAppServer(config, prisma);
  let monitor: ReturnType<typeof startDomainMonitor> | undefined;
  let proxySynchronization:
    | ReturnType<typeof startProxySynchronizationWorker>
    | undefined;
  let tlsCertificateWorker:
    | ReturnType<typeof startTlsCertificateWorker>
    | undefined;
  if (config.workerEnabled) {
    server.addHook("onClose", async () => {
      await Promise.all([
        monitor?.stop() ?? Promise.resolve(),
        proxySynchronization?.stop() ?? Promise.resolve(),
        tlsCertificateWorker?.stop() ?? Promise.resolve(),
      ]);
    });
  }
  try {
    await server.listen({ port: config.port, host: config.host });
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
    environment: config.nodeEnv,
  });

  let shuttingDown = false;
  const shutdown = (signal: NodeJS.Signals): void => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    log("info", "API server shutting down", { signal });
    void server.close().then(() => {
      log("info", "API server stopped", { signal });
    }).catch((error: unknown) => {
      const errorType = error instanceof Error ? error.name : "UnknownError";
      log("error", "API server shutdown failed", { errorType });
      process.exitCode = 1;
    });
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
