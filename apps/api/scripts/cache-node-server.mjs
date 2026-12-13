import { runCacheNodeAgent } from "../src/cache-node-runtime.js";
import { createPrismaClient } from "../src/database.js";
import { buildTestProcessEnvironment, inspectDatabaseIdentity, assertDatabaseIdentity } from "../scripts/database-safety.mjs";
import { distributedProxyCacheOptionsFromEnvironment } from "../src/distributed-proxy-cache-store.js";
import { z } from "zod";

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;

/**
 * Cache Node Server - runs the CacheNodeAgent to process purge deliveries
 * from the control plane. Two instances can run simultaneously and coordinate
 * via shared PostgreSQL and S3 storage.
 */
async function main() {
  // Read configuration from environment
  const apiBaseUrl = new URL(process.env.PROXY_CACHE_API_BASE_URL);
  const organizationId = process.env.PROXY_CACHE_ORG_ID ?? "org-test";
  const nodeId = process.env.PROXY_CACHE_NODE_ID ?? "node-test";

  // Validate organizationId and nodeId are valid UUIDs
  if (!uuidPattern.test(organizationId)) {
    console.error(`Invalid organizationId: ${organizationId}`);
    process.exit(1);
  }
  if (!uuidPattern.test(nodeId)) {
    console.error(`Invalid nodeId: ${nodeId}`);
    process.exit(1);
  }

  // Connect to the test database and verify identity
  const prisma = createPrismaClient(process.env.DATABASE_URL ?? "postgresql://postgres:postgres@localhost:5432/novaedge_m2_dev", {
    max: 1,
    idleTimeoutMillis: 20000,
    connectionTimeoutMillis: 5000,
    applicationName: `m29-cache-node-${nodeId}`,
  });

  try {
    await prisma.$connect();

    // Verify database identity in read-only mode
    const connectionUrl = new URL(process.env.DATABASE_URL ?? "postgresql://postgres:postgres@localhost:5432/novaedge_m2_dev");
    connectionUrl.searchParams.set("options", "-c default_transaction_read_only=on -c statement_timeout=5000");
    const { Client } = await import("pg");
    const client = new Client({ connectionString: connectionUrl.toString(), connectionTimeoutMillis: 5000 });
    await client.connect();

    const { defaultTransactionReadOnly: defaultReadOnly, serverAddress, serverPort, databaseName, systemIdentifier } = await client.query(`
      SELECT current_database() AS "databaseName",
        current_setting('default_transaction_read_only') AS "defaultReadOnly",
        host(inet_server_addr()) AS "serverAddress",
        inet_server_port() AS "serverPort",
        pg_integration.system_identifier() AS "systemIdentifier"
    `);

    assertDatabaseIdentity(
      { databaseName, host: serverAddress, port: serverPort, systemIdentifier },
      { databaseName: databaseName, host: serverAddress, port: serverPort, systemIdentifier: systemIdentifier?.trim() }
    );

    console.log(`Cache node ${nodeId} connected to database ${databaseName} (${serverAddress}:${serverPort})`);

    // Build the distributed cache storage options
    const storageOptions = distributedProxyCacheOptionsFromEnvironment(
      process.env,
      prisma,
      process.env.PROXY_CACHE_REGION,
    );

    if (!storageOptions) {
      console.error("No distributed cache storage options configured. Set PROXY_CACHE_BACKEND=shared.");
      process.exit(1);
    }

    // Create the purgeCache function for the CacheNodeAgent
    const purgeCache = async (
      orgId: string,
      appId: string,
      target: { scope: string; hostname?: string; pathPrefix?: string; zone?: string; requestTarget?: string },
    ) => {
      try {
        const result = await storageOptions.purge(
          { organizationId: orgId, applicationId: appId },
          target,
        );
        return { entriesRemoved: result.entriesRemoved, bytesRemoved: result.bytesRemoved };
      } catch (error) {
        console.error(`Cache purge failed for org=${orgId}, app=${appId}, target=${JSON.stringify(target)}:`, error);
        return { entriesRemoved: 0, bytesRemoved: 0, errorCode: (error as Error).name };
      }
    };

    // Run the CacheNodeAgent
    const { stop, completion } = startCacheNodeAgent({
      apiBaseUrl: apiBaseUrl.toString(),
      organizationId,
      nodeId,
      credential: process.env.PROXY_CACHE_CREDENTIAL ?? `cache-credential-${nodeId}`,
      purgeCache,
      pollIntervalMs: Number(process.env.PROXY_CACHE_POLL_INTERVAL ?? "1000"),
      requestTimeoutMs: Number(process.env.PROXY_CACHE_REQUEST_TIMEOUT_MS ?? "5000"),
      maximumBackoffMs: Number(process.env.PROXY_CACHE_MAXIMUM_BACKOFF_MS ?? "30000"),
    });

    // Wait for signal (process termination)
    const signal = AbortSignal.timeout(Infinity);
    signal.addEventListener("abort", async () => {
      await stop();
      await prisma.$disconnect();
      console.log(`Cache node ${nodeId} shutting down gracefully`);
      process.exit(0);
    });

    // Keep the process running
    await completion;

  } catch (error) {
    console.error("Cache node fatal error:", error);
    process.exit(1);
  }
}

main().catch((error) => {
  console.error("Uncaught exception:", error);
  process.exit(1);
});