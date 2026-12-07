import { PrismaPg } from "@prisma/adapter-pg";
import { Pool } from "pg";
import { PrismaClient } from "./generated/prisma/client.js";
import { log } from "./logger.js";

export interface DatabasePoolOptions {
  readonly max?: number;
  readonly idleTimeoutMillis?: number;
  readonly connectionTimeoutMillis?: number;
  readonly applicationName?: string;
}

export interface DatabasePoolMetrics {
  readonly max: number;
  readonly total: number;
  readonly idle: number;
  readonly waiting: number;
}

const databasePools = new WeakMap<PrismaClient, Pool>();

export function createPrismaClient(
  databaseUrl: string,
  options: DatabasePoolOptions = {},
): PrismaClient {
  const pool = new Pool({
    connectionString: databaseUrl,
    max: options.max ?? 10,
    idleTimeoutMillis: options.idleTimeoutMillis ?? 30_000,
    connectionTimeoutMillis: options.connectionTimeoutMillis ?? 5_000,
    ...(options.applicationName
      ? { application_name: `novaedge-${options.applicationName}` }
      : {}),
  });
  pool.on("error", (error: Error) => {
    const databaseError = error as Error & { code?: unknown; syscall?: unknown };
    log("error", "PostgreSQL connection pool reported an idle client error", {
      errorType: error.name,
      ...(typeof databaseError.code === "string"
        ? { errorCode: databaseError.code }
        : {}),
      ...(typeof databaseError.syscall === "string"
        ? { syscall: databaseError.syscall }
        : {}),
    });
  });
  const adapter = new PrismaPg(pool, { disposeExternalPool: true });
  const client = new PrismaClient({ adapter });
  databasePools.set(client, pool);
  return client;
}

export function getDatabasePoolMetrics(
  client: PrismaClient,
): DatabasePoolMetrics | null {
  const pool = databasePools.get(client);
  if (!pool) return null;
  return {
    max: pool.options.max ?? 10,
    total: pool.totalCount,
    idle: pool.idleCount,
    waiting: pool.waitingCount,
  };
}
