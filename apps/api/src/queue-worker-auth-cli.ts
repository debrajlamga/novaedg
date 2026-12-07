import { isIP } from "node:net";
import { createPrismaClient } from "./database.js";
import { readConfig } from "./config.js";
import {
  issueQueueWorkerIdentityInTransaction,
  revokeQueueWorkerCredentialInTransaction,
  revokeQueueWorkerIdentityInTransaction,
  rotateQueueWorkerCredentialInTransaction,
} from "./queue-worker-auth.js";
import type { Prisma } from "./generated/prisma/client.js";

type ConfirmedTarget = {
  readonly databaseName: string;
  readonly host: string;
  readonly port: number;
  readonly systemIdentifier: string;
  readonly environment: string;
};

function readConfirmedTarget(
  databaseUrl: string,
  environment: NodeJS.ProcessEnv,
  deploymentEnvironment: string,
): ConfirmedTarget {
  if (environment.QUEUE_WORKER_CREDENTIALS_AUTHORIZED !== "true") {
    throw new Error("Worker credential changes require explicit authorization");
  }
  const target = {
    databaseName: environment.QUEUE_WORKER_CREDENTIALS_CONFIRM_DATABASE?.trim() ?? "",
    host: environment.QUEUE_WORKER_CREDENTIALS_CONFIRM_HOST?.trim().toLowerCase() ?? "",
    port: Number(environment.QUEUE_WORKER_CREDENTIALS_CONFIRM_PORT),
    systemIdentifier:
      environment.QUEUE_WORKER_CREDENTIALS_CONFIRM_SYSTEM_IDENTIFIER?.trim() ?? "",
    environment:
      environment.QUEUE_WORKER_CREDENTIALS_CONFIRM_ENVIRONMENT?.trim() ?? "",
  };
  if (
    !target.databaseName ||
    !target.host ||
    !Number.isInteger(target.port) ||
    target.port < 1 ||
    target.port > 65535 ||
    !/^[0-9]{10,20}$/.test(target.systemIdentifier) ||
    target.environment !== deploymentEnvironment
  ) {
    throw new Error("Explicit matching database identity settings are required");
  }
  const url = new URL(databaseUrl);
  const databaseName = decodeURIComponent(url.pathname.replace(/^\/+/, ""));
  const port = url.port ? Number(url.port) : 5432;
  if (
    !["postgres:", "postgresql:"].includes(url.protocol) ||
    !databaseName ||
    databaseName === "novaedge_m2_dev" ||
    url.hostname.toLowerCase() !== target.host ||
    port !== target.port ||
    databaseName !== target.databaseName
  ) {
    throw new Error("Worker credential database URL does not match the confirmed target");
  }
  if (deploymentEnvironment !== "production" && isIP(target.host) === 0) {
    throw new Error("Non-production credential changes require an explicit IP host");
  }
  return target;
}

async function assertDatabaseIdentity(
  transaction: Prisma.TransactionClient,
  target: ConfirmedTarget,
): Promise<void> {
  const [identity] = await transaction.$queryRaw<Array<{
    databaseName: string;
    serverAddress: string | null;
    serverPort: number;
    systemIdentifier: string;
  }>>`
    SELECT current_database() AS "databaseName",
      host(inet_server_addr()) AS "serverAddress",
      inet_server_port() AS "serverPort",
      (SELECT system_identifier::text FROM pg_control_system()) AS "systemIdentifier"
  `;
  if (
    identity?.databaseName !== target.databaseName ||
    identity.serverPort !== target.port ||
    identity.systemIdentifier !== target.systemIdentifier ||
    !identity.serverAddress ||
    isIP(identity.serverAddress) === 0 ||
    (isIP(target.host) !== 0 && identity.serverAddress !== target.host)
  ) {
    throw new Error("Connected PostgreSQL identity does not match the confirmed target");
  }
}

async function performOperation(
  transaction: Prisma.TransactionClient,
  operation: string,
  subject: string,
) {
  switch (operation) {
    case "issue":
      return issueQueueWorkerIdentityInTransaction(transaction, subject);
    case "rotate":
      return rotateQueueWorkerCredentialInTransaction(transaction, subject);
    case "revoke-credential":
      return {
        revoked: await revokeQueueWorkerCredentialInTransaction(transaction, subject),
      };
    case "revoke-worker":
      return {
        revoked: await revokeQueueWorkerIdentityInTransaction(transaction, subject),
      };
    default:
      throw new Error(
        "Usage: queue:worker-auth <issue|rotate|revoke-credential|revoke-worker> <worker-name-or-id>",
      );
  }
}

async function main(): Promise<void> {
  const [operation, subject, ...extra] = process.argv.slice(2);
  if (!operation || !subject || extra.length > 0) {
    throw new Error(
      "Usage: queue:worker-auth <issue|rotate|revoke-credential|revoke-worker> <worker-name-or-id>",
    );
  }
  const config = readConfig(process.env);
  const target = readConfirmedTarget(
    config.databaseUrl,
    process.env,
    config.deploymentEnvironment,
  );
  const prisma = createPrismaClient(config.databaseUrl);
  try {
    const result = await prisma.$transaction(async (transaction) => {
      await assertDatabaseIdentity(transaction, target);
      return performOperation(transaction, operation, subject);
    });
    process.stdout.write(`${JSON.stringify(result)}\n`);
  } finally {
    await prisma.$disconnect();
  }
}

void main().catch((error: unknown) => {
  process.stderr.write(JSON.stringify({
    errorCode: "queue_worker_credential_operation_failed",
    errorType: error instanceof Error ? error.name : "UnknownError",
  }) + "\n");
  process.exitCode = 1;
});
