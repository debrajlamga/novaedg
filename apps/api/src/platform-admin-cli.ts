import { isIP } from "node:net";
import { createPrismaClient } from "./database.js";
import { readConfig } from "./config.js";
import { recordAudit } from "./common.js";
import { PlatformRole, type Prisma } from "./generated/prisma/client.js";

/**
 * Prompt 15 — platform-admin bootstrap CLI.
 *
 * The first (and subsequent) platform admins are created here, never
 * via signup or API. Pattern after queue-worker-auth-cli.ts: explicit
 * authorization flag + confirmed database identity (name/host/port/
 * system_identifier/environment) must match the connected database,
 * all inside one transaction with an audit row.
 *
 * Usage:
 *   npm run platform:admin -- bootstrap <email> <OWNER|OPERATOR|AUDITOR>
 *   npm run platform:admin -- revoke <email>
 */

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
  if (environment.PLATFORM_ADMIN_CREDENTIALS_AUTHORIZED !== "true") {
    throw new Error("Platform admin changes require explicit authorization");
  }
  const target = {
    databaseName: environment.PLATFORM_ADMIN_CREDENTIALS_CONFIRM_DATABASE?.trim() ?? "",
    host: environment.PLATFORM_ADMIN_CREDENTIALS_CONFIRM_HOST?.trim().toLowerCase() ?? "",
    port: Number(environment.PLATFORM_ADMIN_CREDENTIALS_CONFIRM_PORT),
    systemIdentifier:
      environment.PLATFORM_ADMIN_CREDENTIALS_CONFIRM_SYSTEM_IDENTIFIER?.trim() ?? "",
    environment:
      environment.PLATFORM_ADMIN_CREDENTIALS_CONFIRM_ENVIRONMENT?.trim() ?? "",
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
    url.hostname.toLowerCase() !== target.host ||
    port !== target.port ||
    databaseName !== target.databaseName
  ) {
    throw new Error("Platform admin database URL does not match the confirmed target");
  }
  if (deploymentEnvironment !== "production" && isIP(target.host) === 0) {
    throw new Error("Non-production platform admin changes require an explicit IP host");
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

function parseRole(value: string): PlatformRole {
  if (value === "OWNER" || value === "OPERATOR" || value === "AUDITOR") {
    return PlatformRole[value];
  }
  throw new Error("Role must be OWNER, OPERATOR, or AUDITOR");
}

async function bootstrap(
  transaction: Prisma.TransactionClient,
  email: string,
  role: PlatformRole,
): Promise<{ userId: string; role: PlatformRole }> {
  const user = await transaction.user.findUnique({
    where: { email },
    select: { id: true },
  });
  if (!user) throw new Error("No user exists with that email; register the account first");
  const existing = await transaction.platformAdmin.findUnique({
    where: { userId: user.id },
    select: { id: true },
  });
  if (existing) throw new Error("User is already a platform admin");
  const created = await transaction.platformAdmin.create({
    data: { userId: user.id, role, active: true },
    select: { userId: true, role: true },
  });
  await recordAudit(transaction, {
    actorId: user.id,
    organizationId: null,
    action: "platform_admin.bootstrapped",
    resourceType: "platform_admin",
    resourceId: user.id,
    requestId: "platform-admin-cli",
    metadata: { role },
  });
  return created;
}

async function revoke(
  transaction: Prisma.TransactionClient,
  email: string,
): Promise<{ revoked: boolean }> {
  const user = await transaction.user.findUnique({
    where: { email },
    select: { id: true },
  });
  if (!user) throw new Error("No user exists with that email");
  const deleted = await transaction.platformAdmin.deleteMany({
    where: { userId: user.id },
  });
  if (deleted.count === 0) throw new Error("User is not a platform admin");
  await recordAudit(transaction, {
    actorId: user.id,
    organizationId: null,
    action: "platform_admin.revoked",
    resourceType: "platform_admin",
    resourceId: user.id,
    requestId: "platform-admin-cli",
  });
  return { revoked: true };
}

async function main(): Promise<void> {
  const [operation, email, roleValue, ...extra] = process.argv.slice(2);
  if (!operation || !email || extra.length > 0) {
    throw new Error(
      "Usage: platform:admin <bootstrap <email> <OWNER|OPERATOR|AUDITOR>|revoke <email>>",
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
      if (operation === "bootstrap") {
        if (!roleValue) throw new Error("bootstrap requires a role");
        return bootstrap(transaction, email, parseRole(roleValue));
      }
      if (operation === "revoke") {
        if (roleValue) throw new Error("revoke takes no role argument");
        return revoke(transaction, email);
      }
      throw new Error(
        "Usage: platform:admin <bootstrap <email> <OWNER|OPERATOR|AUDITOR>|revoke <email>>",
      );
    });
    process.stdout.write(`${JSON.stringify(result)}\n`);
  } finally {
    await prisma.$disconnect();
  }
}

void main().catch((error: unknown) => {
  process.stderr.write(JSON.stringify({
    errorCode: "platform_admin_operation_failed",
    errorType: error instanceof Error ? error.name : "UnknownError",
    message: error instanceof Error ? error.message : "Unknown error",
  }) + "\n");
  process.exitCode = 1;
});
