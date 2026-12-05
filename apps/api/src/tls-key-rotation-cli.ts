import "dotenv/config";
import { isIP } from "node:net";
import { Client, Pool } from "pg";
import { createPrismaClient } from "./database.js";
import { readConfig } from "./config.js";
import { rotateStoredTlsKeys } from "./tls-key-rotation.js";

interface RotationTarget {
  readonly databaseName: string;
  readonly host: string;
  readonly port: number;
  readonly systemIdentifier: string;
}

function getRotationTarget(
  databaseUrl: string,
  environment: NodeJS.ProcessEnv,
  deploymentEnvironment: string,
): RotationTarget {
  const expectedDatabaseName = environment.TLS_KEY_ROTATION_CONFIRM_DATABASE?.trim();
  const expectedHost = environment.TLS_KEY_ROTATION_CONFIRM_HOST?.trim().toLowerCase();
  const expectedPort = Number(environment.TLS_KEY_ROTATION_CONFIRM_PORT);
  const systemIdentifier = environment.TLS_KEY_ROTATION_CONFIRM_SYSTEM_IDENTIFIER?.trim();
  const expectedEnvironment = environment.TLS_KEY_ROTATION_CONFIRM_ENVIRONMENT?.trim();
  if (environment.TLS_KEY_ROTATION_AUTHORIZED !== "true") {
    throw new Error("TLS key rotation requires TLS_KEY_ROTATION_AUTHORIZED=true");
  }
  if (
    !expectedDatabaseName
    || !expectedHost
    || !Number.isInteger(expectedPort)
    || expectedPort < 1
    || expectedPort > 65535
    || !systemIdentifier
    || !/^[0-9]{10,20}$/.test(systemIdentifier)
    || !expectedEnvironment
    || expectedEnvironment !== deploymentEnvironment
  ) {
    throw new Error("TLS key rotation requires explicit matching database identity settings");
  }
  let url: URL;
  let databaseName: string;
  try {
    url = new URL(databaseUrl);
    databaseName = decodeURIComponent(url.pathname.replace(/^\/+/, ""));
  } catch {
    throw new Error("TLS key rotation database target is invalid");
  }
  const port = url.port ? Number(url.port) : 5432;
  if (
    !["postgres:", "postgresql:"].includes(url.protocol)
    || !databaseName
    || url.hostname.toLowerCase() !== expectedHost
    || port !== expectedPort
    || databaseName !== expectedDatabaseName
  ) {
    throw new Error("TLS key rotation database URL does not match explicit identity settings");
  }
  if (databaseName === "novaedge_m2_dev") {
    throw new Error("TLS key rotation is prohibited against novaedge_m2_dev");
  }
  return {
    databaseName,
    host: expectedHost,
    port,
    systemIdentifier,
  };
}

async function verifyRotationTarget(databaseUrl: string, target: RotationTarget): Promise<void> {
  const url = new URL(databaseUrl);
  url.searchParams.set(
    "options",
    "-c default_transaction_read_only=on -c statement_timeout=5000",
  );
  const client = new Client({ connectionString: url.toString(), connectionTimeoutMillis: 5000 });
  let connected = false;
  try {
    await client.connect();
    connected = true;
    const result = await client.query<{
      databaseName: string;
      defaultReadOnly: string;
      serverAddress: string | null;
      serverPort: number;
      systemIdentifier: string;
    }>(`
      SELECT current_database() AS "databaseName",
        current_setting('default_transaction_read_only') AS "defaultReadOnly",
        inet_server_addr()::text AS "serverAddress",
        inet_server_port() AS "serverPort",
        (SELECT system_identifier::text FROM pg_control_system()) AS "systemIdentifier"
    `);
    const identity = result.rows[0];
    if (
      identity?.databaseName !== target.databaseName
      || identity.defaultReadOnly !== "on"
      || !identity.serverAddress
      || isIP(identity.serverAddress) === 0
      || identity.serverPort !== target.port
      || identity.systemIdentifier !== target.systemIdentifier
    ) {
      throw new Error("Connected PostgreSQL identity does not match explicit TLS key rotation settings");
    }
  } catch {
    throw new Error("Unable to verify the TLS key rotation PostgreSQL identity");
  } finally {
    if (connected) await client.end();
  }
}

async function main(): Promise<void> {
  const config = readConfig(process.env);
  const provider = config.tlsEncryptionKeyProvider;
  if (!provider) {
    throw new Error("Certificate encryption keyring is not configured");
  }
  const target = getRotationTarget(
    config.databaseUrl,
    process.env,
    config.deploymentEnvironment,
  );
  await verifyRotationTarget(config.databaseUrl, target);

  const pool = new Pool({ connectionString: config.databaseUrl, max: 1 });
  const connection = await pool.connect();
  const prisma = createPrismaClient(config.databaseUrl);
  let locked = false;
  try {
    const identity = await connection.query<{
      databaseName: string;
      serverPort: number;
      systemIdentifier: string;
    }>(`
      SELECT current_database() AS "databaseName",
        inet_server_port() AS "serverPort",
        (SELECT system_identifier::text FROM pg_control_system()) AS "systemIdentifier"
    `);
    const actual = identity.rows[0];
    if (
      actual?.databaseName !== target.databaseName
      || actual.serverPort !== target.port
      || actual.systemIdentifier !== target.systemIdentifier
    ) {
      throw new Error("Database identity changed after TLS key rotation verification");
    }
    const lockResult = await connection.query<{ locked: boolean }>(
      "SELECT pg_try_advisory_lock(94571092, 9) AS locked",
    );
    locked = lockResult.rows[0]?.locked === true;
    if (!locked) throw new Error("Another TLS key rotation is already running");

    const result = await rotateStoredTlsKeys(prisma, provider);
    console.info(JSON.stringify({
      rotationId: result.id,
      status: result.status,
      targetKeyVersion: provider.activeKeyVersion,
    }));
  } finally {
    if (locked) {
      await connection.query("SELECT pg_advisory_unlock(94571092, 9)");
    }
    connection.release();
    await pool.end();
    await prisma.$disconnect();
  }
}

void main().catch((error: unknown) => {
  console.error(JSON.stringify({
    errorCode: "tls_key_rotation_failed",
    errorType: error instanceof Error ? error.name : "UnknownError",
  }));
  process.exitCode = 1;
});
