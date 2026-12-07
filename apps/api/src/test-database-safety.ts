import type { PrismaClient } from "./generated/prisma/client.js";
import { isIP } from "node:net";

const unsafeDatabaseName = /(^|[_-])(dev|development|prod|production)([_-]|$)/i;
const allowedHosts = new Set([
  "localhost",
  "127.0.0.1",
  "::1",
  "[::1]",
  "postgres",
  "postgres-shadow",
]);
const runIdentifierPattern = /^[A-Za-z0-9][A-Za-z0-9_-]{3,63}$/;

function parseDatabaseUrl(value: string, variableName: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${variableName} must be a valid PostgreSQL URL`);
  }
  if (!["postgres:", "postgresql:"].includes(url.protocol) || !url.hostname) {
    throw new Error(`${variableName} must use PostgreSQL`);
  }
  return url;
}

function databaseName(url: URL): string {
  let name: string;
  try {
    name = decodeURIComponent(url.pathname.replace(/^\/+/, ""));
  } catch {
    throw new Error("TEST_DATABASE_URL must contain a valid database name");
  }
  if (!name || name.includes("/")) {
    throw new Error("TEST_DATABASE_URL must name exactly one database");
  }
  return name;
}

export function getTestDatabaseUrl(
  environment: NodeJS.ProcessEnv = process.env,
): string {
  const value = environment.TEST_DATABASE_URL;
  if (!value) throw new Error("TEST_DATABASE_URL is required");

  const url = parseDatabaseUrl(value, "TEST_DATABASE_URL");
  const name = databaseName(url);
  const expectedHost = environment.TEST_DATABASE_HOST?.trim().toLowerCase();
  const expectedPort = environment.TEST_DATABASE_PORT?.trim();
  const port = Number(expectedPort);
  const runId = environment.TEST_DATABASE_RUN_ID?.trim();
  if (!allowedHosts.has(url.hostname.toLowerCase())) {
    throw new Error("TEST_DATABASE_URL must use an approved local PostgreSQL host");
  }
  if (!expectedHost || expectedHost !== url.hostname.toLowerCase()) {
    throw new Error("TEST_DATABASE_HOST must explicitly match the test URL host");
  }
  if (
    !expectedPort
    || !Number.isInteger(port)
    || port < 1
    || port > 65535
    || port !== Number(url.port || "5432")
  ) {
    throw new Error("TEST_DATABASE_PORT must explicitly match the test URL port");
  }
  if (
    name !== environment.TEST_DATABASE_NAME ||
    !name.endsWith("_test") ||
    unsafeDatabaseName.test(name) ||
    !runId ||
    !runIdentifierPattern.test(runId) ||
    !name.includes(runId)
  ) {
    throw new Error("TEST_DATABASE_NAME must match a uniquely named disposable _test database");
  }
  if (
    environment.TEST_DATABASE_ENVIRONMENT !== "test" ||
    environment.TEST_DATABASE_DISPOSABLE !== "true"
  ) {
    throw new Error("Test database environment and disposable designation must be explicit");
  }
  if (
    environment.DEVELOPMENT_DATABASE_URL ||
    environment.PRODUCTION_DATABASE_URL ||
    environment.NODE_ENV === "production" ||
    environment.DEPLOYMENT_ENVIRONMENT === "production"
  ) {
    throw new Error("Conflicting development or production database selection is not allowed");
  }
  if (
    !environment.TEST_DATABASE_SYSTEM_IDENTIFIER ||
    !/^[0-9]{10,20}$/.test(environment.TEST_DATABASE_SYSTEM_IDENTIFIER)
  ) {
    throw new Error("TEST_DATABASE_SYSTEM_IDENTIFIER must be explicitly supplied");
  }

  const applicationUrlValue = environment.DATABASE_URL;
  if (applicationUrlValue) {
    const applicationUrl = parseDatabaseUrl(applicationUrlValue, "DATABASE_URL");
    const sameTarget = applicationUrl.hostname.toLowerCase() === url.hostname.toLowerCase() &&
      (applicationUrl.port || "5432") === (url.port || "5432") &&
      databaseName(applicationUrl) === name;
    if (!sameTarget) {
      throw new Error("DATABASE_URL conflicts with the explicit disposable test target");
    }
  }

  return value;
}

export async function verifyTestDatabaseIdentity(
  prisma: PrismaClient,
  databaseUrl: string,
  environment: NodeJS.ProcessEnv = process.env,
): Promise<void> {
  const expectedDatabase = environment.TEST_DATABASE_NAME;
  const expectedSystemIdentifier = environment.TEST_DATABASE_SYSTEM_IDENTIFIER;
  const expectedPort = Number(environment.TEST_DATABASE_PORT);
  const expectedServerPort = Number(
    environment.TEST_DATABASE_SERVER_PORT ?? environment.TEST_DATABASE_PORT,
  );
  if (
    !expectedDatabase ||
    !expectedSystemIdentifier ||
    !Number.isInteger(expectedPort) ||
    !Number.isInteger(expectedServerPort) ||
    expectedServerPort < 1 ||
    expectedServerPort > 65535
  ) {
    throw new Error("Disposable PostgreSQL identity must be explicitly supplied");
  }
  let rows: readonly {
    databaseName: string;
    systemIdentifier: string;
    serverAddress: string | null;
    serverPort: number;
  }[];
  try {
    rows = await prisma.$queryRaw<typeof rows>`
      SELECT current_database() AS "databaseName",
        host(inet_server_addr()) AS "serverAddress",
        inet_server_port() AS "serverPort",
        (SELECT system_identifier::text FROM pg_control_system()) AS "systemIdentifier"
    `;
  } catch {
    throw new Error("Unable to verify the disposable PostgreSQL identity");
  }
  if (
    rows[0]?.databaseName !== expectedDatabase ||
    rows[0].databaseName !== databaseName(parseDatabaseUrl(databaseUrl, "TEST_DATABASE_URL")) ||
    rows[0]?.systemIdentifier !== expectedSystemIdentifier ||
    !rows[0].serverAddress ||
    isIP(rows[0].serverAddress) === 0 ||
    rows[0].serverPort !== expectedServerPort
  ) {
    throw new Error("Connected PostgreSQL name, server, or system identity does not match the explicit disposable database");
  }
}
