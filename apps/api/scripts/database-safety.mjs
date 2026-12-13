import { isIP } from "node:net";
import { readFileSync } from "node:fs";
import { isAbsolute } from "node:path";
import { Client } from "pg";

const localHosts = new Set(["localhost", "127.0.0.1", "::1", "[::1]", "postgres", "postgres-shadow"]);
const unsafeTestDatabaseName = /(^|[_-])(dev|development|prod|production)([_-]|$)/i;
const systemIdentifierPattern = /^\d{10,20}$/;
const runIdentifierPattern = /^[A-Za-z0-9][A-Za-z0-9_-]{3,63}$/;
const prismaConfigFallbackUrl = "postgresql://127.0.0.1:5432/novaedge_prisma_config";
const databaseVariablePrefixes = ["TEST_", "DEVELOPMENT_", "PRODUCTION_"];

function requiredValue(environment, key) {
  const value = environment[key]?.trim();
  if (!value) throw new Error(`Missing required database safety setting: ${key}`);
  return value;
}

function configuredDatabaseUrl(environment, key, required = true) {
  const directValue = environment[key]?.trim();
  const fileVariable = `${key}_FILE`;
  const filePath = environment[fileVariable]?.trim();
  if (directValue && filePath) {
    throw new Error(`Configure only one of ${key} and ${fileVariable}`);
  }
  if (!filePath) {
    if (!directValue && required) {
      throw new Error(`Missing required database safety setting: ${key}`);
    }
    return directValue || undefined;
  }
  if (!isAbsolute(filePath)) {
    throw new Error(`${fileVariable} must be an absolute path`);
  }
  let value;
  try {
    value = readFileSync(filePath, "utf8").trim();
  } catch {
    throw new Error(`${fileVariable} could not be read`);
  }
  if (!value && required) {
    throw new Error(`${fileVariable} must contain a value`);
  }
  return value || undefined;
}

function parseDatabaseUrl(value, variableName) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${variableName} must be a valid PostgreSQL URL`);
  }
  if (!["postgres:", "postgresql:"].includes(url.protocol) || !url.hostname) {
    throw new Error(`${variableName} must identify a PostgreSQL host`);
  }
  let databaseName;
  try {
    databaseName = decodeURIComponent(url.pathname.replace(/^\/+/, ""));
  } catch {
    throw new Error(`${variableName} must contain a valid database name`);
  }
  if (!databaseName) throw new Error(`${variableName} must identify a database`);
  const port = url.port ? Number(url.port) : 5432;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`${variableName} must use a valid port`);
  }
  return { url, host: url.hostname.toLowerCase(), port, databaseName };
}

function assertUrlMatchesTarget(urlInfo, target, variableName) {
  if (
    urlInfo.host !== target.host.toLowerCase()
    || urlInfo.port !== target.port
    || urlInfo.databaseName !== target.databaseName
  ) {
    throw new Error(`${variableName} conflicts with the explicitly selected database target`);
  }
}

function assertNoConflictingTarget(environment, mode) {
  const conflicts = mode === "test"
    ? ["DEVELOPMENT_DATABASE_URL", "PRODUCTION_DATABASE_URL"]
    : mode === "development"
      ? ["TEST_DATABASE_URL", "TEST_SHADOW_DATABASE_URL", "PRODUCTION_DATABASE_URL"]
      : ["TEST_DATABASE_URL", "TEST_SHADOW_DATABASE_URL", "DEVELOPMENT_DATABASE_URL"];
  for (const key of conflicts) {
    if (environment[key]?.trim()) {
      throw new Error(`Conflicting database target setting: ${key}`);
    }
  }
}

function readExplicitTarget(environment, {
  mode,
  urlKey,
  nameKey,
  hostKey,
  portKey,
  systemIdentifierKey,
  expectedEnvironmentKey,
}) {
  const connectionString = configuredDatabaseUrl(environment, urlKey);
  const databaseName = requiredValue(environment, nameKey);
  const host = requiredValue(environment, hostKey).toLowerCase();
  const portText = requiredValue(environment, portKey);
  const systemIdentifier = requiredValue(environment, systemIdentifierKey);
  const expectedEnvironment = requiredValue(environment, expectedEnvironmentKey);
  const port = Number(portText);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`${portKey} must be a valid TCP port`);
  }
  if (!systemIdentifierPattern.test(systemIdentifier)) {
    throw new Error(`${systemIdentifierKey} must be a PostgreSQL system identifier`);
  }
  const parsedUrl = parseDatabaseUrl(connectionString, urlKey);
  if (
    parsedUrl.host !== host
    || parsedUrl.port !== port
    || parsedUrl.databaseName !== databaseName
  ) {
    throw new Error(`${urlKey} does not match its explicit host, port, and database name`);
  }
  return {
    mode,
    connectionString,
    databaseName,
    host,
    port,
    systemIdentifier,
    expectedEnvironment,
  };
}

function assertApplicationDatabaseUrlMatches(environment, target) {
  const applicationUrl = configuredDatabaseUrl(environment, "DATABASE_URL", false);
  if (applicationUrl) {
    assertUrlMatchesTarget(parseDatabaseUrl(applicationUrl, "DATABASE_URL"), target, "DATABASE_URL");
  }
}

export function getDisposableDatabaseTarget(environment) {
  assertNoConflictingTarget(environment, "test");
  if (
    environment.NODE_ENV === "production"
    || environment.DEPLOYMENT_ENVIRONMENT === "production"
  ) {
    throw new Error("A production environment cannot select a test database target");
  }
  const target = readExplicitTarget(environment, {
    mode: "test",
    urlKey: "TEST_DATABASE_URL",
    nameKey: "TEST_DATABASE_NAME",
    hostKey: "TEST_DATABASE_HOST",
    portKey: "TEST_DATABASE_PORT",
    systemIdentifierKey: "TEST_DATABASE_SYSTEM_IDENTIFIER",
    expectedEnvironmentKey: "TEST_DATABASE_ENVIRONMENT",
  });
  const serverPortText = environment.TEST_DATABASE_SERVER_PORT?.trim();
  const serverPort = serverPortText ? Number(serverPortText) : target.port;
  if (!Number.isInteger(serverPort) || serverPort < 1 || serverPort > 65535) {
    throw new Error("TEST_DATABASE_SERVER_PORT must be a valid PostgreSQL listener port");
  }
  const runId = requiredValue(environment, "TEST_DATABASE_RUN_ID");
  if (!runIdentifierPattern.test(runId)) {
    throw new Error("TEST_DATABASE_RUN_ID must be a unique identifier");
  }
  if (target.expectedEnvironment !== "test") {
    throw new Error("TEST_DATABASE_ENVIRONMENT must be test");
  }
  if (environment.TEST_DATABASE_DISPOSABLE !== "true") {
    throw new Error("TEST_DATABASE_DISPOSABLE must explicitly be true");
  }
  if (
    !localHosts.has(target.host)
    || unsafeTestDatabaseName.test(target.databaseName)
    || !target.databaseName.endsWith("_test")
    || !target.databaseName.includes(runId)
  ) {
    throw new Error("Test target must be a uniquely named disposable local database");
  }
  assertApplicationDatabaseUrlMatches(environment, target);
  return { ...target, serverPort, runId, disposable: true };
}

export function getDisposableShadowDatabaseTarget(environment, primaryTarget) {
  const target = readExplicitTarget(environment, {
    mode: "test",
    urlKey: "TEST_SHADOW_DATABASE_URL",
    nameKey: "TEST_SHADOW_DATABASE_NAME",
    hostKey: "TEST_SHADOW_DATABASE_HOST",
    portKey: "TEST_SHADOW_DATABASE_PORT",
    systemIdentifierKey: "TEST_SHADOW_DATABASE_SYSTEM_IDENTIFIER",
    expectedEnvironmentKey: "TEST_SHADOW_DATABASE_ENVIRONMENT",
  });
  const serverPortText = environment.TEST_SHADOW_DATABASE_SERVER_PORT?.trim();
  const serverPort = serverPortText ? Number(serverPortText) : target.port;
  if (!Number.isInteger(serverPort) || serverPort < 1 || serverPort > 65535) {
    throw new Error("TEST_SHADOW_DATABASE_SERVER_PORT must be a valid PostgreSQL listener port");
  }
  if (target.expectedEnvironment !== "test") {
    throw new Error("TEST_SHADOW_DATABASE_ENVIRONMENT must be test");
  }
  if (environment.TEST_SHADOW_DATABASE_DISPOSABLE !== "true") {
    throw new Error("TEST_SHADOW_DATABASE_DISPOSABLE must explicitly be true");
  }
  if (
    !localHosts.has(target.host)
    || unsafeTestDatabaseName.test(target.databaseName)
    || !target.databaseName.endsWith("_test")
    || !target.databaseName.includes(primaryTarget.runId)
    || target.databaseName === primaryTarget.databaseName
  ) {
    throw new Error("Shadow target must be a distinct disposable database for this test run");
  }
  return { ...target, serverPort, runId: primaryTarget.runId, disposable: true };
}

export function getDevelopmentDatabaseTarget(environment) {
  assertNoConflictingTarget(environment, "development");
  if (
    environment.NODE_ENV !== "development"
    || environment.DEPLOYMENT_ENVIRONMENT !== "local_development"
  ) {
    throw new Error("Development migrations require an explicit local development environment");
  }
  if (environment.DEVELOPMENT_MIGRATIONS_AUTHORIZED !== "true") {
    throw new Error("Development migrations require DEVELOPMENT_MIGRATIONS_AUTHORIZED=true");
  }
  const target = readExplicitTarget(environment, {
    mode: "development",
    urlKey: "DEVELOPMENT_DATABASE_URL",
    nameKey: "DEVELOPMENT_DATABASE_NAME",
    hostKey: "DEVELOPMENT_DATABASE_HOST",
    portKey: "DEVELOPMENT_DATABASE_PORT",
    systemIdentifierKey: "DEVELOPMENT_DATABASE_SYSTEM_IDENTIFIER",
    expectedEnvironmentKey: "DEVELOPMENT_DATABASE_ENVIRONMENT",
  });
  if (target.expectedEnvironment !== "development") {
    throw new Error("DEVELOPMENT_DATABASE_ENVIRONMENT must be development");
  }
  if (
    !localHosts.has(target.host)
    || target.databaseName.endsWith("_test")
    || /(^|[_-])(prod|production)([_-]|$)/i.test(target.databaseName)
  ) {
    throw new Error("Development migrations require an explicitly identified local development database");
  }
  assertApplicationDatabaseUrlMatches(environment, target);
  return { ...target, disposable: false };
}

export function getProductionDatabaseTarget(environment) {
  assertNoConflictingTarget(environment, "production");
  if (
    environment.NODE_ENV !== "production"
    || environment.DEPLOYMENT_ENVIRONMENT !== "production"
  ) {
    throw new Error("Production migrations require NODE_ENV and DEPLOYMENT_ENVIRONMENT to be production");
  }
  if (environment.PRODUCTION_MIGRATIONS_AUTHORIZED !== "true") {
    throw new Error("Production migrations require PRODUCTION_MIGRATIONS_AUTHORIZED=true");
  }
  const target = readExplicitTarget(environment, {
    mode: "production",
    urlKey: "PRODUCTION_DATABASE_URL",
    nameKey: "PRODUCTION_DATABASE_NAME",
    hostKey: "PRODUCTION_DATABASE_HOST",
    portKey: "PRODUCTION_DATABASE_PORT",
    systemIdentifierKey: "PRODUCTION_DATABASE_SYSTEM_IDENTIFIER",
    expectedEnvironmentKey: "PRODUCTION_DATABASE_ENVIRONMENT",
  });
  if (target.expectedEnvironment !== "production") {
    throw new Error("PRODUCTION_DATABASE_ENVIRONMENT must be production");
  }
  if (
    target.databaseName === "novaedge_m2_dev"
    || target.databaseName.endsWith("_test")
    || /(^|[_-])(dev|development)([_-]|$)/i.test(target.databaseName)
  ) {
    throw new Error("Production migrations cannot select a development or test database");
  }
  assertApplicationDatabaseUrlMatches(environment, target);
  return { ...target, disposable: false };
}

export function getDatabaseTargetForMode(mode, environment) {
  if (mode === "test") return getDisposableDatabaseTarget(environment);
  if (mode === "development") return getDevelopmentDatabaseTarget(environment);
  if (mode === "production") return getProductionDatabaseTarget(environment);
  throw new Error("Unsupported database target mode");
}

export function assertDatabaseIdentity(target, actual) {
  if (actual.databaseName !== target.databaseName) {
    throw new Error("Connected database name does not match the explicit target");
  }
  if (actual.systemIdentifier !== target.systemIdentifier) {
    throw new Error("Connected PostgreSQL system identifier does not match the explicit target");
  }
  if (actual.defaultReadOnly !== "on") {
    throw new Error("Database identity verification did not run in read-only mode");
  }
  if (!actual.serverAddress || isIP(actual.serverAddress) === 0) {
    throw new Error("Connected PostgreSQL server address could not be verified");
  }
  if (actual.serverPort !== (target.serverPort ?? target.port)) {
    throw new Error("Connected PostgreSQL listener port does not match the explicit target");
  }
}

export async function inspectDatabaseIdentity(target) {
  const connectionUrl = new URL(target.connectionString);
  connectionUrl.searchParams.set("options", "-c default_transaction_read_only=on -c statement_timeout=5000");
  const client = new Client({ connectionString: connectionUrl.toString(), connectionTimeoutMillis: 5000 });
  let connected = false;
  try {
    await client.connect();
    connected = true;
    const result = await client.query(`
      SELECT current_database() AS "databaseName",
        current_setting('default_transaction_read_only') AS "defaultReadOnly",
        host(inet_server_addr()) AS "serverAddress",
        inet_server_port() AS "serverPort",
        (SELECT system_identifier::text FROM pg_control_system()) AS "systemIdentifier"
    `);
    const identity = result.rows[0];
    if (!identity) throw new Error("Database identity query returned no result");
    return identity;
  } catch {
    throw new Error("Unable to verify the selected PostgreSQL database identity");
  } finally {
    if (connected) await client.end();
  }
}

function targetEnvironmentVariables(target, prefix) {
  return {
    [`${prefix}_DATABASE_URL`]: target.connectionString,
    [`${prefix}_DATABASE_NAME`]: target.databaseName,
    [`${prefix}_DATABASE_HOST`]: target.host,
    [`${prefix}_DATABASE_PORT`]: String(target.port),
    [`${prefix}_DATABASE_SYSTEM_IDENTIFIER`]: target.systemIdentifier,
    [`${prefix}_DATABASE_ENVIRONMENT`]: target.expectedEnvironment,
  };
}

export function buildPrismaChildEnvironment(environment, target, operation, shadowTarget) {
  const childEnvironment = { ...environment };
  for (const key of Object.keys(childEnvironment)) {
    if (
      key === "DATABASE_URL"
      || key === "DATABASE_URL_FILE"
      || key === "SHADOW_DATABASE_URL"
      || key === "SHADOW_DATABASE_URL_FILE"
      || key.startsWith("NOVAEDGE_DATABASE_TARGET_")
      || key.startsWith("NOVAEDGE_VERIFIED_")
      || key === "NOVAEDGE_PRISMA_OPERATION"
      || databaseVariablePrefixes.some((prefix) => key.startsWith(prefix))
    ) {
      delete childEnvironment[key];
    }
  }
  delete childEnvironment.NODE_OPTIONS;
  const prefix = target.mode === "test" ? "TEST" : target.mode.toUpperCase();
  Object.assign(childEnvironment, targetEnvironmentVariables(target, prefix), {
    DATABASE_URL: target.connectionString,
    NOVAEDGE_DATABASE_TARGET_MODE: target.mode,
    NOVAEDGE_VERIFIED_DATABASE_SYSTEM_IDENTIFIER: target.systemIdentifier,
    NOVAEDGE_PRISMA_OPERATION: operation,
    SHADOW_DATABASE_URL: shadowTarget?.connectionString ?? "",
  });
  if (target.mode === "test") {
    childEnvironment.TEST_DATABASE_RUN_ID = target.runId;
    childEnvironment.TEST_DATABASE_DISPOSABLE = "true";
    if (shadowTarget) {
      Object.assign(childEnvironment, targetEnvironmentVariables(shadowTarget, "TEST_SHADOW"));
      childEnvironment.TEST_SHADOW_DATABASE_DISPOSABLE = "true";
      childEnvironment.NOVAEDGE_VERIFIED_SHADOW_SYSTEM_IDENTIFIER = shadowTarget.systemIdentifier;
    }
  } else if (target.mode === "development") {
    childEnvironment.DEVELOPMENT_MIGRATIONS_AUTHORIZED = "true";
  } else {
    childEnvironment.PRODUCTION_MIGRATIONS_AUTHORIZED = "true";
  }
  return childEnvironment;
}

export function buildTestProcessEnvironment(environment, target) {
  const childEnvironment = { ...environment };
  for (const key of Object.keys(childEnvironment)) {
    if (
      key === "DATABASE_URL"
      || key === "DATABASE_URL_FILE"
      || key === "SHADOW_DATABASE_URL"
      || key === "SHADOW_DATABASE_URL_FILE"
      || key.startsWith("TEST_DATABASE_")
      || key.startsWith("TEST_SHADOW_DATABASE_")
      || key.startsWith("DEVELOPMENT_DATABASE_")
      || key.startsWith("PRODUCTION_DATABASE_")
      || key === "DEVELOPMENT_MIGRATIONS_AUTHORIZED"
      || key === "PRODUCTION_MIGRATIONS_AUTHORIZED"
      || key.startsWith("NOVAEDGE_DATABASE_TARGET_")
      || key.startsWith("NOVAEDGE_VERIFIED_")
      || key === "NOVAEDGE_PRISMA_OPERATION"
    ) {
      delete childEnvironment[key];
    }
  }
  delete childEnvironment.NODE_OPTIONS;
  Object.assign(childEnvironment, {
    DATABASE_URL: target.connectionString,
    TEST_DATABASE_URL: target.connectionString,
    TEST_DATABASE_NAME: target.databaseName,
    TEST_DATABASE_HOST: target.host,
    TEST_DATABASE_PORT: String(target.port),
    TEST_DATABASE_SERVER_PORT: String(target.serverPort),
    TEST_DATABASE_SYSTEM_IDENTIFIER: target.systemIdentifier,
    TEST_DATABASE_ENVIRONMENT: "test",
    TEST_DATABASE_DISPOSABLE: "true",
    TEST_DATABASE_RUN_ID: target.runId,
    NODE_ENV: "test",
  });
  if (environment.TEST_SHADOW_DATABASE_SERVER_PORT) {
    childEnvironment.TEST_SHADOW_DATABASE_SERVER_PORT =
      environment.TEST_SHADOW_DATABASE_SERVER_PORT;
  }
  return childEnvironment;
}

function findDatabaseCommand(argumentsList) {
  for (let index = 0; index < argumentsList.length; index += 1) {
    if (argumentsList[index] === "migrate" || argumentsList[index] === "db") {
      return { command: argumentsList[index], operation: argumentsList[index + 1] };
    }
  }
  return null;
}

export function resolvePrismaDatasourceUrl(argumentsList, environment) {
  const databaseCommand = findDatabaseCommand(argumentsList);
  if (databaseCommand) {
    if (databaseCommand.command !== "migrate") {
      throw new Error("Prisma db commands are blocked; use the verified database workflow");
    }
    const { operation } = databaseCommand;
    const mode = environment.NOVAEDGE_DATABASE_TARGET_MODE;
    const allowedOperations = mode === "test" ? ["deploy", "status", "diff"] : ["deploy", "status"];
    if (!allowedOperations.includes(operation)) {
      throw new Error("Prisma migration operation is not allowed by the verified database workflow");
    }
    if (environment.NOVAEDGE_PRISMA_OPERATION !== operation) {
      throw new Error("Prisma must be started by the matching verified migration wrapper");
    }
    const target = getDatabaseTargetForMode(mode, environment);
    if (environment.DATABASE_URL !== target.connectionString) {
      throw new Error("Prisma datasource is not pinned to the verified database target");
    }
    if (environment.NOVAEDGE_VERIFIED_DATABASE_SYSTEM_IDENTIFIER !== target.systemIdentifier) {
      throw new Error("Prisma database identity verification is missing or stale");
    }
    if (operation === "diff") {
      const shadowTarget = getDisposableShadowDatabaseTarget(environment, target);
      if (
        environment.SHADOW_DATABASE_URL !== shadowTarget.connectionString
        || environment.NOVAEDGE_VERIFIED_SHADOW_SYSTEM_IDENTIFIER !== shadowTarget.systemIdentifier
      ) {
        throw new Error("Prisma shadow database is not pinned to its verified disposable target");
      }
    } else if (environment.SHADOW_DATABASE_URL?.trim()) {
      throw new Error("A shadow database is not allowed for this migration operation");
    }
    return target.connectionString;
  }
  const testUrl = configuredDatabaseUrl(environment, "TEST_DATABASE_URL", false);
  if (testUrl) {
    const parsedTestUrl = parseDatabaseUrl(testUrl, "TEST_DATABASE_URL");
    const applicationUrl = configuredDatabaseUrl(environment, "DATABASE_URL", false);
    if (applicationUrl) {
      assertUrlMatchesTarget(
        parseDatabaseUrl(applicationUrl, "DATABASE_URL"),
        {
          host: parsedTestUrl.host,
          port: parsedTestUrl.port,
          databaseName: parsedTestUrl.databaseName,
        },
        "DATABASE_URL",
      );
    }
    return testUrl;
  }
  return configuredDatabaseUrl(environment, "DATABASE_URL", false) || prismaConfigFallbackUrl;
}

export function sanitizePrismaOutput(output) {
  return output
    .replace(/\bpostgres(?:ql)?:\/\/[^@\s"'`]+@/gi, "postgresql://[REDACTED]@")
    .replace(/([?&](?:password|pass|token|secret|sslkey|sslcert)=)[^&\s"'`]*/gi, "$1[REDACTED]");
}
