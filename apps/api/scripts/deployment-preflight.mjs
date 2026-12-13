import { lstat, readFile } from "node:fs/promises";
import { isAbsolute, resolve } from "node:path";
import {
  assertDatabaseIdentity,
  getProductionDatabaseTarget,
  inspectDatabaseIdentity,
} from "./database-safety.mjs";
import { validateReleaseManifest } from "./release-manifest.mjs";

const artifactVariables = [
  "NOVAEDGE_ARTIFACT_API",
  "NOVAEDGE_ARTIFACT_WEB",
  "NOVAEDGE_ARTIFACT_WORKER",
  "NOVAEDGE_ARTIFACT_PROXY",
];
const resourceVariables = [
  ["NOVAEDGE_API_CPUS", "cpu"],
  ["NOVAEDGE_API_MEMORY_LIMIT", "memory"],
  ["NOVAEDGE_API_PIDS_LIMIT", "pids"],
  ["NOVAEDGE_MIGRATION_CPUS", "cpu"],
  ["NOVAEDGE_MIGRATION_MEMORY_LIMIT", "memory"],
  ["NOVAEDGE_MIGRATION_PIDS_LIMIT", "pids"],
  ["NOVAEDGE_WEB_CPUS", "cpu"],
  ["NOVAEDGE_WEB_MEMORY_LIMIT", "memory"],
  ["NOVAEDGE_WEB_PIDS_LIMIT", "pids"],
  ["NOVAEDGE_WORKER_CPUS", "cpu"],
  ["NOVAEDGE_WORKER_MEMORY_LIMIT", "memory"],
  ["NOVAEDGE_WORKER_PIDS_LIMIT", "pids"],
  ["NOVAEDGE_POSTGRES_CPUS", "cpu"],
  ["NOVAEDGE_POSTGRES_MEMORY_LIMIT", "memory"],
  ["NOVAEDGE_POSTGRES_PIDS_LIMIT", "pids"],
  ["NOVAEDGE_PROXY_CPUS", "cpu"],
  ["NOVAEDGE_PROXY_MEMORY_LIMIT", "memory"],
  ["NOVAEDGE_PROXY_PIDS_LIMIT", "pids"],
];
const secretFileVariables = [
  "POSTGRES_PASSWORD_SECRET_FILE",
  "DATABASE_URL_SECRET_FILE",
  "JWT_SECRET_FILE_SOURCE",
  "DNSSEC_MASTER_KEY_SECRET_FILE",
];
const secretEnvironmentVariables = new Set([
  "DATABASE_URL",
  "JWT_SECRET",
  "POSTGRES_PASSWORD",
  "PRODUCTION_DATABASE_URL",
  "DNSSEC_MASTER_KEY",
  "METRICS_TOKEN",
  "RAZORPAY_KEY_SECRET",
  "RAZORPAY_WEBHOOK_SECRET",
]);

function parseArgs(argumentsList) {
  const options = {
    envFile: null,
    releaseManifest: null,
    verifyDatabase: false,
  };
  for (let index = 0; index < argumentsList.length; index += 1) {
    const argument = argumentsList[index];
    if (argument === "--env-file") options.envFile = argumentsList[++index];
    else if (argument === "--release-manifest") options.releaseManifest = argumentsList[++index];
    else if (argument === "--verify-database") options.verifyDatabase = true;
    else throw new Error(`Unknown deployment preflight argument: ${argument}`);
  }
  return options;
}

export function parseProtectedEnvFile(content) {
  const environment = {};
  for (const rawLine of content.split(/\r?\n/u)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const separator = line.indexOf("=");
    if (separator < 1) throw new Error("Environment file contains an invalid assignment");
    const key = line.slice(0, separator).trim();
    if (!/^[A-Z][A-Z0-9_]*$/u.test(key)) {
      throw new Error("Environment file contains an invalid variable name");
    }
    let value = line.slice(separator + 1).trim();
    if (
      (value.startsWith("\"") && value.endsWith("\"")) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    environment[key] = value;
  }
  return environment;
}

export function validateDeploymentEnvironment(environment) {
  const required = [
    "NODE_ENV",
    "DEPLOYMENT_ENVIRONMENT",
    ...secretFileVariables,
    "CORS_ORIGINS",
    "WEB_URL",
    "API_PUBLIC_URL",
    "NOVAEDGE_WEB_DOMAIN",
    "NOVAEDGE_API_DOMAIN",
    "PRODUCTION_DATABASE_NAME",
    "PRODUCTION_DATABASE_HOST",
    "PRODUCTION_DATABASE_PORT",
    "PRODUCTION_DATABASE_SYSTEM_IDENTIFIER",
    "PRODUCTION_DATABASE_ENVIRONMENT",
    "PRODUCTION_MIGRATIONS_AUTHORIZED",
    ...artifactVariables,
    ...resourceVariables.map(([key]) => key),
  ];
  for (const key of required) {
    if (!environment[key]?.trim()) {
      throw new Error(`Deployment preflight missing required setting: ${key}`);
    }
  }
  if (environment.NODE_ENV !== "production") {
    throw new Error("Deployment preflight requires NODE_ENV=production");
  }
  if (environment.DEPLOYMENT_ENVIRONMENT !== "production") {
    throw new Error("Deployment preflight requires DEPLOYMENT_ENVIRONMENT=production");
  }
  for (const key of secretEnvironmentVariables) {
    if (environment[key]?.trim()) {
      throw new Error(`${key} must be provided through a protected secret file`);
    }
  }
  for (const key of secretFileVariables) {
    if (!isAbsolute(environment[key])) {
      throw new Error(`${key} must be an absolute file path`);
    }
  }
  if (
    environment.PRODUCTION_DATABASE_ENVIRONMENT !== "production"
    || environment.PRODUCTION_MIGRATIONS_AUTHORIZED !== "true"
  ) {
    throw new Error("Production database migration target must be explicitly authorized");
  }
  if (
    environment.PRODUCTION_DATABASE_NAME === "novaedge_m2_dev"
    || environment.PRODUCTION_DATABASE_NAME.endsWith("_test")
    || /(^|[_-])(dev|development)([_-]|$)/iu.test(environment.PRODUCTION_DATABASE_NAME)
  ) {
    throw new Error("Production database target cannot be a development or test database");
  }
  if (!/^\d{1,5}$/u.test(environment.PRODUCTION_DATABASE_PORT)
    || Number(environment.PRODUCTION_DATABASE_PORT) < 1
    || Number(environment.PRODUCTION_DATABASE_PORT) > 65535) {
    throw new Error("PRODUCTION_DATABASE_PORT must be a valid TCP port");
  }
  if (!/^\d{10,20}$/u.test(environment.PRODUCTION_DATABASE_SYSTEM_IDENTIFIER)) {
    throw new Error("PRODUCTION_DATABASE_SYSTEM_IDENTIFIER must be a PostgreSQL system identifier");
  }
  for (const key of artifactVariables) {
    if (!isAbsolute(environment[key])) {
      throw new Error(`${key} must be an absolute path to a built native artifact`);
    }
  }
  for (const [key, kind] of resourceVariables) {
    const value = environment[key];
    const valid = kind === "cpu"
      ? Number.isFinite(Number(value)) && Number(value) > 0
      : kind === "memory"
        ? /^[1-9]\d*(?:b|k|m|g|t|kb|mb|gb|tb|kib|mib|gib|tib)?$/iu.test(value)
        : /^[1-9]\d*$/u.test(value);
    if (!valid) throw new Error(`${key} must be a positive ${kind} limit`);
  }
  if (!environment.CORS_ORIGINS.split(",").every((origin) =>
    /^https:\/\/[^/\s]+$/u.test(origin.trim()))) {
    throw new Error("Production CORS origins must be explicit HTTPS origins");
  }
  for (const key of ["WEB_URL", "API_PUBLIC_URL"]) {
    try {
      const url = new URL(environment[key]);
      if (url.protocol !== "https:" || url.username || url.password) {
        throw new Error("not-https");
      }
    } catch {
      throw new Error(`${key} must be an absolute HTTPS URL`);
    }
  }
  return true;
}

export async function validateSecretFileSources(environment) {
  for (const key of secretFileVariables) {
    let details;
    try {
      details = await lstat(environment[key]);
    } catch {
      throw new Error(`${key} must reference an existing protected file`);
    }
    if (!details.isFile() || details.isSymbolicLink()) {
      throw new Error(`${key} must reference a regular file, not a link or directory`);
    }
    const permissions = details.mode & 0o777;
    if ((permissions & ~0o600) !== 0 || (permissions & 0o400) === 0) {
      throw new Error(`${key} must be owner-readable and inaccessible to group and other users`);
    }
  }
  return true;
}

export function validateNativeEnvironmentSecrets(environment) {
  for (const key of secretEnvironmentVariables) {
    if (String(environment[key] ?? "").trim()) {
      throw new Error(`${key} must be provided through a protected secret file, not a plain environment value`);
    }
  }
  return true;
}

export async function runDeploymentPreflight(options = parseArgs(process.argv.slice(2))) {
  let environment = { ...process.env };
  if (options.envFile) {
    const absoluteEnvFile = resolve(options.envFile);
    const content = await readFile(absoluteEnvFile, "utf8");
    environment = { ...environment, ...parseProtectedEnvFile(content), __NOVAEDGE_ENV_FILE__: absoluteEnvFile };
  }
  validateDeploymentEnvironment(environment);
  await validateSecretFileSources(environment);
  validateNativeEnvironmentSecrets(environment);

  if (options.releaseManifest) {
    const manifest = JSON.parse(await readFile(resolve(options.releaseManifest), "utf8"));
    validateReleaseManifest(manifest);
  }

  if (options.verifyDatabase) {
    const target = getProductionDatabaseTarget(environment);
    const identity = await inspectDatabaseIdentity(target);
    assertDatabaseIdentity(target, identity);
  }

  process.stdout.write(
    "Deployment preflight passed: native environment and secret files are ready for a guarded operator review\n",
  );
  process.stdout.write(
    options.verifyDatabase
      ? "Production database identity: verified read-only\n"
      : "Production database identity: not requested\n",
  );
  return true;
}

if (process.argv[1] && resolve(process.argv[1]).endsWith("deployment-preflight.mjs")) {
  runDeploymentPreflight().catch((error) => {
    const message = error instanceof Error ? error.message : "Deployment preflight failed";
    process.stderr.write(`${message}\n`);
    process.exitCode = 1;
  });
}
