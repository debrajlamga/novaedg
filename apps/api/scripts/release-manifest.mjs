import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const releaseIdPattern = /^[A-Za-z0-9._-]{1,64}$/;
const migrationPattern = /^[0-9]{14}_[a-z0-9_]+$/;
const imagePattern =
  /^(?:[a-z0-9.-]+(?::[0-9]+)?\/)?[a-z0-9]+(?:[._-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)*@sha256:[a-f0-9]{64}$/;
const imageNames = ["api", "web", "worker", "edgeProxy"];

function assertExactKeys(value, expected, label) {
  if (
    value === null ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).sort().join(",") !== [...expected].sort().join(",")
  ) {
    throw new Error(`${label} must contain exactly: ${expected.join(", ")}`);
  }
}

function assertReleaseId(value, label) {
  if (typeof value !== "string" || !releaseIdPattern.test(value)) {
    throw new Error(`${label} is invalid`);
  }
}

export function validateReleaseManifest(value) {
  assertExactKeys(
    value,
    [
      "schemaVersion",
      "releaseId",
      "sourceCommit",
      "createdAt",
      "images",
      "database",
      "deployment",
      "rollback",
    ],
    "Manifest",
  );
  if (value.schemaVersion !== 1) {
    throw new Error("schemaVersion must be 1");
  }
  assertReleaseId(value.releaseId, "releaseId");
  if (
    typeof value.sourceCommit !== "string" ||
    !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(value.sourceCommit)
  ) {
    throw new Error("sourceCommit must be a full lowercase Git commit hash");
  }
  if (
    typeof value.createdAt !== "string" ||
    !Number.isFinite(Date.parse(value.createdAt)) ||
    new Date(value.createdAt).toISOString() !== value.createdAt
  ) {
    throw new Error("createdAt must be a canonical UTC timestamp");
  }

  assertExactKeys(value.images, imageNames, "images");
  for (const [service, image] of Object.entries(value.images)) {
    if (typeof image !== "string" || !imagePattern.test(image)) {
      throw new Error(`images.${service} must be pinned by sha256 digest`);
    }
  }

  assertExactKeys(
    value.database,
    [
      "minimumSchemaMigration",
      "maximumSchemaMigration",
      "strategy",
      "rollbackCompatible",
    ],
    "database",
  );
  if (
    typeof value.database.minimumSchemaMigration !== "string" ||
    typeof value.database.maximumSchemaMigration !== "string" ||
    !migrationPattern.test(value.database.minimumSchemaMigration) ||
    !migrationPattern.test(value.database.maximumSchemaMigration) ||
    value.database.minimumSchemaMigration > value.database.maximumSchemaMigration ||
    value.database.strategy !== "expand-contract" ||
    value.database.rollbackCompatible !== true
  ) {
    throw new Error("database migration compatibility declaration is invalid");
  }

  assertExactKeys(
    value.deployment,
    [
      "strategy",
      "automatic",
      "minimumHealthyInstances",
      "healthCheckPath",
      "drainDelayMs",
    ],
    "deployment",
  );
  if (
    value.deployment.strategy !== "rolling" ||
    value.deployment.automatic !== false ||
    !Number.isInteger(value.deployment.minimumHealthyInstances) ||
    value.deployment.minimumHealthyInstances < 1 ||
    value.deployment.healthCheckPath !== "/health/ready" ||
    !Number.isInteger(value.deployment.drainDelayMs) ||
    value.deployment.drainDelayMs < 0 ||
    value.deployment.drainDelayMs > 60_000
  ) {
    throw new Error("deployment must require manual, health-gated rollout");
  }

  assertExactKeys(
    value.rollback,
    ["previousReleaseId", "automatic", "requiresManualApproval"],
    "rollback",
  );
  if (
    (value.rollback.previousReleaseId !== null &&
      (typeof value.rollback.previousReleaseId !== "string" ||
        !releaseIdPattern.test(value.rollback.previousReleaseId))) ||
    value.rollback.automatic !== false ||
    value.rollback.requiresManualApproval !== true
  ) {
    throw new Error("rollback must identify an optional prior release and require approval");
  }
  if (value.rollback.previousReleaseId === value.releaseId) {
    throw new Error("previousReleaseId must differ from releaseId");
  }

  return value;
}

async function main() {
  const [command, manifestPath, ...extraArguments] = process.argv.slice(2);
  if (command !== "validate" || !manifestPath || extraArguments.length > 0) {
    throw new Error("Usage: node release-manifest.mjs validate <manifest.json>");
  }
  const path = resolve(manifestPath);
  const content = await readFile(path, "utf8");
  let manifest;
  try {
    manifest = JSON.parse(content);
  } catch {
    throw new Error("Release manifest is not valid JSON");
  }
  validateReleaseManifest(manifest);
  process.stdout.write(`Release manifest ${manifest.releaseId} is valid\n`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  main().catch((error) => {
    process.stderr.write(
      `${error instanceof Error ? error.message : "Release manifest validation failed"}\n`,
    );
    process.exitCode = 1;
  });
}
