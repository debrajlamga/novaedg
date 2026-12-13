import assert from "node:assert/strict";
import {
  chmodSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  parseProtectedEnvFile,
  validateNativeEnvironmentSecrets,
  validateDeploymentEnvironment,
  validateSecretFileSources,
} from "./deployment-preflight.mjs";

function productionEnvironment(overrides = {}) {
  return {
    NODE_ENV: "production",
    DEPLOYMENT_ENVIRONMENT: "production",
    DATABASE_URL_SECRET_FILE: "/run/secrets/database-url",
    JWT_SECRET_FILE_SOURCE: "/run/secrets/jwt-secret",
    POSTGRES_PASSWORD_SECRET_FILE: "/run/secrets/postgres-password",
    DNSSEC_MASTER_KEY_SECRET_FILE: "/run/secrets/dnssec-master-key",
    CORS_ORIGINS: "https://console.example.com",
    WEB_URL: "https://console.example.com",
    API_PUBLIC_URL: "https://api.example.com",
    NOVAEDGE_WEB_DOMAIN: "console.example.com",
    NOVAEDGE_API_DOMAIN: "api.example.com",
    PRODUCTION_DATABASE_NAME: "novaedge_prod",
    PRODUCTION_DATABASE_HOST: "postgres",
    PRODUCTION_DATABASE_PORT: "5432",
    PRODUCTION_DATABASE_SYSTEM_IDENTIFIER: "7709914972096323974",
    PRODUCTION_DATABASE_ENVIRONMENT: "production",
    PRODUCTION_MIGRATIONS_AUTHORIZED: "true",
    NOVAEDGE_ARTIFACT_API: "/opt/novaedge/apps/api/dist/server.js",
    NOVAEDGE_ARTIFACT_WEB: "/opt/novaedge/apps/web/.next/standalone/server.js",
    NOVAEDGE_ARTIFACT_WORKER: "/opt/novaedge/apps/api/dist/worker.js",
    NOVAEDGE_ARTIFACT_PROXY: "/opt/novaedge/apps/api/dist/proxy-server.js",
    NOVAEDGE_API_CPUS: "1",
    NOVAEDGE_API_MEMORY_LIMIT: "1g",
    NOVAEDGE_API_PIDS_LIMIT: "128",
    NOVAEDGE_MIGRATION_CPUS: "1",
    NOVAEDGE_MIGRATION_MEMORY_LIMIT: "1g",
    NOVAEDGE_MIGRATION_PIDS_LIMIT: "128",
    NOVAEDGE_WEB_CPUS: "1",
    NOVAEDGE_WEB_MEMORY_LIMIT: "1g",
    NOVAEDGE_WEB_PIDS_LIMIT: "128",
    NOVAEDGE_WORKER_CPUS: "1",
    NOVAEDGE_WORKER_MEMORY_LIMIT: "1g",
    NOVAEDGE_WORKER_PIDS_LIMIT: "128",
    NOVAEDGE_POSTGRES_CPUS: "1",
    NOVAEDGE_POSTGRES_MEMORY_LIMIT: "1g",
    NOVAEDGE_POSTGRES_PIDS_LIMIT: "128",
    NOVAEDGE_PROXY_CPUS: "1",
    NOVAEDGE_PROXY_MEMORY_LIMIT: "1g",
    NOVAEDGE_PROXY_PIDS_LIMIT: "128",
    ...overrides,
  };
}

test("protected env parser rejects invalid assignments and parses quoted values", () => {
  assert.deepEqual(
    parseProtectedEnvFile([
      "# comment",
      'NOVAEDGE_API_DOMAIN="api.example.com"',
      "RAZORPAY_ENABLED=false",
    ].join("\n")),
    {
      NOVAEDGE_API_DOMAIN: "api.example.com",
      RAZORPAY_ENABLED: "false",
    },
  );
  assert.throws(
    () => parseProtectedEnvFile("INVALID VALUE"),
    /invalid assignment/,
  );
});

test("deployment environment requires production HTTPS and protected secrets", () => {
  assert.equal(validateDeploymentEnvironment(productionEnvironment()), true);
  assert.throws(
    () => validateDeploymentEnvironment(productionEnvironment({ NODE_ENV: "test" })),
    /NODE_ENV=production/,
  );
  assert.throws(
    () => validateDeploymentEnvironment(productionEnvironment({
      CORS_ORIGINS: "http://localhost:3000",
    })),
    /explicit HTTPS origins/,
  );
  assert.throws(
    () => validateDeploymentEnvironment(productionEnvironment({
      API_PUBLIC_URL: "http://api.example.com",
    })),
    /absolute HTTPS URL/,
  );
  assert.throws(
    () => validateDeploymentEnvironment(productionEnvironment({
      JWT_SECRET: "replace-with-production-secret-that-is-at-least-48-bytes",
    })),
    /protected secret file/,
  );
  assert.throws(
    () => validateDeploymentEnvironment(productionEnvironment({
      NOVAEDGE_ARTIFACT_API: "relative/path/server.js",
    })),
    /absolute path to a built native artifact/,
  );
  assert.throws(
    () => validateDeploymentEnvironment(productionEnvironment({
      NOVAEDGE_POSTGRES_MEMORY_LIMIT: "0",
    })),
    /positive memory limit/,
  );
  assert.throws(
    () => validateDeploymentEnvironment(productionEnvironment({
      DATABASE_URL: "postgresql://user:secret@db.example.test:5432/novaedge",
    })),
    /protected secret file/,
  );
});

test("secret file sources must be regular files with owner-only permissions", async () => {
  const directory = mkdtempSync(join(tmpdir(), "novaedge-preflight-"));
  const databaseFile = join(directory, "database-url");
  const jwtFile = join(directory, "jwt-secret");
  const postgresFile = join(directory, "postgres-password");
  const dnssecFile = join(directory, "dnssec-master-key");
  const environment = productionEnvironment({
    DATABASE_URL_SECRET_FILE: databaseFile,
    JWT_SECRET_FILE_SOURCE: jwtFile,
    POSTGRES_PASSWORD_SECRET_FILE: postgresFile,
    DNSSEC_MASTER_KEY_SECRET_FILE: dnssecFile,
  });
  try {
    for (const path of [databaseFile, jwtFile, postgresFile, dnssecFile]) {
      writeFileSync(path, "synthetic-validation-only", { mode: 0o600 });
      chmodSync(path, 0o600);
    }
    assert.equal(await validateSecretFileSources(environment), true);
    chmodSync(jwtFile, 0o644);
    await assert.rejects(
      validateSecretFileSources(environment),
      /owner-readable and inaccessible to group and other users/,
    );
    await assert.rejects(
      validateSecretFileSources({
        ...environment,
        JWT_SECRET_FILE_SOURCE: join(directory, "missing"),
      }),
      /existing protected file/,
    );
    const jwtSymlink = join(directory, "jwt-secret-link");
    symlinkSync(jwtFile, jwtSymlink);
    await assert.rejects(
      validateSecretFileSources({
        ...environment,
        JWT_SECRET_FILE_SOURCE: jwtSymlink,
      }),
      /regular file, not a link or directory/,
    );
    assert.throws(
      () => validateDeploymentEnvironment({
        ...environment,
        JWT_SECRET_FILE_SOURCE: "../jwt-secret",
      }),
      /must be an absolute file path/,
    );
    assert.throws(
      () => validateDeploymentEnvironment({
        ...environment,
        JWT_SECRET_FILE_SOURCE: "../jwt-secret",
      }),
      /must be an absolute file path/,
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("native environment rejects plain-text secret values", () => {
  assert.equal(validateNativeEnvironmentSecrets({
    DATABASE_URL_FILE: "/etc/novaedge/secrets/database-url",
  }), true);
  assert.throws(
    () => validateNativeEnvironmentSecrets({
      JWT_SECRET: "synthetic-secret",
    }),
    /protected secret file, not a plain environment value/,
  );
});
