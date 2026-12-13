import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough, Writable } from "node:stream";
import test from "node:test";
import {
  assertDatabaseIdentity,
  buildPrismaChildEnvironment,
  buildTestProcessEnvironment,
  getDatabaseTargetForMode,
  getDisposableDatabaseTarget,
  getDisposableShadowDatabaseTarget,
  resolvePrismaDatasourceUrl,
  sanitizePrismaOutput,
} from "./database-safety.mjs";
import { runSafeMigration } from "./migration-runner.mjs";

const runId = "m14_5_run_001";
const disposableEnvironment = {
  TEST_DATABASE_URL: `postgresql://test:secret@127.0.0.1:5432/novaedge_${runId}_test?schema=public`,
  TEST_DATABASE_NAME: `novaedge_${runId}_test`,
  TEST_DATABASE_HOST: "127.0.0.1",
  TEST_DATABASE_PORT: "5432",
  TEST_DATABASE_SYSTEM_IDENTIFIER: "7709914972096323974",
  TEST_DATABASE_ENVIRONMENT: "test",
  TEST_DATABASE_DISPOSABLE: "true",
  TEST_DATABASE_RUN_ID: runId,
};

const disposableIdentity = {
  databaseName: disposableEnvironment.TEST_DATABASE_NAME,
  systemIdentifier: disposableEnvironment.TEST_DATABASE_SYSTEM_IDENTIFIER,
  defaultReadOnly: "on",
  serverAddress: "127.0.0.1",
  serverPort: 5432,
};

function shadowEnvironment(environment = disposableEnvironment) {
  return {
    ...environment,
    TEST_SHADOW_DATABASE_URL: `postgresql://test:secret@127.0.0.1:5433/novaedge_${runId}_shadow_test`,
    TEST_SHADOW_DATABASE_NAME: `novaedge_${runId}_shadow_test`,
    TEST_SHADOW_DATABASE_HOST: "127.0.0.1",
    TEST_SHADOW_DATABASE_PORT: "5433",
    TEST_SHADOW_DATABASE_SYSTEM_IDENTIFIER: "7709914972096323975",
    TEST_SHADOW_DATABASE_ENVIRONMENT: "test",
    TEST_SHADOW_DATABASE_DISPOSABLE: "true",
  };
}

function captureStream() {
  let output = "";
  const stream = new Writable({
    write(chunk, _encoding, callback) {
      output += chunk.toString();
      callback();
    },
  });
  return { stream, read: () => output };
}

function fakeSpawn(captured) {
  return (_executable, args, options) => {
    captured.args = args;
    captured.environment = options.env;
    const child = new EventEmitter();
    child.stdout = new PassThrough();
    child.stderr = new PassThrough();
    queueMicrotask(() => {
      child.stdout.end("Prisma datasource URL postgresql://test:secret@localhost:5432/db\n");
      child.stderr.end("");
      child.emit("close", 0, null);
    });
    return child;
  };
}

test("requires explicit unique disposable target metadata", () => {
  assert.throws(() => getDisposableDatabaseTarget({}), /TEST_DATABASE_URL/);
  const { TEST_DATABASE_SYSTEM_IDENTIFIER: _systemId, ...withoutIdentity } = disposableEnvironment;
  assert.throws(
    () => getDisposableDatabaseTarget(withoutIdentity),
    /TEST_DATABASE_SYSTEM_IDENTIFIER/,
  );
  assert.throws(
    () => getDisposableDatabaseTarget({
      ...disposableEnvironment,
      TEST_DATABASE_RUN_ID: "",
    }),
    /TEST_DATABASE_RUN_ID/,
  );
});

test("rejects development, production, non-unique, and mismatched targets", () => {
  for (const databaseName of ["novaedge_m2_dev", "novaedge_production", "novaedge_test"]) {
    assert.throws(
      () => getDisposableDatabaseTarget({
        ...disposableEnvironment,
        TEST_DATABASE_URL: `postgresql://test:secret@127.0.0.1:5432/${databaseName}`,
        TEST_DATABASE_NAME: databaseName,
      }),
    );
  }
  assert.throws(
    () => getDisposableDatabaseTarget({
      ...disposableEnvironment,
      TEST_DATABASE_PORT: "5433",
    }),
    /does not match its explicit host, port, and database name/,
  );
  assert.throws(
    () => getDisposableDatabaseTarget({
      ...disposableEnvironment,
      DATABASE_URL: "postgresql://app:private@127.0.0.1:5432/novaedge_m2_dev",
    }),
    /DATABASE_URL conflicts/,
  );
});

test("validates the actual database name, system id, and server identity", () => {
  const target = getDisposableDatabaseTarget(disposableEnvironment);
  assertDatabaseIdentity(target, disposableIdentity);
  for (const identity of [
    { ...disposableIdentity, databaseName: "novaedge_other_test" },
    { ...disposableIdentity, systemIdentifier: "7709914972096323975" },
    { ...disposableIdentity, defaultReadOnly: "off" },
    { ...disposableIdentity, serverAddress: null },
    { ...disposableIdentity, serverPort: null },
  ]) {
    assert.throws(() => assertDatabaseIdentity(target, identity));
  }
});

test("selects only the explicit test URL and blocks direct Prisma database commands", () => {
  assert.equal(
    resolvePrismaDatasourceUrl(["validate"], disposableEnvironment),
    disposableEnvironment.TEST_DATABASE_URL,
  );
  assert.throws(
    () => resolvePrismaDatasourceUrl(["migrate", "deploy"], disposableEnvironment),
    /matching verified migration wrapper/,
  );
  assert.throws(
    () => resolvePrismaDatasourceUrl(["db", "push"], disposableEnvironment),
    /Prisma db commands are blocked/,
  );
  assert.throws(
    () => resolvePrismaDatasourceUrl(["validate"], {
      ...disposableEnvironment,
      DATABASE_URL: "postgresql://app:private@127.0.0.1:5432/novaedge_m2_dev",
    }),
    /DATABASE_URL conflicts/,
  );
});

test("rejects production identities and requires explicit development authorization", () => {
  assert.throws(
    () => getDatabaseTargetForMode("test", {
      ...disposableEnvironment,
      TEST_DATABASE_URL: "postgresql://user:secret@127.0.0.1:5432/novaedge_production",
      TEST_DATABASE_NAME: "novaedge_production",
    }),
  );
  const developmentTarget = {
    NODE_ENV: "development",
    DEPLOYMENT_ENVIRONMENT: "local_development",
    DEVELOPMENT_DATABASE_URL: "postgresql://dev:secret@127.0.0.1:5432/novaedge_local_dev",
    DEVELOPMENT_DATABASE_NAME: "novaedge_local_dev",
    DEVELOPMENT_DATABASE_HOST: "127.0.0.1",
    DEVELOPMENT_DATABASE_PORT: "5432",
    DEVELOPMENT_DATABASE_SYSTEM_IDENTIFIER: "7709914972096323974",
    DEVELOPMENT_DATABASE_ENVIRONMENT: "development",
  };
  assert.throws(
    () => getDatabaseTargetForMode("development", developmentTarget),
    /DEVELOPMENT_MIGRATIONS_AUTHORIZED/,
  );
  assert.equal(
    getDatabaseTargetForMode("development", {
      ...developmentTarget,
      DEVELOPMENT_MIGRATIONS_AUTHORIZED: "true",
    }).databaseName,
    "novaedge_local_dev",
  );
  const productionTarget = {
    NODE_ENV: "production",
    DEPLOYMENT_ENVIRONMENT: "production",
    PRODUCTION_DATABASE_URL: "postgresql://prod:secret@db.example.invalid:5432/novaedge_prod",
    PRODUCTION_DATABASE_NAME: "novaedge_prod",
    PRODUCTION_DATABASE_HOST: "db.example.invalid",
    PRODUCTION_DATABASE_PORT: "5432",
    PRODUCTION_DATABASE_SYSTEM_IDENTIFIER: "7709914972096323974",
    PRODUCTION_DATABASE_ENVIRONMENT: "production",
  };
  assert.throws(
    () => getDatabaseTargetForMode("production", productionTarget),
    /PRODUCTION_MIGRATIONS_AUTHORIZED/,
  );
  assert.equal(
    getDatabaseTargetForMode("production", {
      ...productionTarget,
      PRODUCTION_MIGRATIONS_AUTHORIZED: "true",
      DATABASE_URL: productionTarget.PRODUCTION_DATABASE_URL,
    }).databaseName,
    "novaedge_prod",
  );
});

test("production database target accepts file-backed URLs and removes file paths from Prisma env", () => {
  const directory = mkdtempSync(join(tmpdir(), "novaedge-db-safety-"));
  const connectionFile = join(directory, "database-url");
  const connectionString = "postgresql://prod:secret@db.example.invalid:5432/novaedge_prod";
  const environment = {
    NODE_ENV: "production",
    DEPLOYMENT_ENVIRONMENT: "production",
    PRODUCTION_DATABASE_URL_FILE: connectionFile,
    PRODUCTION_DATABASE_NAME: "novaedge_prod",
    PRODUCTION_DATABASE_HOST: "db.example.invalid",
    PRODUCTION_DATABASE_PORT: "5432",
    PRODUCTION_DATABASE_SYSTEM_IDENTIFIER: "7709914972096323974",
    PRODUCTION_DATABASE_ENVIRONMENT: "production",
    PRODUCTION_MIGRATIONS_AUTHORIZED: "true",
    DATABASE_URL_FILE: connectionFile,
  };
  try {
    writeFileSync(connectionFile, `${connectionString}\n`, { mode: 0o600 });
    chmodSync(connectionFile, 0o600);
    const target = getDatabaseTargetForMode("production", environment);
    assert.equal(target.connectionString, connectionString);

    const childEnvironment = buildPrismaChildEnvironment(environment, target, "deploy");
    assert.equal(childEnvironment.DATABASE_URL, connectionString);
    assert.equal(childEnvironment.DATABASE_URL_FILE, undefined);
    assert.equal(childEnvironment.PRODUCTION_DATABASE_URL_FILE, undefined);
    assert.throws(
      () => getDatabaseTargetForMode("production", {
        ...environment,
        PRODUCTION_DATABASE_URL: connectionString,
      }),
      /Configure only one of PRODUCTION_DATABASE_URL and PRODUCTION_DATABASE_URL_FILE/,
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("shadow migrations require a distinct disposable target for the same run", () => {
  const primary = getDisposableDatabaseTarget(disposableEnvironment);
  const environment = shadowEnvironment();
  const shadow = getDisposableShadowDatabaseTarget(environment, primary);
  assert.notEqual(shadow.databaseName, primary.databaseName);
  assert.equal(shadow.runId, primary.runId);
  const child = buildPrismaChildEnvironment(environment, primary, "diff", shadow);
  assert.equal(resolvePrismaDatasourceUrl(["migrate", "diff"], child), primary.connectionString);
  assert.throws(
    () => getDisposableShadowDatabaseTarget({
      ...shadowEnvironment(),
      TEST_SHADOW_DATABASE_NAME: "novaedge_other_test",
      TEST_SHADOW_DATABASE_URL: "postgresql://test:secret@127.0.0.1:5433/novaedge_other_test",
    }, primary),
  );
});

test("shadow identity mismatch stops before the Prisma diff executor", async () => {
  const environment = shadowEnvironment();
  const shadowName = environment.TEST_SHADOW_DATABASE_NAME;
  let executed = false;
  const stubSpawn = fakeSpawn({});
  await assert.rejects(
    runSafeMigration({
      mode: "test",
      operation: "diff",
      environment,
      inspectIdentity: async (target) => target.databaseName === shadowName
        ? {
          ...disposableIdentity,
          databaseName: shadowName,
          systemIdentifier: "7709914972096323976",
        }
        : disposableIdentity,
      spawnProcess: (...args) => {
        executed = true;
        return stubSpawn(...args);
      },
      log: () => undefined,
    }),
    /system identifier/,
  );
  assert.equal(executed, false);
});

test("child Prisma environment pins only the verified target and removes inherited overrides", () => {
  const target = getDisposableDatabaseTarget(disposableEnvironment);
  const child = buildPrismaChildEnvironment({
    ...disposableEnvironment,
    DATABASE_URL: target.connectionString,
    DEVELOPMENT_DATABASE_URL: "postgresql://dev:secret@localhost:5432/novaedge_dev",
    NODE_OPTIONS: "--require=unexpected",
  }, target, "deploy");
  assert.equal(child.DATABASE_URL, target.connectionString);
  assert.equal(child.TEST_DATABASE_URL, target.connectionString);
  assert.equal(child.NOVAEDGE_VERIFIED_DATABASE_SYSTEM_IDENTIFIER, target.systemIdentifier);
  assert.equal(child.NOVAEDGE_PRISMA_OPERATION, "deploy");
  assert.equal(child.DEVELOPMENT_DATABASE_URL, undefined);
  assert.equal(child.NODE_OPTIONS, undefined);
  assert.equal(child.SHADOW_DATABASE_URL, "");
  assert.equal(
    resolvePrismaDatasourceUrl(["migrate", "deploy"], child),
    target.connectionString,
  );
});

test("test child environment pins the verified target ahead of .env values", () => {
  const target = getDisposableDatabaseTarget(disposableEnvironment);
  const child = buildTestProcessEnvironment({
    ...disposableEnvironment,
    DATABASE_URL: target.connectionString,
    DEVELOPMENT_DATABASE_URL: "postgresql://dev:secret@localhost:5432/novaedge_dev",
    NODE_OPTIONS: "--require=unexpected",
  }, target);
  assert.equal(child.DATABASE_URL, target.connectionString);
  assert.equal(child.TEST_DATABASE_URL, target.connectionString);
  assert.equal(child.NODE_ENV, "test");
  assert.equal(child.DEVELOPMENT_DATABASE_URL, undefined);
  assert.equal(child.NODE_OPTIONS, undefined);
  assert.equal(resolvePrismaDatasourceUrl(["validate"], child), target.connectionString);
});

test("identity mismatch stops before Prisma starts and logs redact credentials", async () => {
  const captured = {};
  const stdout = captureStream();
  const stderr = captureStream();
  const logs = [];
  await assert.rejects(
    runSafeMigration({
      mode: "test",
      operation: "deploy",
      environment: disposableEnvironment,
      inspectIdentity: async () => ({
        ...disposableIdentity,
        systemIdentifier: "7709914972096323975",
      }),
      spawnProcess: fakeSpawn(captured),
      log: (message) => logs.push(message),
      stdout: stdout.stream,
      stderr: stderr.stream,
    }),
    /system identifier/,
  );
  assert.equal(captured.args, undefined);

  await runSafeMigration({
    mode: "test",
    operation: "deploy",
    environment: disposableEnvironment,
    inspectIdentity: async () => disposableIdentity,
    spawnProcess: fakeSpawn(captured),
    log: (message) => logs.push(message),
    stdout: stdout.stream,
    stderr: stderr.stream,
  });
  assert.equal(captured.environment.DATABASE_URL, disposableEnvironment.TEST_DATABASE_URL);
  assert.equal(captured.environment.DEVELOPMENT_DATABASE_URL, undefined);
  assert.match(stdout.read(), /postgresql:\/\/\[REDACTED\]@localhost/);
  assert.ok(logs.every((message) => !message.includes("secret")));
  assert.ok(!stdout.read().includes("secret"));
  assert.equal(stderr.read(), "");
});

test("missing target metadata stops before the Prisma executor", async () => {
  let executed = false;
  await assert.rejects(
    runSafeMigration({
      mode: "test",
      operation: "deploy",
      environment: {},
      inspectIdentity: async () => {
        executed = true;
        return disposableIdentity;
      },
      spawnProcess: fakeSpawn({}),
      log: () => undefined,
    }),
    /TEST_DATABASE_URL/,
  );
  assert.equal(executed, false);
});

test("missing and conflicting targets fail without exposing credentials", () => {
  assert.throws(
    () => getDisposableDatabaseTarget({
      ...disposableEnvironment,
      DATABASE_URL: "postgresql://app:do-not-log-this@127.0.0.1:5432/novaedge_m2_dev",
    }),
    (error) => {
      assert.equal(error.message.includes("do-not-log-this"), false);
      return true;
    },
  );
  assert.equal(
    sanitizePrismaOutput("database at postgresql://user:password@host/db?password=secret"),
    "database at postgresql://[REDACTED]@host/db?password=[REDACTED]",
  );
});
