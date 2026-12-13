import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { readFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { createPrismaClient } from "./database.js";
import {
  completePersistentJob,
  enqueuePersistentJob,
  recoverExpiredPersistentJobs,
  type ClaimedQueueJob,
} from "./job-queue.js";
import {
  issueQueueWorkerIdentity,
  revokeQueueWorkerIdentity,
  type QueueWorkerCredentials,
} from "./queue-worker-auth.js";
import {
  getTestDatabaseUrl,
  verifyTestDatabaseIdentity,
} from "./test-database-safety.js";

interface FixtureClaim {
  kind: "QUEUE_WORKER_CRASH_FIXTURE";
  claimed: boolean;
  jobId?: string;
  workerId?: string;
  leaseToken?: string;
  attemptId?: string;
}

function assertOutageDatabaseTarget(input: {
  readonly runId: string;
  readonly databaseUrl: string;
  readonly databaseName: string;
}): void {
  const databaseUrl = new URL(input.databaseUrl);
  const databaseName = decodeURIComponent(databaseUrl.pathname.replace(/^\/+/, ""));
  assert.equal(databaseName, input.databaseName);
  assert.ok(databaseName.includes(input.runId));
  assert.ok(
    databaseUrl.hostname === "127.0.0.1" || databaseUrl.hostname === "localhost",
    "guarded test database must be on loopback",
  );
  assert.ok(databaseUrl.port, "guarded test database URL must pin an explicit loopback port");
}

test("M171 outage guard requires the guarded loopback test database target", () => {
  const target = {
    runId: "test-run",
    databaseUrl: "postgresql://test@127.0.0.1:32782/test-run_primary_test",
    databaseName: "test-run_primary_test",
  };
  assert.doesNotThrow(() => assertOutageDatabaseTarget(target));
  assert.throws(
    () => assertOutageDatabaseTarget({
      ...target,
      databaseUrl: "postgresql://test@127.0.0.1/test-run_primary_test",
    }),
    /explicit loopback port/u,
  );
  assert.throws(
    () => assertOutageDatabaseTarget({
      ...target,
      databaseUrl: "postgresql://test@db.example.test:32782/test-run_primary_test",
    }),
  );
});

const outageFixtureStderr = new WeakMap<ChildProcess, string>();
const outageFixtureStdout = new WeakMap<ChildProcess, string>();
const outageFixtureFailureHandlers = new WeakMap<
  ChildProcess,
  (diagnostics: string) => void
>();

async function readFixtureClaim(child: ChildProcess): Promise<FixtureClaim> {
  return new Promise((resolve, reject) => {
    let output = "";
    const timeout = setTimeout(() => reject(new Error("Worker fixture did not claim a job")), 10_000);
    child.stdout?.on("data", (chunk: Buffer) => {
      output += chunk.toString("utf8");
      for (const line of output.split("\n")) {
        if (!line.includes("QUEUE_WORKER_CRASH_FIXTURE")) continue;
        try {
          const value = JSON.parse(line) as FixtureClaim;
          clearTimeout(timeout);
          resolve(value);
          return;
        } catch {
          // Wait for a complete JSON line.
        }
      }
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      const text = chunk.toString("utf8");
      if (text.includes("QUEUE_WORKER_CRASH_FIXTURE_ERROR")) {
        clearTimeout(timeout);
        reject(new Error(text.slice(0, 1_000)));
      }
    });
  });
}

async function readOutageClaim(
  child: ChildProcess,
): Promise<{
  kind: "QUEUE_WORKER_OUTAGE_FIXTURE";
  claimed: boolean;
  jobId?: string;
  workerId?: string;
  leaseToken?: string;
  attemptId?: string;
}> {
  return new Promise((resolve, reject) => {
    let output = outageFixtureStdout.get(child) ?? "";
    const timeout = setTimeout(() => reject(new Error("Outage worker did not claim")), 10_000);
    const processOutput = () => {
      for (const line of output.split("\n")) {
        if (!line.includes('"kind":"QUEUE_WORKER_OUTAGE_FIXTURE"')) continue;
        try {
          const value = JSON.parse(line) as {
            kind: "QUEUE_WORKER_OUTAGE_FIXTURE";
            claimed: boolean;
            jobId?: string;
            workerId?: string;
            leaseToken?: string;
            attemptId?: string;
          };
          clearTimeout(timeout);
          resolve(value);
          return;
        } catch {
          // Wait for a complete JSON line.
        }
      }
    };
    processOutput();
    child.stdout?.on("data", (chunk: Buffer) => {
      output += chunk.toString("utf8");
      processOutput();
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      clearTimeout(timeout);
      reject(new Error(chunk.toString("utf8").slice(0, 1_000)));
    });
  });
}

async function readOutageCompletion(
  child: ChildProcess,
): Promise<{ kind: "QUEUE_WORKER_OUTAGE_COMPLETION"; completed: boolean; completionError: string; completionAttempts: number; resumedAfterRestore: boolean; jobId?: string }> {
  return new Promise((resolve, reject) => {
    let output = outageFixtureStdout.get(child) ?? "";
    const timeout = setTimeout(() => {
      reject(new Error(
        `Outage worker did not report completion before the deadline: ${
          outageFixtureStderr.get(child) || "no fixture diagnostics"
        }`,
      ));
    }, 25_000);
    const rejectWorkerFailure = (message: string) => {
      clearTimeout(timeout);
      reject(new Error(message));
    };
    outageFixtureFailureHandlers.set(child, (diagnostics) => {
      rejectWorkerFailure(`Outage worker fixture failed: ${diagnostics}`);
    });
    const processOutput = () => {
      for (const line of output.split("\n")) {
        if (!line.includes('"kind":"QUEUE_WORKER_OUTAGE_COMPLETION"')) continue;
        try {
          const value = JSON.parse(line) as {
            kind: "QUEUE_WORKER_OUTAGE_COMPLETION";
            completed: boolean;
            completionError: string;
            completionAttempts: number;
            resumedAfterRestore: boolean;
            jobId?: string;
          };
          clearTimeout(timeout);
          resolve(value);
          return;
        } catch {
          // Wait for a complete JSON line.
        }
      }
    };
    processOutput();
    child.stdout?.on("data", (chunk: Buffer) => {
      output += chunk.toString("utf8");
      processOutput();
    });
    child.once("error", (error) => {
      rejectWorkerFailure(`Unable to run outage worker fixture: ${error.message}`);
    });
    child.once("close", (code, signal) => {
      rejectWorkerFailure(
        `Outage worker exited before reporting completion (code=${String(code)}, signal=${String(signal)}): ${
          outageFixtureStderr.get(child) ?? ""
        }`,
      );
    });
  });
}

function spawnFixture(credentials: QueueWorkerCredentials): ChildProcess {
  return spawn(
    process.execPath,
    ["--import", "tsx", "src/queue-worker-crash.fixture.ts"],
    {
      cwd: fileURLToPath(new URL("..", import.meta.url)),
      env: {
        ...process.env,
        QUEUE_WORKER_FIXTURE_ID: credentials.workerId,
        QUEUE_WORKER_FIXTURE_TOKEN: credentials.token,
      },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
}

function spawnOutageFixture(
  credentials: QueueWorkerCredentials,
  outageDatabaseUrl?: string,
): ChildProcess {
  const child = spawn(
    process.execPath,
    ["--import", "tsx", "src/queue-worker-outage.fixture.ts"],
    {
      cwd: fileURLToPath(new URL("..", import.meta.url)),
      env: {
        ...process.env,
        ...(outageDatabaseUrl
          ? { DATABASE_URL: outageDatabaseUrl, TEST_DATABASE_URL: outageDatabaseUrl }
          : {}),
        QUEUE_WORKER_FIXTURE_ID: credentials.workerId,
        QUEUE_WORKER_FIXTURE_TOKEN: credentials.token,
      },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  child.stdout?.on("data", (chunk: Buffer) => {
    outageFixtureStdout.set(
      child,
      `${outageFixtureStdout.get(child) ?? ""}${chunk.toString("utf8")}`.slice(-4_000),
    );
  });
  child.stderr?.on("data", (chunk: Buffer) => {
    const text = chunk.toString("utf8");
    const diagnostics = `${outageFixtureStderr.get(child) ?? ""}${text}`.slice(-1_000);
    outageFixtureStderr.set(child, diagnostics);
    if (text.includes("QUEUE_WORKER_OUTAGE_FIXTURE_ERROR")) {
      outageFixtureFailureHandlers.get(child)?.(diagnostics);
    }
  });
  return child;
}

interface WorkerBenchmarkResult {
  kind: "QUEUE_WORKER_BENCHMARK_RESULT";
  workerId: string;
  processId: number;
  completedJobs: number;
  durationMs: number;
  throughputJobsPerSecond: number;
  claimLatencyMs: { p50: number; p95: number; p99: number };
  leaseRenewals: number;
  leaseRenewalLatencyMs: { p50: number; p95: number; p99: number };
  cpuMs: number;
  cpuUtilizationPercent: number;
  maxRssMiB: number;
  errors: number;
  retries: number;
  workDurationMs: number;
}

function spawnBenchmarkFixture(credentials: QueueWorkerCredentials): ChildProcess {
  return spawn(
    process.execPath,
    ["--import", "tsx", "src/queue-worker-benchmark.fixture.ts"],
    {
      cwd: fileURLToPath(new URL("..", import.meta.url)),
      env: {
        ...process.env,
        QUEUE_WORKER_FIXTURE_ID: credentials.workerId,
        QUEUE_WORKER_FIXTURE_TOKEN: credentials.token,
        QUEUE_BENCHMARK_WORK_MS: "1500",
      },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
}

function waitForChildExit(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve();
  return new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("exit", (code, signal) => {
      if (code === 0 || signal === "SIGKILL") resolve();
      else reject(new Error(`Worker fixture exited with code ${String(code)} and signal ${String(signal)}`));
    });
  });
}

async function readBenchmarkResult(child: ChildProcess): Promise<WorkerBenchmarkResult> {
  return new Promise((resolve, reject) => {
    let output = "";
    const timeout = setTimeout(() => reject(new Error("Worker benchmark did not complete")), 30_000);
    child.stdout?.on("data", (chunk: Buffer) => {
      output += chunk.toString("utf8");
      for (const line of output.split("\n")) {
        if (!line.includes('"kind":"QUEUE_WORKER_BENCHMARK_RESULT"')) continue;
        try {
          const value = JSON.parse(line) as WorkerBenchmarkResult;
          clearTimeout(timeout);
          resolve(value);
          return;
        } catch {
          // Wait for a complete JSON line.
        }
      }
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      clearTimeout(timeout);
      reject(new Error(chunk.toString("utf8").slice(0, 1_000)));
    });
  });
}

async function removeAbandonedM171Organizations(
  prisma: ReturnType<typeof createPrismaClient>,
): Promise<void> {
  const organizations = await prisma.organization.findMany({
    where: { slug: { startsWith: "queue-" } },
    select: { id: true, slug: true },
  });
  for (const organization of organizations) {
    assert.match(organization.slug, /^queue-(?:outage-)?[a-f0-9]{8}$/);
    await prisma.organization.delete({ where: { id: organization.id } });
  }
}

async function readProcessUsage(pid: number): Promise<{
  rssMiB: number;
  cpuTicks: number;
}> {
  const [status, stat] = await Promise.all([
    readFile(`/proc/${pid}/status`, "utf8"),
    readFile(`/proc/${pid}/stat`, "utf8"),
  ]);
  const rssLine = status.split("\n").find((line) => line.startsWith("VmRSS:"));
  const rssKiB = Number(rssLine?.match(/([0-9]+)/)?.[1] ?? 0);
  const statFields =
    stat.match(/\((?:[^()]*)\)\s+(.*)$/)?.[1]?.split(/\s+/) ?? [];
  const userTicks = Number(statFields[11] ?? 0);
  const systemTicks = Number(statFields[12] ?? 0);
  return {
    rssMiB: Number((rssKiB / 1_024).toFixed(2)),
    cpuTicks: userTicks + systemTicks,
  };
}

async function measureProcessResources(
  pid: number,
  durationMs: number,
): Promise<{ rssMiB: number; cpuPercent: number; sampleDurationMs: number }> {
  const tickRateResult = spawnSync("getconf", ["CLK_TCK"], { encoding: "utf8" });
  assert.equal(tickRateResult.status, 0, tickRateResult.stderr);
  const ticksPerSecond = Number(tickRateResult.stdout.trim());
  assert.ok(Number.isFinite(ticksPerSecond) && ticksPerSecond > 0);
  const startedAt = performance.now();
  const start = await readProcessUsage(pid);
  await new Promise((resolve) => setTimeout(resolve, durationMs));
  const end = await readProcessUsage(pid);
  const sampleDurationMs = performance.now() - startedAt;
  return {
    rssMiB: end.rssMiB,
    cpuPercent: Number((
      ((end.cpuTicks - start.cpuTicks) / ticksPerSecond) /
      (sampleDurationMs / 1_000) *
      100
    ).toFixed(2)),
    sampleDurationMs: Number(sampleDurationMs.toFixed(2)),
  };
}

async function waitForDisposablePostgres(
  databaseUrl: string,
  prisma: ReturnType<typeof createPrismaClient>,
): Promise<void> {
  // Poll with the pg driver instead of the pg_isready binary so the
  // test also runs on CI runners without PostgreSQL client tools.
  const { Client } = await import("pg");
  const deadline = Date.now() + 20_000;
  let lastIdentityError: unknown;
  while (Date.now() < deadline) {
    const client = new Client({ connectionString: databaseUrl, connectionTimeoutMillis: 1_000 });
    try {
      await client.connect();
      await client.query("SELECT 1");
      await client.end();
      try {
        await verifyTestDatabaseIdentity(prisma, databaseUrl);
        return;
      } catch (error) {
        lastIdentityError = error;
      }
    } catch (error) {
      lastIdentityError = error;
      await client.end().catch(() => undefined);
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  const detail = lastIdentityError instanceof Error
    ? `: ${lastIdentityError.message}`
    : "";
  throw new Error(`Disposable PostgreSQL host connection did not recover after restart${detail}`);
}

async function stopNativePostgres(
  databaseUrl: string,
  outageUser: string,
): Promise<void> {
  // Simulate a database outage for the worker fixture process only:
  // terminate its backends and refuse new logins for its dedicated
  // database user so reconnect attempts fail like a real outage.
  // The test process keeps its own user and can restore access.
  // Uses the pg driver instead of psql/pg_isready binaries so the
  // test also runs on CI runners without PostgreSQL client tools.
  const { Client } = await import("pg");
  const client = new Client({ connectionString: databaseUrl, connectionTimeoutMillis: 5_000 });
  await client.connect();
  try {
    // Refuse new logins first so the fixture cannot reconnect between
    // the terminate and the login block, then kill its live backends.
    await client.query(`ALTER USER "${outageUser.replaceAll('"', '""')}" NOLOGIN`);
    await client.query(
      "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1 AND pid <> pg_backend_pid()",
      [outageUser],
    );
  } finally {
    await client.end();
  }
}

async function restoreNativePostgres(
  databaseUrl: string,
  outageUser: string,
): Promise<void> {
  const { Client } = await import("pg");
  const client = new Client({ connectionString: databaseUrl, connectionTimeoutMillis: 5_000 });
  await client.connect();
  try {
    await client.query(`ALTER USER "${outageUser.replaceAll('"', '""')}" LOGIN`);
  } finally {
    await client.end();
  }
}

async function createOutageUser(
  databaseUrl: string,
  runId: string,
): Promise<{ user: string; databaseUrl: string }> {
  const { Client } = await import("pg");
  const user = `queue_outage_${runId.replaceAll("-", "").slice(0, 12)}`;
  const password = "queue-outage-test-password";
  const client = new Client({ connectionString: databaseUrl, connectionTimeoutMillis: 5_000 });
  await client.connect();
  try {
    await client.query(
      `CREATE USER "${user}" WITH PASSWORD '${password.replaceAll("'", "''")}' LOGIN`,
    );
    // The fixture runs the same Prisma queries as the test process, so
    // grant it full access to the disposable test database schema.
    await client.query(`GRANT ALL ON SCHEMA public TO "${user}"`);
    await client.query(`GRANT ALL ON ALL TABLES IN SCHEMA public TO "${user}"`);
    await client.query(`GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO "${user}"`);
    const parsed = new URL(databaseUrl);
    parsed.username = user;
    parsed.password = password;
    return { user, databaseUrl: parsed.toString() };
  } finally {
    await client.end();
  }
}

async function dropOutageUser(databaseUrl: string, user: string): Promise<void> {
  const { Client } = await import("pg");
  const client = new Client({ connectionString: databaseUrl, connectionTimeoutMillis: 5_000 });
  await client.connect();
  try {
    await client.query(
      "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1",
      [user],
    );
    await client.query(`DROP OWNED BY "${user.replaceAll('"', '""')}"`);
    await client.query(`DROP USER IF EXISTS "${user.replaceAll('"', '""')}"`);
  } finally {
    await client.end();
  }
}

test("independent workers survive crash, lease expiry, fencing and horizontal claim", {
  timeout: 60_000,
}, async () => {
  const databaseUrl = getTestDatabaseUrl();
  const primary = createPrismaClient(databaseUrl);
  const organizationId = randomUUID();
  const runId = randomUUID();
  let workerA: Awaited<ReturnType<typeof issueQueueWorkerIdentity>> | undefined;
  let workerB: Awaited<ReturnType<typeof issueQueueWorkerIdentity>> | undefined;
  let workerC: Awaited<ReturnType<typeof issueQueueWorkerIdentity>> | undefined;
  let credentialsA: QueueWorkerCredentials | undefined;
  let credentialsB: QueueWorkerCredentials | undefined;
  let credentialsC: QueueWorkerCredentials | undefined;
  let organizationCreated = false;
  let childA: ChildProcess | undefined;
  let childB: ChildProcess | undefined;
  let childB2: ChildProcess | undefined;
  let benchmarkB: ChildProcess | undefined;
  let benchmarkC: ChildProcess | undefined;

  try {
    await primary.$connect();
    await verifyTestDatabaseIdentity(primary, databaseUrl);
    await removeAbandonedM171Organizations(primary);
    workerA = await issueQueueWorkerIdentity(primary, `queue-crash-a-${runId.slice(0, 8)}`);
    workerB = await issueQueueWorkerIdentity(primary, `queue-crash-b-${runId.slice(0, 8)}`);
    workerC = await issueQueueWorkerIdentity(primary, `queue-crash-c-${runId.slice(0, 8)}`);
    credentialsA = { workerId: workerA.workerId, token: workerA.token };
    credentialsB = { workerId: workerB.workerId, token: workerB.token };
    credentialsC = { workerId: workerC.workerId, token: workerC.token };
    await primary.organization.create({
      data: {
        id: organizationId,
        name: "M17.1 independent workers",
        slug: `queue-${runId.slice(0, 8)}`,
      },
    });
    organizationCreated = true;

    const jobA = await enqueuePersistentJob(primary, {
      organizationId,
      jobType: "DOMAIN_MONITOR",
      payload: { monitoringJobId: randomUUID() },
      idempotencyKey: `queue:${runId}:crash-a`,
      maxAttempts: 3,
    });
    const jobB = await enqueuePersistentJob(primary, {
      organizationId,
      jobType: "DOMAIN_MONITOR",
      payload: { monitoringJobId: randomUUID() },
      idempotencyKey: `queue:${runId}:crash-b`,
      maxAttempts: 3,
    });

    childA = spawnFixture(credentialsA!);
    childB = spawnFixture(credentialsB!);
    const [claimA, claimB] = await Promise.all([
      readFixtureClaim(childA),
      readFixtureClaim(childB),
    ]);
    assert.equal(claimA.claimed, true);
    assert.equal(claimB.claimed, true);
    assert.notEqual(claimA.jobId, claimB.jobId);
    assert.equal(new Set([claimA.jobId, claimB.jobId]).size, 2);
    assert.ok(claimA.jobId);
    assert.ok(claimA.workerId);
    assert.ok(claimA.leaseToken);
    assert.ok(claimA.attemptId);
    assert.ok(claimB.jobId);
    assert.ok(childA.pid);
    assert.ok(childB.pid);
    const crashedJobId = claimA.jobId;

    const [workerAResources, workerBResources] = await Promise.all([
      measureProcessResources(childA.pid, 1_000),
      measureProcessResources(childB.pid, 1_000),
    ]);
    const heartbeatA = await primary.queueWorkerHeartbeat.findUniqueOrThrow({
      where: { id: workerA.workerId },
      select: { processId: true, activeJobs: true, status: true },
    });
    const heartbeatB = await primary.queueWorkerHeartbeat.findUniqueOrThrow({
      where: { id: workerB.workerId },
      select: { processId: true, activeJobs: true, status: true },
    });
    assert.equal(heartbeatA.processId, childA.pid);
    assert.equal(heartbeatB.processId, childB.pid);
    assert.notEqual(heartbeatA.processId, heartbeatB.processId);
    assert.equal(heartbeatA.activeJobs, 1);
    assert.equal(heartbeatB.activeJobs, 1);
    const connectionMetrics = await primary.$queryRaw<Array<{
      applicationName: string;
      connections: number;
    }>>`
      SELECT application_name AS "applicationName", count(*)::int AS connections
      FROM pg_stat_activity
      WHERE datname = current_database()
        AND application_name LIKE 'queue-worker-%'
      GROUP BY application_name
      ORDER BY application_name
    `;
    assert.equal(connectionMetrics.length, 2);
    assert.deepEqual(
      new Set(connectionMetrics.map(({ applicationName }) => applicationName)),
      new Set([
        `queue-worker-${workerA.workerId}`,
        `queue-worker-${workerB.workerId}`,
      ]),
    );
    childA.kill("SIGKILL");
    await waitForChildExit(childA);
    await new Promise((resolve) => setTimeout(resolve, 6_000));

    const recoveryStartedAt = Date.now();
    assert.ok(await recoverExpiredPersistentJobs(primary, credentialsB!) >= 1);
    const expiredAttempt = await primary.persistentJobAttempt.findFirstOrThrow({
      where: { jobId: crashedJobId, attemptNumber: 1 },
    });
    assert.equal(expiredAttempt.status, "LEASE_EXPIRED");

    childB.kill("SIGKILL");
    await waitForChildExit(childB);
    const retrySchedule = await primary.persistentJob.findUniqueOrThrow({
      where: { id: crashedJobId },
      select: { availableAt: true },
    });
    const retryWaitMs = Math.max(0, retrySchedule.availableAt.getTime() - Date.now());
    if (retryWaitMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, retryWaitMs + 25));
    }
    childB2 = spawnFixture(credentialsC!);
    const recoveredClaim = await readFixtureClaim(childB2);
    const crashRecoveryDurationMs = Date.now() - recoveryStartedAt;
    assert.equal(recoveredClaim.claimed, true);
    assert.equal(recoveredClaim.jobId, crashedJobId);

    const staleJob: ClaimedQueueJob = {
      id: crashedJobId,
      organizationId,
      jobType: "DOMAIN_MONITOR",
      schemaVersion: 1,
      payload: { monitoringJobId: randomUUID() },
      attemptCount: 1,
      maxAttempts: 3,
      startedAt: new Date(),
      leaseOwner: claimA.workerId,
      leaseToken: claimA.leaseToken,
      attemptId: claimA.attemptId,
    };
    assert.equal(
      await completePersistentJob(primary, credentialsA!, staleJob, { stale: true }),
      false,
    );

    await childB2.kill("SIGKILL");
    await waitForChildExit(childB2);

    const recoveredState = await primary.persistentJob.findUniqueOrThrow({
      where: { id: crashedJobId },
      select: { status: true, attemptCount: true, leaseToken: true, leaseOwner: true },
    });
    assert.equal(recoveredState.status, "RUNNING");
    assert.equal(recoveredState.attemptCount, 2);
    assert.equal(recoveredState.leaseToken, recoveredClaim.leaseToken);
    assert.equal(recoveredState.leaseOwner, credentialsC!.workerId);

    const benchmarkJobs = await Promise.all(
      Array.from({ length: 4 }, (_, index) =>
        enqueuePersistentJob(primary, {
          organizationId,
          jobType: "DOMAIN_MONITOR",
          payload: { monitoringJobId: randomUUID() },
          idempotencyKey: `queue:${runId}:benchmark:${index}`,
        }),
      ),
    );
    const benchmarkStartedAt = Date.now();
    benchmarkB = spawnBenchmarkFixture(credentialsB!);
    benchmarkC = spawnBenchmarkFixture(credentialsC!);
    const benchmarkExits = Promise.all([
      waitForChildExit(benchmarkB),
      waitForChildExit(benchmarkC),
    ]);
    const [benchmarkResultB, benchmarkResultC] = await Promise.all([
      readBenchmarkResult(benchmarkB),
      readBenchmarkResult(benchmarkC),
    ]);
    await benchmarkExits;
    assert.equal(
      benchmarkResultB.completedJobs + benchmarkResultC.completedJobs,
      benchmarkJobs.length,
    );
    assert.ok(benchmarkResultB.completedJobs >= 1);
    assert.ok(benchmarkResultC.completedJobs >= 1);
    assert.ok(
      Math.abs(benchmarkResultB.completedJobs - benchmarkResultC.completedJobs) <= 2,
    );
    assert.equal(benchmarkResultB.errors + benchmarkResultC.errors, 0);
    assert.ok(benchmarkResultB.leaseRenewals + benchmarkResultC.leaseRenewals >= 2);
    const benchmarkStates = await primary.persistentJob.findMany({
      where: { id: { in: benchmarkJobs.map(({ job }) => job.id) } },
      select: { status: true },
    });
    assert.equal(benchmarkStates.filter(({ status }) => status === "SUCCEEDED").length, 4);

    process.stdout.write(`${JSON.stringify({
      kind: "M171_INDEPENDENT_WORKER_RESOURCE_SAMPLE",
      workerA: workerAResources,
      workerB: workerBResources,
      workerDatabaseConnections: connectionMetrics,
      crashRecoveryDurationMs,
      jobsClaimed: [jobA.job.id, jobB.job.id],
      recoveredJobId: claimA.jobId,
      staleWorkerCompletionRejected: true,
      benchmark: {
        jobs: benchmarkJobs.length,
        elapsedMs: Date.now() - benchmarkStartedAt,
        workerB: benchmarkResultB,
        workerC: benchmarkResultC,
      },
    })}\n`);
  } finally {
    for (const child of [childA, childB, childB2, benchmarkB, benchmarkC]) {
      if (child && child.exitCode === null) child.kill("SIGKILL");
    }
    await verifyTestDatabaseIdentity(primary, databaseUrl);
    if (workerA) await revokeQueueWorkerIdentity(primary, workerA.workerId);
    if (workerB) await revokeQueueWorkerIdentity(primary, workerB.workerId);
    if (workerC) await revokeQueueWorkerIdentity(primary, workerC.workerId);
    if (organizationCreated) {
      await primary.organization.delete({ where: { id: organizationId } });
    }
    await primary.$disconnect();
  }
});

test("database outage prevents false completion and resumes after lease recovery", {
  timeout: 60_000,
}, async () => {
  const databaseUrl = getTestDatabaseUrl();
  const primary = createPrismaClient(databaseUrl);
  const organizationId = randomUUID();
  const runId = randomUUID();
  const expectedRunId = process.env.TEST_DATABASE_RUN_ID;
  assert.ok(expectedRunId && /^[A-Za-z0-9][A-Za-z0-9_-]{0,80}$/u.test(expectedRunId));
  const expectedDatabaseName = process.env.TEST_DATABASE_NAME;
  assert.ok(expectedDatabaseName, "TEST_DATABASE_NAME must be explicitly configured");
  assertOutageDatabaseTarget({
    runId: expectedRunId,
    databaseUrl,
    databaseName: expectedDatabaseName,
  });
  let workerA: Awaited<ReturnType<typeof issueQueueWorkerIdentity>> | undefined;
  let workerB: Awaited<ReturnType<typeof issueQueueWorkerIdentity>> | undefined;
  let organizationCreated = false;
  let outageChild: ChildProcess | undefined;
  let recoveryChild: ChildProcess | undefined;
  let outageSimulated = false;
  let outageUser: string | undefined;

  try {
    await primary.$connect();
    await verifyTestDatabaseIdentity(primary, databaseUrl);
    await removeAbandonedM171Organizations(primary);
    workerA = await issueQueueWorkerIdentity(primary, `queue-outage-a-${runId.slice(0, 8)}`);
    workerB = await issueQueueWorkerIdentity(primary, `queue-outage-b-${runId.slice(0, 8)}`);
    await primary.organization.create({
      data: {
        id: organizationId,
        name: "M17.1 database outage",
        slug: `queue-outage-${runId.slice(0, 8)}`,
      },
    });
    organizationCreated = true;
    const outageJob = await enqueuePersistentJob(primary, {
      organizationId,
      jobType: "DOMAIN_MONITOR",
      payload: { monitoringJobId: randomUUID() },
      idempotencyKey: `queue:${runId}:outage`,
      maxAttempts: 3,
      priority: 10,
    });

    const credentialsA: QueueWorkerCredentials = {
      workerId: workerA.workerId,
      token: workerA.token,
    };
    const credentialsB: QueueWorkerCredentials = {
      workerId: workerB.workerId,
      token: workerB.token,
    };
    const outageIdentity = await createOutageUser(databaseUrl, runId);
    outageUser = outageIdentity.user;
    outageChild = spawnOutageFixture(credentialsA, outageIdentity.databaseUrl);
    const claimReport = await readOutageClaim(outageChild);
    assert.equal(claimReport.claimed, true);
    assert.equal(claimReport.jobId, outageJob.job.id);
    assert.equal(claimReport.workerId, credentialsA.workerId);
    assert.ok(claimReport.leaseToken);
    assert.ok(claimReport.attemptId);
    const claimedJob = await primary.persistentJob.findUniqueOrThrow({
      where: { id: outageJob.job.id },
    });
    const staleClaim: ClaimedQueueJob = {
      id: claimedJob.id,
      organizationId: claimedJob.organizationId,
      jobType: outageJob.job.jobType,
      schemaVersion: claimedJob.schemaVersion,
      payload: claimedJob.payload,
      attemptCount: claimedJob.attemptCount,
      maxAttempts: claimedJob.maxAttempts,
      startedAt: claimedJob.startedAt ?? new Date(),
      leaseOwner: claimReport.workerId,
      leaseToken: claimReport.leaseToken,
      attemptId: claimReport.attemptId,
    };

    const pauseStartedAt = Date.now();
    // Native outage simulation: terminate every other backend session so
    // the worker's pooled connections fail exactly like a database outage.
    // The test process's own connection (primary) is excluded by
    // pg_terminate_backend's pid <> pg_backend_pid() guard.
    assert.ok(outageUser, "outage user must exist before the outage");
    await stopNativePostgres(databaseUrl, outageUser);
    outageSimulated = true;
    await new Promise((resolve) => setTimeout(resolve, 8_000));
    outageSimulated = false;
    await restoreNativePostgres(databaseUrl, outageUser);
    await waitForDisposablePostgres(databaseUrl, primary);
    const recoveryStartedAt = Date.now();

    const completionReport = await readOutageCompletion(outageChild);
    await waitForChildExit(outageChild);
    assert.equal(completionReport.completed, false);
    assert.notEqual(completionReport.completionError, "none");
    assert.equal(completionReport.completionAttempts, 5);
    assert.equal(completionReport.resumedAfterRestore, true);

    await verifyTestDatabaseIdentity(primary, databaseUrl);
    assert.equal(await recoverExpiredPersistentJobs(primary, credentialsB), 1);
    assert.equal(await recoverExpiredPersistentJobs(primary, credentialsB), 0);
    const recovered = await primary.persistentJob.findUniqueOrThrow({
      where: { id: outageJob.job.id },
      select: { status: true, attemptCount: true },
    });
    assert.equal(recovered.status, "RETRY_SCHEDULED");
    await primary.persistentJob.update({
      where: { id: outageJob.job.id },
      data: { availableAt: new Date(Date.now() - 1_000) },
    });

    recoveryChild = spawn(
      process.execPath,
      ["--import", "tsx", "src/queue-worker-crash.fixture.ts"],
      {
        cwd: fileURLToPath(new URL("..", import.meta.url)),
        env: {
          ...process.env,
          QUEUE_WORKER_FIXTURE_ID: credentialsB.workerId,
          QUEUE_WORKER_FIXTURE_TOKEN: credentialsB.token,
          QUEUE_WORKER_FIXTURE_COMPLETE: "true",
        },
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    const recoveryClaim = await readFixtureClaim(recoveryChild);
    assert.equal(recoveryClaim.claimed, true);
    assert.equal(recoveryClaim.jobId, outageJob.job.id);
    await waitForChildExit(recoveryChild);
    const finalJob = await primary.persistentJob.findUniqueOrThrow({
      where: { id: outageJob.job.id },
      select: { status: true, completedAt: true },
    });
    assert.equal(finalJob.status, "SUCCEEDED");
    assert.ok(finalJob.completedAt);
    assert.equal(
      await completePersistentJob(
        primary,
        credentialsA,
        staleClaim,
        { staleWorkerCompletion: true },
      ),
      false,
    );
    assert.equal(
      await primary.persistentJobAttempt.count({
        where: { jobId: outageJob.job.id, status: "LEASE_EXPIRED" },
      }),
      1,
    );
    assert.equal(
      await primary.persistentJobAttempt.count({
        where: { jobId: outageJob.job.id, status: "SUCCEEDED" },
      }),
      1,
    );
    const finalAttemptCount = await primary.persistentJob.findUniqueOrThrow({
      where: { id: outageJob.job.id },
      select: { status: true, attemptCount: true },
    });
    assert.deepEqual(finalAttemptCount, { status: "SUCCEEDED", attemptCount: 2 });

    process.stdout.write(`${JSON.stringify({
      kind: "QUEUE_DATABASE_OUTAGE_RECOVERY",
      outageSimulation: "native-backend-termination",
      pauseDurationMs: Date.now() - pauseStartedAt,
      recoveryDurationMs: Date.now() - recoveryStartedAt,
      workerDidNotFalseComplete: !completionReport.completed,
      finalStatus: finalJob.status,
      isolatedDatabaseOnly: true,
    })}\n`);
  } finally {
    if (outageChild && outageChild.exitCode === null) outageChild.kill("SIGKILL");
    if (recoveryChild && recoveryChild.exitCode === null) recoveryChild.kill("SIGKILL");
    void outageSimulated; // native outage needs no restart step
    if (outageUser) {
      await restoreNativePostgres(databaseUrl, outageUser).catch(() => undefined);
    }
    await verifyTestDatabaseIdentity(primary, databaseUrl);
    if (outageUser) {
      await dropOutageUser(databaseUrl, outageUser).catch(() => undefined);
    }
    if (workerA) await revokeQueueWorkerIdentity(primary, workerA.workerId);
    if (workerB) await revokeQueueWorkerIdentity(primary, workerB.workerId);
    if (organizationCreated) {
      await primary.organization.delete({ where: { id: organizationId } });
    }
    await primary.$disconnect();
  }
});
