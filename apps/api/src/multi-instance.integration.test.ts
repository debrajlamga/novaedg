import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { spawn, type ChildProcess } from "node:child_process";
import { createServer } from "node:net";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { createPrismaClient } from "./database.js";
import { getTestDatabaseUrl, verifyTestDatabaseIdentity } from "./test-database-safety.js";

const apiDirectory = fileURLToPath(new URL("..", import.meta.url));
const instanceFixture = ".test-dist/api-instance.fixture.js";
const origin = "http://localhost:3000";
const jwtSecret = "m20-test-secret-that-is-at-least-32-bytes-long";
const metricsToken = "f".repeat(64);
const errorOutput = new WeakMap<ChildProcess, string>();

async function unusedPort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const port = (server.address() as { port: number }).port;
  await new Promise<void>((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
  return port;
}

function startInstance(
  port: number,
  metricsPort: number,
  instanceId: string,
  databaseUrl: string,
): ChildProcess {
  // CI PostgreSQL containers listen on IPv4 only; force 127.0.0.1 so
  // the spawned process does not hang resolving localhost to ::1.
  const loopbackUrl = new URL(databaseUrl);
  if (loopbackUrl.hostname === "localhost") {
    loopbackUrl.hostname = "127.0.0.1";
  }
  const loopbackDatabaseUrl = loopbackUrl.toString();
  const child = spawn(
    process.execPath,
    ["--env-file-if-exists=.env", instanceFixture],
    {
      cwd: apiDirectory,
      env: {
        ...process.env,
        NODE_ENV: "test",
        DEPLOYMENT_ENVIRONMENT: "test",
        DATABASE_URL: loopbackDatabaseUrl,
        // Empty values win over --env-file-if-exists=.env (spawn env
        // takes precedence), keeping dev/prod targets out of the
        // disposable test fixture even when apps/api/.env defines them.
        DEVELOPMENT_DATABASE_URL: "",
        PRODUCTION_DATABASE_URL: "",
        TEST_DATABASE_URL: loopbackDatabaseUrl,
        TEST_DATABASE_HOST: "127.0.0.1",
        JWT_SECRET: jwtSecret,
        CORS_ORIGINS: origin,
        EMAIL_VERIFICATION_REQUIRED: "false",
        HOST: "127.0.0.1",
        PORT: String(port),
        API_HOST: "127.0.0.1",
        API_PORT: String(port),
        INSTANCE_ID: instanceId,
        WORKER_ENABLED: "false",
        METRICS_ENABLED: "true",
        METRICS_HOST: "127.0.0.1",
        METRICS_PORT: String(metricsPort),
        METRICS_TOKEN: metricsToken,
        METRICS_TOKEN_FILE: "",
        SERVER_DRAIN_DELAY_MS: "0",
      },
      stdio: ["ignore", "ignore", "pipe"],
    },
  );
  let output = "";
  child.stderr?.on("data", (chunk: Buffer) => {
    output = `${output}${chunk.toString("utf8")}`.slice(-8_000);
    errorOutput.set(child, output);
  });
  return child;
}

async function waitForReady(
  child: ChildProcess,
  port: number,
  instanceId: string,
): Promise<void> {
  const url = `http://127.0.0.1:${port}/health/ready`;
  for (let attempt = 0; attempt < 300; attempt += 1) {
    if (child.exitCode !== null) {
      throw new Error(
        `API instance ${instanceId} exited during startup: ${errorOutput.get(child) ?? ""}`,
      );
    }
    try {
      const response = await fetch(url, { signal: AbortSignal.timeout(1_000) });
      // The readiness handler also requires the attachment scanner,
      // which CI runners do not provide; a 503 carrying our instanceId
      // still proves this process is up and serving.
      const body = await response.json() as { instanceId?: string };
      if (body.instanceId === instanceId) return;
    } catch {
      // Connection refused while the process boots; retry below.
    }
    await delay(100);
  }
  throw new Error(
    `API instance ${instanceId} did not become ready: ${errorOutput.get(child) ?? ""}`,
  );
}

async function stopInstance(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null) return;
  child.kill("SIGTERM");
  await Promise.race([
    new Promise<void>((resolve) => child.once("exit", () => resolve())),
    delay(10_000).then(() => {
      if (child.exitCode === null && child.pid !== undefined) {
        child.kill("SIGKILL");
      }
    }),
  ]);
}

function cookieHeader(headers: Headers): string {
  return headers.getSetCookie().map((value) => value.split(";", 1)[0]).join("; ");
}

function replaceCookie(current: string, updates: string): string {
  const cookies = new Map(
    current.split("; ").filter(Boolean).map((value) => {
      const separator = value.indexOf("=");
      return [value.slice(0, separator), value] as const;
    }),
  );
  for (const value of updates.split("; ").filter(Boolean)) {
    const separator = value.indexOf("=");
    cookies.set(value.slice(0, separator), value);
  }
  return [...cookies.values()].join("; ");
}

test("two API processes share authentication, tenant authorization and persisted state", async () => {
  const databaseUrl = getTestDatabaseUrl();
  const prisma = createPrismaClient(databaseUrl, { max: 2 });
  const suffix = randomUUID().replaceAll("-", "").slice(0, 12);
  const email = `m20-${suffix}@example.test`;
  const outsiderEmail = `m20-outsider-${suffix}@example.test`;
  const slug = `m20-${suffix}`;
  const password = "M20-multi-instance-test-password-123";
  let organizationId: string | undefined;
  const children: ChildProcess[] = [];

  try {
    await prisma.$connect();
    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    const firstPort = await unusedPort();
    const secondPort = await unusedPort();
    const firstMetricsPort = await unusedPort();
    const secondMetricsPort = await unusedPort();
    const first = startInstance(firstPort, firstMetricsPort, "m20-api-a", databaseUrl);
    const second = startInstance(secondPort, secondMetricsPort, "m20-api-b", databaseUrl);
    children.push(first, second);
    await Promise.all([
      waitForReady(first, firstPort, "m20-api-a"),
      waitForReady(second, secondPort, "m20-api-b"),
    ]);

    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    const registration = await fetch(`http://127.0.0.1:${firstPort}/api/v1/auth/register`, {
      method: "POST",
      headers: { origin, "content-type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    assert.equal(registration.status, 201);
    let cookies = cookieHeader(registration.headers);
    assert.match(cookies, /novaedge_access=/);
    assert.match(cookies, /novaedge_refresh=/);

    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    const created = await fetch(`http://127.0.0.1:${firstPort}/api/v1/organizations`, {
      method: "POST",
      headers: {
        origin,
        cookie: cookies,
        "content-type": "application/json",
      },
      body: JSON.stringify({ name: "M20 instance test", slug }),
    });
    assert.equal(created.status, 201);
    organizationId = (await created.json() as {
      organization: { id: string };
    }).organization.id;

    const crossInstanceRead = await fetch(
      `http://127.0.0.1:${secondPort}/api/v1/organizations/${organizationId}`,
      { headers: { cookie: cookies } },
    );
    assert.equal(crossInstanceRead.status, 200);
    assert.equal(
      (await crossInstanceRead.json() as {
        organization: { id: string };
      }).organization.id,
      organizationId,
    );

    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    const refreshCookie = cookies
      .split("; ")
      .find((value) => value.startsWith("novaedge_refresh="));
    assert.ok(refreshCookie);
    const refreshed = await fetch(`http://127.0.0.1:${secondPort}/api/v1/auth/refresh`, {
      method: "POST",
      headers: { origin, cookie: refreshCookie },
    });
    assert.equal(refreshed.status, 200);
    cookies = replaceCookie(cookies, cookieHeader(refreshed.headers));
    const crossInstanceSession = await fetch(
      `http://127.0.0.1:${firstPort}/api/v1/auth/me`,
      { headers: { cookie: cookies } },
    );
    assert.equal(crossInstanceSession.status, 200);

    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    const outsiderRegistration = await fetch(`http://127.0.0.1:${secondPort}/api/v1/auth/register`, {
      method: "POST",
      headers: { origin, "content-type": "application/json" },
      body: JSON.stringify({
        email: outsiderEmail,
        password,
      }),
    });
    assert.equal(outsiderRegistration.status, 201);
    const outsiderOrganizations = await fetch(
      `http://127.0.0.1:${firstPort}/api/v1/organizations`,
      { headers: { cookie: cookieHeader(outsiderRegistration.headers) } },
    );
    assert.equal(outsiderOrganizations.status, 200);
    assert.deepEqual(
      (await outsiderOrganizations.json() as { organizations: unknown[] }).organizations,
      [],
    );

    const unauthorizedMetrics = await fetch(
      `http://127.0.0.1:${firstMetricsPort}/metrics`,
    );
    assert.equal(unauthorizedMetrics.status, 401);
    const initialMetricsResponse = await fetch(
      `http://127.0.0.1:${firstMetricsPort}/metrics`,
      { headers: { authorization: `Bearer ${metricsToken}` } },
    );
    assert.equal(initialMetricsResponse.status, 200);
    await initialMetricsResponse.text();
    const metricsResponse = await fetch(
      `http://127.0.0.1:${firstMetricsPort}/metrics`,
      { headers: { authorization: `Bearer ${metricsToken}` } },
    );
    assert.equal(metricsResponse.status, 200);
    const metrics = await metricsResponse.text();
    assert.match(metrics, /novaedge_database_ready\{service="api",instance_id="m20-api-a"\} 1/);
    assert.match(metrics, /novaedge_http_requests_total\{[^}]*route="\/api\/v1\/auth\/register"[^}]*\} 1/);
    assert.match(metrics, /novaedge_database_pool_connections\{[^}]*state="max"[^}]*\} 10/);
    // Scanner readiness depends on ClamAV availability in the
    // environment (present locally, absent on CI runners); the
    // metric must exist with a 0/1 value either way.
    assert.match(metrics, /novaedge_attachment_scanner_ready\{service="api",instance_id="m20-api-a"\} [01]/);
    for (const collector of [
      "database_connections",
      "database_readiness",
      "queue_jobs",
      "queue_oldest_job",
      "queue_workers",
      "queue_attempts",
      "email_messages",
      "email_delivery_attempts",
      "proxy_traffic",
      "proxy_origin_health",
      "proxy_cache_purges",
      "security_events",
      "attachment_scanner",
    ]) {
      assert.match(
        metrics,
        new RegExp(`novaedge_metrics_collector_success\\{[^}]*collector="${collector}"[^}]*\\} 1`),
        `metrics collector ${collector} should collect against PostgreSQL`,
      );
    }
    assert.match(metrics, /# HELP novaedge_proxy_requests_recent /);
    assert.match(metrics, /# HELP novaedge_security_events_recent /);
    assert.doesNotMatch(metrics, /organizationId|sourceIp|normalizedPath|mxHost/);
  } finally {
    await Promise.all(children.map(stopInstance));
    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    if (organizationId) {
      await prisma.organization.deleteMany({ where: { id: organizationId } });
    }
    await prisma.user.deleteMany({
      where: { email: { in: [email, outsiderEmail] } },
    });
    await prisma.$disconnect();
  }
});
