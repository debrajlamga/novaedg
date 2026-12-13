import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { spawn, type ChildProcess } from "node:child_process";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { request as httpRequest } from "node:http";
import { createConnection, createServer, type Server, type Socket } from "node:net";
import { Transform } from "node:stream";
import { join, resolve } from "node:path";
import { mkdtemp, readFile, readdir, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { createStorageNodeAuthHeaders } from "./native-storage-node-runtime.js";
import { createPrismaClient } from "./database.js";
import {
  claimNextPersistentJob,
  completePersistentJob,
  enqueuePersistentJob,
  failPersistentJob,
  QueueExecutionError,
  recoverExpiredPersistentJobs,
  renewPersistentJobLease,
  type ClaimedQueueJob,
} from "./job-queue.js";
import {
  issueQueueWorkerIdentity,
  revokeQueueWorkerIdentity,
  type QueueWorkerCredentials,
} from "./queue-worker-auth.js";
import { getTestDatabaseUrl, verifyTestDatabaseIdentity } from "./test-database-safety.js";
import { objectIdFor, type ObjectMetadata } from "./native-object-store.js";
import test from "node:test";

interface RunningNode {
  readonly child: ChildProcess;
  readonly port: number;
  readonly ready: Promise<number>;
  readonly diagnostics: () => string;
}

interface HttpResult {
  readonly statusCode: number;
  readonly headers: import("node:http").IncomingHttpHeaders;
  readonly body: Buffer;
}

interface ThrottledRelay {
  readonly port: number;
  readonly activeConnections: () => number;
  readonly close: () => Promise<void>;
}

const queueTypeFilter = { jobTypes: ["NATIVE_STORAGE_REPLICATION"] as const };

async function stopNativePostgres(
  adminDatabaseUrl: string,
  outageUser: string,
): Promise<void> {
  // Simulate a database outage for the test database user: refuse new
  // logins for that user and terminate its live backends. Runs over a
  // dedicated admin connection so the test process can restore access.
  // Uses the pg driver instead of psql/pg_isready binaries so the test
  // also runs on CI runners without PostgreSQL client tools.
  const { Client } = await import("pg");
  const client = new Client({ connectionString: adminDatabaseUrl, connectionTimeoutMillis: 5_000 });
  await client.connect();
  try {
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
  adminDatabaseUrl: string,
  outageUser: string,
): Promise<void> {
  const { Client } = await import("pg");
  const client = new Client({ connectionString: adminDatabaseUrl, connectionTimeoutMillis: 5_000 });
  await client.connect();
  try {
    await client.query(`ALTER USER "${outageUser.replaceAll('"', '""')}" LOGIN`);
  } finally {
    await client.end();
  }
}

async function createOutageAdmin(
  databaseUrl: string,
  runId: string,
): Promise<{ user: string; databaseUrl: string }> {
  const { Client } = await import("pg");
  const user = `outage_admin_${runId.replaceAll("-", "").slice(0, 12)}`;
  const password = "outage-admin-test-password";
  const client = new Client({ connectionString: databaseUrl, connectionTimeoutMillis: 5_000 });
  await client.connect();
  try {
    await client.query(
      `CREATE USER "${user}" WITH PASSWORD '${password.replaceAll("'", "''")}' LOGIN SUPERUSER`,
    );
    const parsed = new URL(databaseUrl);
    parsed.username = user;
    parsed.password = password;
    return { user, databaseUrl: parsed.toString() };
  } finally {
    await client.end();
  }
}

async function dropOutageAdmin(databaseUrl: string, user: string): Promise<void> {
  const { Client } = await import("pg");
  const client = new Client({ connectionString: databaseUrl, connectionTimeoutMillis: 5_000 });
  await client.connect();
  try {
    await client.query(
      "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1",
      [user],
    );
    await client.query(`DROP USER IF EXISTS "${user.replaceAll('"', '""')}"`);
  } finally {
    await client.end();
  }
}

async function waitForNativePostgres(databaseUrl: string): Promise<void> {
  // Poll with the pg driver instead of the pg_isready binary so the
  // test also runs on CI runners without PostgreSQL client tools.
  const { Client } = await import("pg");
  for (let attempt = 0; attempt < 30; attempt += 1) {
    const client = new Client({ connectionString: databaseUrl, connectionTimeoutMillis: 1_000 });
    try {
      await client.connect();
      await client.query("SELECT 1");
      await client.end();
      return;
    } catch {
      await client.end().catch(() => undefined);
      await delay(500);
    }
  }
  throw new Error("PostgreSQL did not become ready after native outage simulation");
}

function storagePayload(input: {
  readonly requestId: string;
  readonly sourceNodeId: string;
  readonly targetNodeId: string;
  readonly organizationId: string;
  readonly applicationId: string;
  readonly objectId?: string;
  readonly operation?: "PUT" | "DELETE";
}): Record<string, unknown> {
  return {
    version: 1,
    requestId: input.requestId,
    sourceNodeId: input.sourceNodeId,
    targetNodeId: input.targetNodeId,
    organizationId: input.organizationId,
    applicationId: input.applicationId,
    objectId: input.objectId ?? "a".repeat(64),
    operation: input.operation ?? "PUT",
    generation: 1,
    fencingToken: 1,
    bodySha256: "b".repeat(64),
    bodyLength: input.operation === "DELETE" ? 0 : 1,
  };
}

async function findFreePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(0, "127.0.0.1", resolveListen);
  });
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  await new Promise<void>((resolveClose, rejectClose) => {
    server.close((error) => error ? rejectClose(error) : resolveClose());
  });
  return address.port;
}

async function startThrottledRelay(
  targetPort: number,
  delayMs: number,
): Promise<ThrottledRelay> {
  const sockets = new Set<Socket>();
  const server: Server = createServer((client) => {
    sockets.add(client);
    client.setNoDelay(true);
    client.once("close", () => sockets.delete(client));
    const target = createConnection({ host: "127.0.0.1", port: targetPort });
    target.setNoDelay(true);
    client.once("error", () => target.destroy());
    client.once("close", () => target.destroy());
    target.once("error", () => client.destroy());
    client.pipe(new Transform({
      transform(chunk: Buffer, _encoding, callback) {
        setTimeout(() => callback(null, chunk), delayMs);
      },
    })).pipe(target);
    target.pipe(client);
  });
  await new Promise<void>((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(0, "127.0.0.1", resolveListen);
  });
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  return {
    port: address.port,
    activeConnections: () => sockets.size,
    close: async () => {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolveClose, rejectClose) => {
        server.close((error) => error ? rejectClose(error) : resolveClose());
      });
    },
  };
}

async function waitForPartialUpload(
  directory: string,
  expectedBytes: number,
  timeoutMs = 10_000,
): Promise<number> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const files = await readdir(directory).catch(() => []);
    for (const file of files) {
      if (!/^\.upload-[0-9a-f-]{36}\.tmp$/u.test(file)) continue;
      const fileSize = await stat(join(directory, file))
        .then((fileStat) => fileStat.size)
        .catch(() => 0);
      if (fileSize > 0 && fileSize < expectedBytes) return fileSize;
    }
    await delay(5);
  }
  throw new Error("Did not observe an active partial replication transfer");
}

function startNode(input: {
  readonly nodeId: string;
  readonly peerNodeId: string;
  readonly peerEndpoint: string;
  readonly port: number;
  readonly directory: string;
  readonly organizationId: string;
  readonly clientCredential: string;
  readonly peerCredential: string;
  readonly requestTimeoutMs?: number;
  readonly queueCredentials?: QueueWorkerCredentials;
}): RunningNode {
  const peers = [{
    nodeId: input.peerNodeId,
    endpoint: input.peerEndpoint,
    credential: input.peerCredential,
    organizationIds: [input.organizationId],
  }];
  const child = spawn(
    process.execPath,
    ["--import", "tsx", resolve(process.cwd(), "src/native-storage-node-process.ts")],
    {
      cwd: process.cwd(),
      stdio: ["ignore", "pipe", "pipe"],
      env: {
        PATH: process.env.PATH ?? "",
        NODE_ENV: "test",
        STORAGE_NODE_ID: input.nodeId,
        STORAGE_NODE_HOST: "127.0.0.1",
        STORAGE_NODE_PORT: String(input.port),
        STORAGE_NODE_DIRECTORY: input.directory,
        STORAGE_NODE_MAX_BYTES: String(128 * 1024 * 1024),
        STORAGE_NODE_MAX_OBJECT_BYTES: String(64 * 1024 * 1024),
        STORAGE_NODE_REPLICATION_FACTOR: "2",
        STORAGE_NODE_MINIMUM_REPLICAS: "2",
        STORAGE_NODE_MAX_RETRIES: "5",
        STORAGE_NODE_TIMEOUT_MS: String(input.requestTimeoutMs ?? 3_000),
        STORAGE_NODE_CLIENT_CREDENTIAL: input.clientCredential,
        STORAGE_NODE_CLIENT_ORGANIZATIONS: JSON.stringify([input.organizationId]),
        STORAGE_NODE_PEERS: JSON.stringify(peers),
        STORAGE_NODE_ALLOW_HTTP_LOOPBACK_TESTS: "true",
        ...(input.queueCredentials
          ? {
            STORAGE_NODE_DATABASE_URL: getTestDatabaseUrl(),
            STORAGE_NODE_QUEUE_WORKER_ID: input.queueCredentials.workerId,
            STORAGE_NODE_QUEUE_WORKER_TOKEN: input.queueCredentials.token,
            STORAGE_NODE_QUEUE_LEASE_MS: "3000",
          }
          : {}),
      },
    },
  );
  let diagnostics = "";
  child.stderr?.on("data", (chunk: Buffer | string) => {
    diagnostics = `${diagnostics}${chunk.toString()}`.slice(-16_384);
  });
  const ready = new Promise<number>((resolveReady, rejectReady) => {
    const lines = createInterface({ input: child.stdout! });
    lines.on("line", (line) => {
      const match = /^READY [0-9a-f-]{36} ([0-9]+)$/u.exec(line);
      if (match?.[1]) {
        lines.close();
        resolveReady(Number(match[1]));
      }
    });
    child.once("error", rejectReady);
    child.once("exit", (code, signal) => {
      lines.close();
      rejectReady(new Error(
        `Storage node exited before ready (${code ?? signal}): ${diagnostics}`,
      ));
    });
  });
  const readyTimeout = delay(20_000).then(() => {
    throw new Error(`Storage node readiness timed out: ${diagnostics}`);
  });
  return {
    child,
    port: input.port,
    ready: Promise.race([ready, readyTimeout]),
    diagnostics: () => diagnostics,
  };
}

async function stopNode(node: RunningNode): Promise<void> {
  if (node.child.exitCode !== null || node.child.signalCode !== null) return;
  node.child.kill("SIGTERM");
  await new Promise<void>((resolveExit, rejectExit) => {
    const timer = setTimeout(
      () => rejectExit(new Error(`Storage node failed to stop: ${node.diagnostics()}`)),
      10_000,
    );
    node.child.once("exit", () => {
      clearTimeout(timer);
      resolveExit();
    });
  });
}

function request(
  port: number,
  method: string,
  path: string,
  requestHeaders: Record<string, string>,
  body = Buffer.alloc(0),
): Promise<HttpResult> {
  return new Promise((resolveResponse, rejectResponse) => {
    const clientRequest = httpRequest({
      host: "127.0.0.1",
      port,
      method,
      path,
      headers: { ...requestHeaders, "content-length": String(body.length) },
    }, (response) => {
      const chunks: Buffer[] = [];
      response.on("data", (chunk: Buffer | string) =>
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)),
      );
      response.once("error", rejectResponse);
      response.once("end", () => resolveResponse({
        statusCode: response.statusCode ?? 0,
        headers: response.headers,
        body: Buffer.concat(chunks),
      }));
    });
    clientRequest.once("error", rejectResponse);
    clientRequest.end(body);
  });
}

function signedHeaders(input: {
  readonly method: string;
  readonly path: string;
  readonly sourceNodeId: string;
  readonly targetNodeId: string;
  readonly credential: string;
  readonly organizationId: string;
  readonly applicationId: string;
  readonly body?: Buffer;
  readonly metadataEncoded?: string;
}): Record<string, string> {
  const body = input.body ?? Buffer.alloc(0);
  return createStorageNodeAuthHeaders({
    method: input.method,
    path: input.path,
    sourceNodeId: input.sourceNodeId,
    targetNodeId: input.targetNodeId,
    credential: input.credential,
    organizationId: input.organizationId,
    applicationId: input.applicationId,
    contentLength: body.length,
    bodySha256: createHash("sha256").update(body).digest("hex"),
    ...(input.metadataEncoded ? { metadataEncoded: input.metadataEncoded } : {}),
  });
}

async function waitForIdentity(
  port: number,
  nodeId: string,
  credential: string,
  organizationId: string,
  applicationId: string,
): Promise<void> {
  const path = "/v1/identity";
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    try {
      const result = await request(port, "GET", path, signedHeaders({
        method: "GET",
        path,
        sourceNodeId: "client",
        targetNodeId: nodeId,
        credential,
        organizationId,
        applicationId,
      }));
      if (result.statusCode === 200) return;
    } catch {
      await delay(100);
    }
  }
  throw new Error("Storage-node process did not become ready");
}

async function registerPeer(input: {
  readonly sourceNodeId: string;
  readonly targetNodeId: string;
  readonly port: number;
  readonly credential: string;
  readonly organizationId: string;
  readonly applicationId: string;
}): Promise<void> {
  const path = "/v1/register";
  const body = Buffer.from(JSON.stringify({
    nodeId: input.sourceNodeId,
    regionId: null,
    protocolVersion: 1,
  }));
  const result = await request(input.port, "POST", path, signedHeaders({
    method: "POST",
    path,
    sourceNodeId: input.sourceNodeId,
    targetNodeId: input.targetNodeId,
    credential: input.credential,
    organizationId: input.organizationId,
    applicationId: input.applicationId,
    body,
  }), body);
  assert.equal(result.statusCode, 201);
}

test("PostgreSQL coordinates native replication claims, fencing, retries, and process recovery", async (t) => {
  const databaseUrl = getTestDatabaseUrl();
  let primary = createPrismaClient(databaseUrl, { max: 6 });
  let secondary = createPrismaClient(databaseUrl, { max: 6 });
  const runId = randomUUID();
  const organizationId = randomUUID();
  const applicationId = randomUUID();
  const sourceNodeId = randomUUID();
  const otherSourceNodeId = randomUUID();
  const targetNodeId = randomUUID();
  const dbWorker = await issueQueueWorkerIdentity(primary, `m29p4-${runId.slice(0, 8)}`);
  const scopedWorker = await issueQueueWorkerIdentity(primary, `m29p4b-${runId.slice(0, 8)}`);
  const workerCredentials = {
    workerId: dbWorker.workerId,
    token: dbWorker.token,
  };
  const scopedCredentials = {
    workerId: scopedWorker.workerId,
    token: scopedWorker.token,
  };
  const nodeRoot = await mkdtemp(join(tmpdir(), "novaedge-m29p4-postgres-"));
  const nodeAId = randomUUID();
  const nodeBId = randomUUID();
  const nodePeerCredential = randomBytes(32).toString("base64url");
  const clientCredential = randomBytes(32).toString("base64url");
  const portA = await findFreePort();
  const portB = await findFreePort();
  const endpointA = `http://127.0.0.1:${portA}/`;
  const endpointB = `http://127.0.0.1:${portB}/`;
  assert.ok(
    process.env.TEST_DATABASE_RUN_ID,
    "PostgreSQL outage test must target the run-specific disposable database",
  );
  let organizationCreated = false;
  let databaseConnectionRefreshed = true;
  const outageAdmin = await createOutageAdmin(databaseUrl, runId);
  const outageUser = decodeURIComponent(new URL(databaseUrl).username);
  let nodeA: RunningNode | undefined;
  let nodeB: RunningNode | undefined;
  let transferRelay: ThrottledRelay | undefined;
  const refreshDatabaseConnection = async (): Promise<void> => {
    // Native outage: the database never stopped, so the URL/port are
    // unchanged. Recreate clients to drop severed pooled connections.
    await Promise.all([primary.$disconnect(), secondary.$disconnect()]);
    primary = createPrismaClient(databaseUrl, { max: 6 });
    secondary = createPrismaClient(databaseUrl, { max: 6 });
    for (let attempt = 0; attempt < 30; attempt += 1) {
      try {
        await verifyTestDatabaseIdentity(primary, databaseUrl);
        databaseConnectionRefreshed = true;
        return;
      } catch (error) {
        if (
          !(error instanceof Error) ||
          error.message !== "Unable to verify the disposable PostgreSQL identity"
        ) {
          throw error;
        }
        await delay(500);
      }
    }
    throw new Error("PostgreSQL identity verification timed out after restart");
  };
  t.after(async () => {
    await restoreNativePostgres(outageAdmin.databaseUrl, outageUser).catch(() => undefined);
    if (transferRelay) {
      await transferRelay.close();
      transferRelay = undefined;
    }
    if (nodeA) await stopNode(nodeA);
    if (nodeB) await stopNode(nodeB);
    if (!organizationCreated) {
      await verifyTestDatabaseIdentity(primary, databaseUrl);
    } else {
      await verifyTestDatabaseIdentity(primary, databaseUrl);
      await primary.organization.deleteMany({ where: { id: organizationId } });
    }
    await revokeQueueWorkerIdentity(primary, dbWorker.workerId);
    await revokeQueueWorkerIdentity(primary, scopedWorker.workerId);
    await Promise.all([primary.$disconnect(), secondary.$disconnect()]);
    await dropOutageAdmin(databaseUrl, outageAdmin.user).catch(() => undefined);
    await rm(nodeRoot, { recursive: true, force: true });
  });

  await Promise.all([primary.$connect(), secondary.$connect()]);
  await Promise.all([
    verifyTestDatabaseIdentity(primary, databaseUrl),
    verifyTestDatabaseIdentity(secondary, databaseUrl),
  ]);
  await primary.organization.create({
    data: {
      id: organizationId,
      name: "M29 Phase 4 native replication",
      slug: `m29p4-${runId.slice(0, 8)}`,
    },
  });
  organizationCreated = true;

  const queueJob = async (input: {
    sourceNodeId: string;
    targetNodeId: string;
    label: string;
  }) => enqueuePersistentJob(primary, {
    organizationId,
    jobType: "NATIVE_STORAGE_REPLICATION",
    payload: storagePayload({
      requestId: randomUUID(),
      sourceNodeId: input.sourceNodeId,
      targetNodeId: input.targetNodeId,
      organizationId,
      applicationId,
    }),
    idempotencyKey: `m29p4:${runId}:${input.label}`,
    workerCredentials,
  });

  const nodeAJobs = await Promise.all(
    Array.from({ length: 4 }, (_, index) =>
      queueJob({ sourceNodeId, targetNodeId, label: `atomic-${index}` })),
  );
  const otherSourceJob = await queueJob({
    sourceNodeId: otherSourceNodeId,
    targetNodeId,
    label: "other-source",
  });
  const concurrentlyClaimed = await Promise.all([
    claimNextPersistentJob(primary, workerCredentials, 5_000, {
      ...queueTypeFilter,
      payloadContains: { sourceNodeId },
    }),
    claimNextPersistentJob(secondary, scopedCredentials, 5_000, {
      ...queueTypeFilter,
      payloadContains: { sourceNodeId },
    }),
  ]);
  const claimed = concurrentlyClaimed.filter((job) => job !== null);
  assert.equal(claimed.length, 2);
  assert.equal(new Set(claimed.map((job) => job.id)).size, 2);
  assert.ok(nodeAJobs.some(({ job }) => job.id === claimed[0]?.id));
  assert.ok(nodeAJobs.some(({ job }) => job.id === claimed[1]?.id));
  const thirdClaim = await claimNextPersistentJob(primary, workerCredentials, 5_000, {
    ...queueTypeFilter,
    payloadContains: { sourceNodeId },
  });
  assert.ok(thirdClaim);
  assert.ok(nodeAJobs.some(({ job }) => job.id === thirdClaim.id));
  assert.ok(!claimed.some((job) => job.id === thirdClaim.id));
  const fourthClaim = await claimNextPersistentJob(primary, workerCredentials, 5_000, {
    ...queueTypeFilter,
    payloadContains: { sourceNodeId },
  });
  assert.ok(fourthClaim);
  assert.ok(nodeAJobs.some(({ job }) => job.id === fourthClaim.id));
  assert.ok(!claimed.some((job) => job.id === fourthClaim.id));
  assert.notEqual(fourthClaim.id, thirdClaim.id);
  assert.equal(
    await claimNextPersistentJob(primary, workerCredentials, 5_000, {
      ...queueTypeFilter,
      payloadContains: { sourceNodeId },
    }),
    null,
  );
  const cannotClaimOtherSource = await claimNextPersistentJob(
    primary,
    workerCredentials,
    5_000,
    { ...queueTypeFilter, payloadContains: { sourceNodeId } },
  );
  assert.equal(cannotClaimOtherSource, null);
  const scopedClaim = await claimNextPersistentJob(primary, scopedCredentials, 5_000, {
    ...queueTypeFilter,
    payloadContains: { sourceNodeId: otherSourceNodeId },
  });
  assert.equal(scopedClaim?.id, otherSourceJob.job.id);
  for (const job of [...claimed, thirdClaim, fourthClaim]) {
    const ownerCredentials = job.leaseOwner === workerCredentials.workerId
      ? workerCredentials
      : scopedCredentials;
    assert.equal(await completePersistentJob(primary, ownerCredentials, job, { ok: true }), true);
  }
  await assert.rejects(
    completePersistentJob(primary, workerCredentials, scopedClaim!, { wrongWorker: true }),
    /Queue worker authentication failed/,
  );
  assert.equal(await completePersistentJob(primary, scopedCredentials, scopedClaim!, { ok: true }), true);

  const leaseJob = await queueJob({ sourceNodeId, targetNodeId, label: "expired-lease" });
  const expiredOwner = await claimNextPersistentJob(primary, workerCredentials, 100, {
    ...queueTypeFilter,
    payloadContains: { sourceNodeId },
  });
  assert.equal(expiredOwner?.id, leaseJob.job.id);
  await delay(150);
  assert.equal(await recoverExpiredPersistentJobs(primary, scopedCredentials, 10, {
    ...queueTypeFilter,
    payloadContains: { sourceNodeId },
  }), 1);
  await delay(1_250);
  const recoveredOwner = await claimNextPersistentJob(secondary, scopedCredentials, 5_000, {
    ...queueTypeFilter,
    payloadContains: { sourceNodeId },
  });
  assert.equal(recoveredOwner?.id, leaseJob.job.id);
  assert.notEqual(recoveredOwner?.leaseToken, expiredOwner?.leaseToken);
  assert.equal(
    await completePersistentJob(primary, workerCredentials, expiredOwner!, { stale: true }),
    false,
  );
  assert.equal(
    await completePersistentJob(secondary, scopedCredentials, recoveredOwner!, { recovered: true }),
    true,
  );

  const retryJob = await queueJob({ sourceNodeId, targetNodeId, label: "retry-scheduling" });
  const retryOwner = await claimNextPersistentJob(primary, workerCredentials, 5_000, {
    ...queueTypeFilter,
    payloadContains: { sourceNodeId },
  });
  assert.equal(retryOwner?.id, retryJob.job.id);
  assert.equal(
    await failPersistentJob(
      primary,
      workerCredentials,
      retryOwner!,
      new QueueExecutionError("destination_unavailable", true),
    ),
    "RETRY_SCHEDULED",
  );
  await delay(1_250);
  const retryClaim = await claimNextPersistentJob(secondary, scopedCredentials, 5_000, {
    ...queueTypeFilter,
    payloadContains: { sourceNodeId },
  });
  assert.equal(retryClaim?.id, retryJob.job.id);
  assert.equal(retryClaim?.attemptCount, 2);
  assert.equal(await completePersistentJob(secondary, scopedCredentials, retryClaim!, { retried: true }), true);

  const activeOutageJob = await queueJob({
    sourceNodeId,
    targetNodeId,
    label: "active-lease-database-outage",
  });
  const activeOutageOwner = await claimNextPersistentJob(
    primary,
    workerCredentials,
    3_000,
    {
      ...queueTypeFilter,
      payloadContains: { sourceNodeId },
    },
  );
  assert.equal(activeOutageOwner?.id, activeOutageJob.job.id);
  assert.ok(activeOutageOwner?.leaseToken);
  await stopNativePostgres(outageAdmin.databaseUrl, outageUser);
  let activeLeaseDatabaseStopped = true;
  databaseConnectionRefreshed = false;
  try {
    await delay(3_500);
    await assert.rejects(
      renewPersistentJobLease(
        primary,
        workerCredentials,
        activeOutageOwner!,
        3_000,
      ),
    );
    activeLeaseDatabaseStopped = false;
    await restoreNativePostgres(outageAdmin.databaseUrl, outageUser);
    await waitForNativePostgres(databaseUrl);
    await refreshDatabaseConnection();
  } finally {
    if (activeLeaseDatabaseStopped) {
      activeLeaseDatabaseStopped = false;
      await restoreNativePostgres(outageAdmin.databaseUrl, outageUser).catch(() => undefined);
    }
    if (!databaseConnectionRefreshed) await refreshDatabaseConnection();
  }
  assert.equal(
    await recoverExpiredPersistentJobs(primary, scopedCredentials, 10, {
      ...queueTypeFilter,
      payloadContains: { sourceNodeId },
    }),
    1,
  );
  await delay(1_250);
  const activeOutageRecoveredOwner = await claimNextPersistentJob(
    secondary,
    scopedCredentials,
    5_000,
    {
      ...queueTypeFilter,
      payloadContains: { sourceNodeId },
    },
  );
  assert.equal(activeOutageRecoveredOwner?.id, activeOutageJob.job.id);
  assert.notEqual(activeOutageRecoveredOwner?.leaseToken, activeOutageOwner?.leaseToken);
  assert.equal(
    await completePersistentJob(
      primary,
      workerCredentials,
      activeOutageOwner!,
      { staleAfterDatabaseOutage: true },
    ),
    false,
  );
  assert.equal(
    await completePersistentJob(
      secondary,
      scopedCredentials,
      activeOutageRecoveredOwner!,
      { recoveredAfterDatabaseOutage: true },
    ),
    true,
  );

  await verifyTestDatabaseIdentity(primary, databaseUrl);
  nodeB = startNode({
    nodeId: nodeBId,
    peerNodeId: nodeAId,
    peerEndpoint: endpointA,
    port: portB,
    directory: join(nodeRoot, "node-b"),
    organizationId,
    clientCredential,
    peerCredential: nodePeerCredential,
  });
  nodeA = startNode({
    nodeId: nodeAId,
    peerNodeId: nodeBId,
    peerEndpoint: endpointB,
    port: portA,
    directory: join(nodeRoot, "node-a"),
    organizationId,
    clientCredential,
    peerCredential: nodePeerCredential,
    queueCredentials: workerCredentials,
  });
  await Promise.all([
    (nodeA as RunningNode & { ready: Promise<number> }).ready,
    (nodeB as RunningNode & { ready: Promise<number> }).ready,
  ]);
  await waitForIdentity(portA, nodeAId, clientCredential, organizationId, applicationId);
  await waitForIdentity(portB, nodeBId, clientCredential, organizationId, applicationId);
  await registerPeer({
    sourceNodeId: nodeAId,
    targetNodeId: nodeBId,
    port: portB,
    credential: nodePeerCredential,
    organizationId,
    applicationId,
  });
  await registerPeer({
    sourceNodeId: nodeBId,
    targetNodeId: nodeAId,
    port: portA,
    credential: nodePeerCredential,
    organizationId,
    applicationId,
  });

  const body = randomBytes(2 * 1024 * 1024);
  const entryHash = createHash("sha256").update(runId).digest("hex");
  const metadata: ObjectMetadata = {
    version: 1,
    objectId: objectIdFor(organizationId, applicationId, entryHash),
    organizationId,
    applicationId,
    entryHash,
    hostname: "cache.example.test",
    requestTarget: "/postgres-coordinated-recovery",
    bodySha256: createHash("sha256").update(body).digest("hex"),
    bodyLength: body.length,
    generation: 1,
    fencingToken: 1,
    expiresAt: Date.now() + 120_000,
    state: "STORED",
  };
  const objectPath = `/v1/objects/${organizationId}/${applicationId}/${metadata.objectId}`;
  const metadataEncoded = Buffer.from(JSON.stringify(metadata)).toString("base64url");
  await stopNode(nodeB);
  nodeB = undefined;
  const uploadPath = "/v1/objects";
  await stopNativePostgres(outageAdmin.databaseUrl, outageUser);
  let databaseStopped = true;
  databaseConnectionRefreshed = false;
  let outboxRequestId: string | undefined;
  try {
    await delay(1_000);
  const upload = await request(portA, "POST", uploadPath, signedHeaders({
    method: "POST",
    path: uploadPath,
    sourceNodeId: "client",
    targetNodeId: nodeAId,
    credential: clientCredential,
    organizationId,
    applicationId,
    body,
    metadataEncoded,
  }), body);
  assert.equal(upload.statusCode, 500, upload.body.toString());
  const localRead = await request(portA, "GET", objectPath, signedHeaders({
    method: "GET",
    path: objectPath,
    sourceNodeId: "client",
    targetNodeId: nodeAId,
    credential: clientCredential,
    organizationId,
    applicationId,
  }));
  assert.equal(localRead.statusCode, 200);
  assert.equal(
    createHash("sha256").update(localRead.body).digest("hex"),
    metadata.bodySha256,
  );
  const outboxFiles = await readdir(join(nodeRoot, "node-a", "replication-jobs"));
  const outbox = await Promise.all(outboxFiles.map(async (fileName) =>
    JSON.parse(await readFile(join(nodeRoot, "node-a", "replication-jobs", fileName), "utf8")) as {
      requestId: string;
      objectId: string;
      status: string;
    }));
  const pendingOutboxJob = outbox.find((job) => job.objectId === metadata.objectId);
  assert.ok(pendingOutboxJob);
  assert.ok(["PENDING", "FAILED"].includes(pendingOutboxJob.status));
  outboxRequestId = pendingOutboxJob.requestId;
  assert.ok(outboxRequestId);
  await stopNode(nodeA);
  nodeA = undefined;
  const workerRestartDuringDatabaseOutage = startNode({
    nodeId: nodeAId,
    peerNodeId: nodeBId,
    peerEndpoint: endpointB,
    port: portA,
    directory: join(nodeRoot, "node-a"),
    organizationId,
    clientCredential,
    peerCredential: nodePeerCredential,
    queueCredentials: workerCredentials,
  });
  await assert.rejects(
    workerRestartDuringDatabaseOutage.ready,
    /Storage node exited before ready/u,
  );
  assert.notEqual(workerRestartDuringDatabaseOutage.child.exitCode, 0);
  databaseStopped = false;
  await restoreNativePostgres(outageAdmin.databaseUrl, outageUser);
  await waitForNativePostgres(databaseUrl);
  await refreshDatabaseConnection();
  } finally {
    if (databaseStopped) {
      databaseStopped = false;
      await restoreNativePostgres(outageAdmin.databaseUrl, outageUser).catch(() => undefined);
    }
    if (!databaseConnectionRefreshed) await refreshDatabaseConnection();
  }

  const replicationJobIdempotencyKey = `native-storage:${outboxRequestId}`;
  nodeA = startNode({
    nodeId: nodeAId,
    peerNodeId: nodeBId,
    peerEndpoint: endpointB,
    port: portA,
    directory: join(nodeRoot, "node-a"),
    organizationId,
    clientCredential,
    peerCredential: nodePeerCredential,
    queueCredentials: workerCredentials,
  });
  await nodeA.ready;
  await waitForIdentity(portA, nodeAId, clientCredential, organizationId, applicationId);
  const firstRetryDeadline = Date.now() + 15_000;
  let firstRetryJob = await primary.persistentJob.findUnique({
    where: {
      organizationId_jobType_idempotencyKey: {
        organizationId,
        jobType: "NATIVE_STORAGE_REPLICATION",
        idempotencyKey: replicationJobIdempotencyKey,
      },
    },
  });
  while (
    (!firstRetryJob ||
      firstRetryJob.status !== "RETRY_SCHEDULED" ||
      firstRetryJob.attemptCount < 1) &&
    Date.now() < firstRetryDeadline
  ) {
    await delay(100);
    firstRetryJob = await primary.persistentJob.findUnique({
      where: {
        organizationId_jobType_idempotencyKey: {
          organizationId,
          jobType: "NATIVE_STORAGE_REPLICATION",
          idempotencyKey: replicationJobIdempotencyKey,
        },
      },
    });
  }
  assert.ok(
    firstRetryJob &&
      firstRetryJob.status === "RETRY_SCHEDULED" &&
      firstRetryJob.attemptCount >= 1,
    "Replication must record a retry while the destination is offline",
  );
  assert.equal(
    await primary.persistentJobAttempt.count({
      where: { jobId: firstRetryJob.id, status: "RETRY_SCHEDULED" },
    }),
    1,
  );
  nodeB = startNode({
    nodeId: nodeBId,
    peerNodeId: nodeAId,
    peerEndpoint: endpointA,
    port: portB,
    directory: join(nodeRoot, "node-b"),
    organizationId,
    clientCredential,
    peerCredential: nodePeerCredential,
  });
  await nodeB.ready;
  await waitForIdentity(portB, nodeBId, clientCredential, organizationId, applicationId);
  await registerPeer({
    sourceNodeId: nodeBId,
    targetNodeId: nodeAId,
    port: portA,
    credential: nodePeerCredential,
    organizationId,
    applicationId,
  });
  let replicationJob = await primary.persistentJob.findUnique({
    where: {
      organizationId_jobType_idempotencyKey: {
        organizationId,
        jobType: "NATIVE_STORAGE_REPLICATION",
        idempotencyKey: replicationJobIdempotencyKey,
      },
    },
  });
  const queueDeadline = Date.now() + 15_000;
  while (!replicationJob && Date.now() < queueDeadline) {
    await delay(250);
    replicationJob = await primary.persistentJob.findUnique({
      where: {
        organizationId_jobType_idempotencyKey: {
          organizationId,
          jobType: "NATIVE_STORAGE_REPLICATION",
          idempotencyKey: replicationJobIdempotencyKey,
        },
      },
    });
  }
  assert.ok(replicationJob, "Outbox job was not reconciled into PostgreSQL after restart");
  assert.ok(["QUEUED", "RUNNING", "RETRY_SCHEDULED", "SUCCEEDED"].includes(replicationJob.status));
  assert.equal(replicationJob.jobType, "NATIVE_STORAGE_REPLICATION");
  const readPath = objectPath;
  const deadline = Date.now() + 25_000;
  let replica: HttpResult | undefined;
  while (Date.now() < deadline) {
    try {
      replica = await request(portB, "GET", readPath, signedHeaders({
        method: "GET",
        path: readPath,
        sourceNodeId: "client",
        targetNodeId: nodeBId,
        credential: clientCredential,
        organizationId,
        applicationId,
      }));
      if (replica.statusCode === 200) break;
    } catch {
      await delay(250);
    }
    await delay(250);
  }
  assert.equal(replica?.statusCode, 200);
  assert.equal(
    createHash("sha256").update(replica!.body).digest("hex"),
    metadata.bodySha256,
  );
  await verifyTestDatabaseIdentity(primary, databaseUrl);
  const recoveredJob = await primary.persistentJob.findUniqueOrThrow({
    where: { id: replicationJob.id },
  });
  assert.equal(recoveredJob.status, "SUCCEEDED");
  assert.equal(recoveredJob.attemptCount >= 2, true);
  assert.ok(await primary.persistentJobAttempt.count({ where: { jobId: recoveredJob.id } }) >= 2);

  assert.ok(nodeA && nodeB);
  await stopNode(nodeA);
  nodeA = undefined;
  transferRelay = await startThrottledRelay(portB, 50);
  nodeA = startNode({
    nodeId: nodeAId,
    peerNodeId: nodeBId,
    peerEndpoint: `http://127.0.0.1:${transferRelay.port}/`,
    port: portA,
    directory: join(nodeRoot, "node-a"),
    organizationId,
    clientCredential,
    peerCredential: nodePeerCredential,
    requestTimeoutMs: 60_000,
    queueCredentials: workerCredentials,
  });
  await nodeA.ready;
  await waitForIdentity(portA, nodeAId, clientCredential, organizationId, applicationId);

  const activeTransferBody = randomBytes(8 * 1024 * 1024);
  const activeTransferEntryHash = createHash("sha256")
    .update(`${runId}:active-transfer`)
    .digest("hex");
  const activeTransferMetadata: ObjectMetadata = {
    version: 1,
    objectId: objectIdFor(organizationId, applicationId, activeTransferEntryHash),
    organizationId,
    applicationId,
    entryHash: activeTransferEntryHash,
    hostname: "cache.example.test",
    requestTarget: "/active-postgres-outage-transfer",
    bodySha256: createHash("sha256").update(activeTransferBody).digest("hex"),
    bodyLength: activeTransferBody.length,
    generation: 1,
    fencingToken: 1,
    expiresAt: Date.now() + 120_000,
    state: "STORED",
  };
  const activeTransferObjectPath =
    `/v1/objects/${organizationId}/${applicationId}/${activeTransferMetadata.objectId}`;
  const activeTransferMetadataEncoded =
    Buffer.from(JSON.stringify(activeTransferMetadata)).toString("base64url");
  const activeTransferUpload = request(portA, "POST", "/v1/objects", signedHeaders({
    method: "POST",
    path: "/v1/objects",
    sourceNodeId: "client",
    targetNodeId: nodeAId,
    credential: clientCredential,
    organizationId,
    applicationId,
    body: activeTransferBody,
    metadataEncoded: activeTransferMetadataEncoded,
  }), activeTransferBody).then(
    (result) => ({ result }),
    (error: unknown) => ({ error }),
  );
  const partialTransferBytes = await waitForPartialUpload(
    join(
      nodeRoot,
      "node-b",
      "objects",
      organizationId,
      applicationId,
      activeTransferMetadata.objectId,
    ),
    activeTransferBody.length,
  );
  const activeTransferJob = await primary.persistentJob.findFirst({
    where: {
      organizationId,
      jobType: "NATIVE_STORAGE_REPLICATION",
      status: "RUNNING",
      payload: { path: ["objectId"], equals: activeTransferMetadata.objectId },
    },
  });
  assert.ok(activeTransferJob, "Active transfer must hold a PostgreSQL replication lease");
  assert.equal(activeTransferJob.leaseOwner, workerCredentials.workerId);
  assert.ok(activeTransferJob.leaseToken);
  const activeTransferAttempt = await primary.persistentJobAttempt.findFirst({
    where: { jobId: activeTransferJob.id, status: "RUNNING" },
    select: { id: true, startedAt: true },
  });
  assert.ok(activeTransferAttempt);
  const staleTransferClaim: ClaimedQueueJob = {
    id: activeTransferJob.id,
    organizationId: activeTransferJob.organizationId,
    jobType: activeTransferJob.jobType,
    schemaVersion: activeTransferJob.schemaVersion,
    payload: activeTransferJob.payload,
    attemptCount: activeTransferJob.attemptCount,
    maxAttempts: activeTransferJob.maxAttempts,
    startedAt: activeTransferAttempt.startedAt,
    leaseOwner: activeTransferJob.leaseOwner,
    leaseToken: activeTransferJob.leaseToken,
    attemptId: activeTransferAttempt.id,
  };

  let transferDatabaseStopped = false;
  let destinationHiddenDuringOutage = false;
  let interruptedTemporaryFilesCleaned = false;
  try {
    await stopNativePostgres(outageAdmin.databaseUrl, outageUser);
    transferDatabaseStopped = true;
    databaseConnectionRefreshed = false;

    const transferAbortDeadline = Date.now() + 12_000;
    while (
      transferRelay.activeConnections() > 0 &&
      Date.now() < transferAbortDeadline
    ) {
      await delay(50);
    }
    assert.equal(
      transferRelay.activeConnections(),
      0,
      "The transfer must abort when PostgreSQL lease renewal fails",
    );
    const uploadOutcome = await Promise.race([
      activeTransferUpload,
      delay(5_000).then(() => null),
    ]);
    assert.ok(uploadOutcome, "The interrupted source upload did not settle");

    const sourceObject = await request(
      portA,
      "GET",
      activeTransferObjectPath,
      signedHeaders({
        method: "GET",
        path: activeTransferObjectPath,
        sourceNodeId: "client",
        targetNodeId: nodeAId,
        credential: clientCredential,
        organizationId,
        applicationId,
      }),
    );
    assert.equal(sourceObject.statusCode, 200);
    assert.equal(
      createHash("sha256").update(sourceObject.body).digest("hex"),
      activeTransferMetadata.bodySha256,
    );
    const incompleteDestination = await request(
      portB,
      "GET",
      activeTransferObjectPath,
      signedHeaders({
        method: "GET",
        path: activeTransferObjectPath,
        sourceNodeId: "client",
        targetNodeId: nodeBId,
        credential: clientCredential,
        organizationId,
        applicationId,
      }),
    );
    assert.equal(incompleteDestination.statusCode, 404);
    destinationHiddenDuringOutage = true;
    const destinationDirectory = join(
      nodeRoot,
      "node-b",
      "objects",
      organizationId,
      applicationId,
      activeTransferMetadata.objectId,
    );
    const cleanupDeadline = Date.now() + 5_000;
    let destinationFiles = await readdir(destinationDirectory).catch(() => []);
    while (
      destinationFiles.some((file) => file.endsWith(".tmp")) &&
      Date.now() < cleanupDeadline
    ) {
      await delay(50);
      destinationFiles = await readdir(destinationDirectory).catch(() => []);
    }
    assert.equal(
      destinationFiles.some((file) => file.endsWith(".tmp")),
      false,
      "Interrupted destination temporary files must be cleaned",
    );
    interruptedTemporaryFilesCleaned = true;

    await stopNode(nodeA);
    nodeA = undefined;
    transferDatabaseStopped = false;
    await restoreNativePostgres(outageAdmin.databaseUrl, outageUser);
    await waitForNativePostgres(databaseUrl);
    await refreshDatabaseConnection();
  } finally {
    if (transferDatabaseStopped) {
      transferDatabaseStopped = false;
      await restoreNativePostgres(outageAdmin.databaseUrl, outageUser).catch(() => undefined);
    }
    if (!databaseConnectionRefreshed) await refreshDatabaseConnection();
  }

  let recoveredTransferLeaseCount = 0;
  const transferLeaseDeadline = Date.now() + 15_000;
  while (recoveredTransferLeaseCount === 0 && Date.now() < transferLeaseDeadline) {
    recoveredTransferLeaseCount = await recoverExpiredPersistentJobs(
      primary,
      scopedCredentials,
      10,
      {
        ...queueTypeFilter,
        payloadContains: { objectId: activeTransferMetadata.objectId },
      },
    );
    if (recoveredTransferLeaseCount === 0) await delay(100);
  }
  assert.equal(recoveredTransferLeaseCount, 1);
  assert.equal(
    await completePersistentJob(
      primary,
      workerCredentials,
      staleTransferClaim,
      { staleActiveTransfer: true },
    ),
    false,
  );

  nodeA = startNode({
    nodeId: nodeAId,
    peerNodeId: nodeBId,
    peerEndpoint: `http://127.0.0.1:${transferRelay.port}/`,
    port: portA,
    directory: join(nodeRoot, "node-a"),
    organizationId,
    clientCredential,
    peerCredential: nodePeerCredential,
    requestTimeoutMs: 60_000,
    queueCredentials: workerCredentials,
  });
  await nodeA.ready;
  await waitForIdentity(portA, nodeAId, clientCredential, organizationId, applicationId);
  const recoveredTransferDeadline = Date.now() + 30_000;
  let recoveredReplica: HttpResult | undefined;
  while (Date.now() < recoveredTransferDeadline) {
    try {
      recoveredReplica = await request(
        portB,
        "GET",
        activeTransferObjectPath,
        signedHeaders({
          method: "GET",
          path: activeTransferObjectPath,
          sourceNodeId: "client",
          targetNodeId: nodeBId,
          credential: clientCredential,
          organizationId,
          applicationId,
        }),
      );
      if (recoveredReplica.statusCode === 200) break;
    } catch {
      await delay(100);
    }
    await delay(100);
  }
  assert.equal(recoveredReplica?.statusCode, 200);
  assert.equal(
    createHash("sha256").update(recoveredReplica!.body).digest("hex"),
    activeTransferMetadata.bodySha256,
  );
  const recoveredTransferJob = await primary.persistentJob.findFirstOrThrow({
    where: {
      organizationId,
      jobType: "NATIVE_STORAGE_REPLICATION",
      payload: { path: ["objectId"], equals: activeTransferMetadata.objectId },
    },
  });
  assert.equal(recoveredTransferJob.status, "SUCCEEDED");
  assert.ok(recoveredTransferJob.attemptCount >= 2);
  assert.equal(
    await primary.persistentJob.count({
      where: {
        organizationId,
        jobType: "NATIVE_STORAGE_REPLICATION",
        idempotencyKey: recoveredTransferJob.idempotencyKey,
      },
    }),
    1,
  );
  const transferAttempts = await primary.persistentJobAttempt.findMany({
    where: { jobId: recoveredTransferJob.id },
    select: { status: true },
  });
  assert.ok(transferAttempts.some((attempt) => attempt.status === "LEASE_EXPIRED"));
  assert.ok(transferAttempts.some((attempt) => attempt.status === "SUCCEEDED"));
  await verifyTestDatabaseIdentity(primary, databaseUrl);
  process.stdout.write(`${JSON.stringify({
    kind: "M29_ACTIVE_TRANSFER_DATABASE_OUTAGE",
    objectBytes: activeTransferBody.length,
    partialBytesBeforeOutage: partialTransferBytes,
    destinationHiddenDuringOutage,
    interruptedTemporaryFilesCleaned,
    transferLeaseRecovered: recoveredTransferLeaseCount === 1,
    staleWorkerRejected: true,
    finalSha256Verified: true,
    attemptCount: recoveredTransferJob.attemptCount,
  })}\n`);
});
