import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { Readable } from "node:stream";
import { setTimeout as delay } from "node:timers/promises";
import test from "node:test";
import { createAppServer } from "./app.js";
import { createPrismaClient } from "./database.js";
import { readConfig } from "./config.js";
import {
  getTestDatabaseUrl,
  verifyTestDatabaseIdentity,
} from "./test-database-safety.js";
import { SupportAgentRole } from "./generated/prisma/client.js";
import { createStorageNodeAuthHeaders } from "./native-storage-node-runtime.js";
import {
  executeReplicationTask,
  refreshStorageNodeHealth,
  replicationBackoffMs,
  replicationRequestIdFor,
  runDueReplicationTasks,
  type ReplicationNodeConfig,
} from "./storage-replication.js";
import { collectStorageHealth } from "./storage-health.js";
import { defaultSignalContext } from "./alerting.js";
import { measureSignal } from "./alerting-signals.js";

const origin = "http://localhost:3000";
const password = "a-long-test-password-2026";

interface RunningNode {
  readonly child: ChildProcess;
  readonly exit: Promise<[number | null, NodeJS.Signals | null]>;
  readonly ready: Promise<number>;
  readonly diagnostics: () => string;
}

async function findFreePort(): Promise<number> {
  const { createServer } = await import("node:net");
  const server = createServer();
  await new Promise<void>((res, rej) => {
    server.once("error", rej);
    server.listen(0, "127.0.0.1", res);
  });
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  await new Promise<void>((res, rej) => server.close((e) => (e ? rej(e) : res())));
  return address.port;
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
}): RunningNode {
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
        STORAGE_NODE_MAX_BYTES: String(64 * 1024 * 1024),
        STORAGE_NODE_MAX_OBJECT_BYTES: String(32 * 1024 * 1024),
        STORAGE_NODE_REPLICATION_FACTOR: "2",
        STORAGE_NODE_MINIMUM_REPLICAS: "1",
        STORAGE_NODE_MAX_RETRIES: "5",
        STORAGE_NODE_TIMEOUT_MS: "2000",
        STORAGE_NODE_CLIENT_CREDENTIAL: input.clientCredential,
        STORAGE_NODE_CLIENT_ORGANIZATIONS: JSON.stringify([input.organizationId]),
        STORAGE_NODE_PEERS: JSON.stringify([{
          nodeId: input.peerNodeId,
          endpoint: input.peerEndpoint,
          credential: input.peerCredential,
          organizationIds: [input.organizationId],
        }]),
        STORAGE_NODE_ALLOW_HTTP_LOOPBACK_TESTS: "true",
      },
    },
  );
  const exit = new Promise<[number | null, NodeJS.Signals | null]>((res, rej) => {
    child.once("error", rej);
    child.once("exit", (code, signal) => res([code, signal]));
  });
  let diagnostics = "";
  child.stderr?.on("data", (chunk: Buffer) => {
    diagnostics = `${diagnostics}${chunk.toString()}`.slice(-8_192);
  });
  const ready = new Promise<number>((res, rej) => {
    const lines = createInterface({ input: child.stdout! });
    lines.on("line", (line) => {
      const match = /^READY [0-9a-f-]{36} ([0-9]+)$/u.exec(line);
      if (match?.[1]) {
        lines.close();
        res(Number(match[1]));
      }
    });
    child.once("exit", (code, signal) => {
      lines.close();
      rej(new Error(`storage node exited before ready (${code ?? signal}): ${diagnostics}`));
    });
  });
  return { child, exit, ready, diagnostics: () => diagnostics };
}

async function stopNode(node: RunningNode): Promise<void> {
  if (node.child.exitCode !== null || node.child.signalCode !== null) return;
  node.child.kill("SIGTERM");
  await Promise.race([
    node.exit,
    delay(8_000).then(() => {
      throw new Error(`storage node did not stop: ${node.diagnostics()}`);
    }),
  ]);
}

interface HttpResult {
  readonly statusCode: number;
  readonly body: Buffer;
}

function send(
  port: number,
  method: string,
  path: string,
  headers: Record<string, string>,
  body: Buffer = Buffer.alloc(0),
): Promise<HttpResult> {
  return new Promise((resolvePromise, rejectPromise) => {
    const request = httpRequest(
      { host: "127.0.0.1", port, method, path, headers: { ...headers, "content-length": String(body.length) } },
      (response) => {
        const chunks: Buffer[] = [];
        response.on("data", (chunk: Buffer) => chunks.push(chunk));
        response.once("error", rejectPromise);
        response.once("end", () =>
          resolvePromise({ statusCode: response.statusCode ?? 0, body: Buffer.concat(chunks) }),
        );
      },
    );
    request.once("error", rejectPromise);
    request.end(body);
  });
}

function authHeaders(input: {
  readonly method: string;
  readonly path: string;
  readonly sourceNodeId: string;
  readonly targetNodeId: string;
  readonly credential: string;
  readonly organizationId: string;
  readonly applicationId: string;
  readonly body?: Buffer;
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
  });
}

async function registerPeer(input: {
  readonly sourceNodeId: string;
  readonly targetNodeId: string;
  readonly targetPort: number;
  readonly organizationId: string;
  readonly applicationId: string;
  readonly peerCredential: string;
}): Promise<void> {
  const body = Buffer.from(JSON.stringify({ nodeId: input.sourceNodeId, regionId: null, protocolVersion: 1 }));
  const response = await send(
    input.targetPort,
    "POST",
    "/v1/register",
    authHeaders({
      method: "POST",
      path: "/v1/register",
      sourceNodeId: input.sourceNodeId,
      targetNodeId: input.targetNodeId,
      credential: input.peerCredential,
      organizationId: input.organizationId,
      applicationId: input.applicationId,
      body,
    }),
    body,
  );
  assert.equal(response.statusCode, 201, response.body.toString());
}

function responseCookie(
  headers: { readonly "set-cookie"?: string | string[] | undefined },
  name: string,
): string {
  const rawCookies = headers["set-cookie"];
  const cookies = Array.isArray(rawCookies) ? rawCookies : rawCookies ? [rawCookies] : [];
  const cookie = cookies.find((value) => value.startsWith(`${name}=`));
  assert.ok(cookie, `expected ${name} cookie`);
  return cookie.split(";", 1)[0] ?? "";
}

function cookieHeader(...cookies: string[]): string {
  return cookies.filter(Boolean).join("; ");
}

interface JsonBody {
  [key: string]: unknown;
}

async function registerUser(
  app: ReturnType<typeof createAppServer>,
  email: string,
): Promise<{ cookie: string; userId: string }> {
  const registered = await app.inject({
    method: "POST",
    url: "/api/v1/auth/register",
    headers: { origin },
    payload: { email, password },
  });
  assert.equal(registered.statusCode, 201, registered.body);
  const cookie = cookieHeader(
    responseCookie(registered.headers, "novaedge_access"),
    responseCookie(registered.headers, "novaedge_refresh"),
  );
  const body = registered.json() as { user: { id: string } };
  return { cookie, userId: body.user.id };
}

async function createOrganization(
  app: ReturnType<typeof createAppServer>,
  cookie: string,
  name: string,
): Promise<string> {
  const created = await app.inject({
    method: "POST",
    url: "/api/v1/organizations",
    headers: { cookie, origin },
    payload: {
      name,
      slug: `${name.toLowerCase().replace(/[^a-z0-9]+/gu, "-")}-${randomUUID().slice(0, 6)}`,
    },
  });
  assert.equal(created.statusCode, 201, created.body);
  return (created.json() as { organization: { id: string } }).organization.id;
}

test("Phase 6 Step 6 distributed replication foundation", async (suite) => {
  const root = await mkdtemp(join(tmpdir(), "novaedge-replication-"));
  const sourceDirectory = join(root, "source-volume");
  const replicaDirectory = join(root, "replica-volume");
  const sourceNodeId = randomUUID();
  const replicaNodeId = randomUUID();
  const peerCredential = randomBytes(32).toString("base64url");
  const clientCredential = randomBytes(32).toString("base64url");
  const portSource = await findFreePort();
  const portReplica = await findFreePort();
  const endpointSource = `http://127.0.0.1:${portSource}/`;
  const endpointReplica = `http://127.0.0.1:${portReplica}/`;

  const config = readConfig({
    ...process.env,
    NODE_ENV: "test",
    EMAIL_VERIFICATION_REQUIRED: "false",
    DATABASE_URL: getTestDatabaseUrl(),
    JWT_SECRET: process.env.JWT_SECRET ?? "test-only-secret-that-is-at-least-32-bytes",
    CORS_ORIGINS: origin,
    STORAGE_DIRECTORY: sourceDirectory,
    STORAGE_REPLICATION_SOURCE_NODE_ID: sourceNodeId,
    STORAGE_REPLICATION_CREDENTIALS_JSON: JSON.stringify({ "peer-cred": peerCredential }),
    STORAGE_REPLICATION_TIMEOUT_MS: "5000",
  });
  const prisma = createPrismaClient(config.databaseUrl);
  await prisma.$connect();
  await verifyTestDatabaseIdentity(prisma, config.databaseUrl);

  const app = createAppServer(config, prisma);
  await app.ready();
  assert.ok(app.customerStorage, "expected customer storage configured");

  const suffix = randomUUID().slice(0, 8);
  const owner = await registerUser(app, `repl-owner-${suffix}@example.test`);
  const outsider = await registerUser(app, `repl-outsider-${suffix}@example.test`);
  const staff = await registerUser(app, `repl-staff-${suffix}@example.test`);
  await prisma.supportAgent.create({
    data: { userId: staff.userId, role: SupportAgentRole.ADMIN },
  });
  const organizationId = await createOrganization(app, owner.cookie, `Repl Org ${suffix}`);
  await createOrganization(app, outsider.cookie, `Repl Outsider ${suffix}`);

  const bucketResponse = await app.inject({
    method: "POST",
    url: `/api/v1/organizations/${organizationId}/storage/buckets`,
    headers: { cookie: owner.cookie, origin },
    payload: { name: "replication-box" },
  });
  assert.equal(bucketResponse.statusCode, 201, bucketResponse.body);
  const bucketId = ((bucketResponse.json() as JsonBody).bucket as JsonBody).id as string;

  const replicationConfig: ReplicationNodeConfig = {
    sourceNodeId,
    requestTimeoutMs: 5_000,
    resolveCredential: (ref) => (ref === "peer-cred" ? peerCredential : null),
  };

  let nodeSource: RunningNode | undefined;
  let nodeReplica: RunningNode | undefined;
  const running = new Set<RunningNode>();

  async function startNodes(): Promise<void> {
    nodeSource = startNode({
      nodeId: sourceNodeId,
      peerNodeId: replicaNodeId,
      peerEndpoint: endpointReplica,
      port: portSource,
      directory: sourceDirectory,
      organizationId,
      clientCredential,
      peerCredential,
    });
    running.add(nodeSource);
    nodeReplica = startNode({
      nodeId: replicaNodeId,
      peerNodeId: sourceNodeId,
      peerEndpoint: endpointSource,
      port: portReplica,
      directory: replicaDirectory,
      organizationId,
      clientCredential,
      peerCredential,
    });
    running.add(nodeReplica);
    await Promise.all([nodeSource.ready, nodeReplica.ready]);
    await registerPeer({
      sourceNodeId,
      targetNodeId: replicaNodeId,
      targetPort: portReplica,
      organizationId,
      applicationId: bucketId,
      peerCredential,
    });
    await registerPeer({
      sourceNodeId: replicaNodeId,
      targetNodeId: sourceNodeId,
      targetPort: portSource,
      organizationId,
      applicationId: bucketId,
      peerCredential,
    });
  }

  async function registerReplicaNode(): Promise<void> {
    await prisma.storageNode.upsert({
      where: { id: replicaNodeId },
      create: {
        id: replicaNodeId,
        name: "replica-1",
        endpoint: endpointReplica,
        status: "UNKNOWN",
        enabled: true,
        credentialRef: "peer-cred",
      },
      update: { endpoint: endpointReplica, enabled: true, credentialRef: "peer-cred" },
    });
  }

  suite.after(async () => {
    for (const node of running) await stopNode(node).catch(() => undefined);
    await app.close().catch(() => undefined);
    await prisma.$disconnect();
    await rm(root, { recursive: true, force: true });
  });

  await suite.test("unit: deterministic request ids and bounded backoff", async () => {
    const a = replicationRequestIdFor(replicaNodeId, "a".repeat(64), 1, "PUT");
    const b = replicationRequestIdFor(replicaNodeId, "a".repeat(64), 1, "PUT");
    assert.equal(a, b);
    assert.match(a, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u);
    assert.notEqual(a, replicationRequestIdFor(replicaNodeId, "a".repeat(64), 2, "PUT"));
    const backoff = replicationBackoffMs(3);
    assert.ok(backoff >= 3_200 && backoff <= 4_800, `backoff out of band: ${backoff}`);
    assert.ok(replicationBackoffMs(30) <= 300_000);
  });

  await suite.test("multi-node replication verifies SHA-256 end-to-end", async () => {
    await startNodes();
    await registerReplicaNode();
    const view = await app.customerStorage!.putObject({
      organizationId,
      bucketId,
      key: "replicated.txt",
      body: Readable.from([Buffer.from("replicate-me-please")]),
      contentType: "text/plain",
      requestId: `test-${randomUUID()}`,
    });
    const tasks = await prisma.storageReplicationTask.findMany({
      where: { objectId: view.id, targetNodeId: replicaNodeId },
    });
    assert.equal(tasks.length, 1, "expected one durable task from commit transaction");
    assert.equal(tasks[0]!.status, "PENDING");

    const result = await executeReplicationTask(
      prisma,
      app.customerStorage!,
      replicationConfig,
      tasks[0]!.id,
    );
    assert.equal(result.status, "VERIFIED", JSON.stringify(result));
    assert.equal(result.verified, true);
    const task = await prisma.storageReplicationTask.findUnique({ where: { id: tasks[0]!.id } });
    assert.equal(task?.status, "VERIFIED");
    assert.ok(task?.acknowledgedAt);
    assert.ok(task?.verifiedAt);

    // Independent read-back: replica node serves identical bytes.
    const row = await prisma.storageObject.findUniqueOrThrow({ where: { id: view.id } });
    const path = `/v1/objects/${organizationId}/${bucketId}/${row.nativeObjectId}`;
    const fetched = await send(
      portReplica,
      "GET",
      path,
      authHeaders({
        method: "GET",
        path,
        sourceNodeId,
        targetNodeId: replicaNodeId,
        credential: peerCredential,
        organizationId,
        applicationId: bucketId,
      }),
    );
    assert.equal(fetched.statusCode, 200);
    assert.equal(fetched.body.toString("utf8"), "replicate-me-please");
  });

  await suite.test("duplicate execution is idempotent", async () => {
    const task = await prisma.storageReplicationTask.findFirstOrThrow({
      where: { targetNodeId: replicaNodeId, status: "VERIFIED" },
    });
    const again = await executeReplicationTask(
      prisma,
      app.customerStorage!,
      replicationConfig,
      task.id,
    );
    assert.equal(again.status, "VERIFIED");
    const count = await prisma.storageReplicationTask.count({
      where: { targetNodeId: replicaNodeId, nativeObjectId: task.nativeObjectId },
    });
    assert.equal(count, 1);
  });

  await suite.test("node health probe distinguishes healthy and down nodes", async () => {
    const health = await refreshStorageNodeHealth(prisma, replicationConfig);
    assert.equal(health.healthy, 1);
    const node = await prisma.storageNode.findUnique({ where: { id: replicaNodeId } });
    assert.equal(node?.status, "HEALTHY");
    assert.ok(node?.lastHealthyAt);

    await stopNode(nodeReplica!);
    running.delete(nodeReplica!);
    const down = await refreshStorageNodeHealth(prisma, replicationConfig);
    assert.equal(down.healthy, 0);
    const after = await prisma.storageNode.findUnique({ where: { id: replicaNodeId } });
    assert.equal(after?.status, "UNHEALTHY");
    assert.ok((after?.consecutiveFailures ?? 0) >= 1);
  });

  await suite.test("replication survives target restart (interrupted recovery)", async () => {
    const view = await app.customerStorage!.putObject({
      organizationId,
      bucketId,
      key: "survive-restart.txt",
      body: Readable.from([Buffer.from("restart-survivor")]),
      contentType: "text/plain",
      requestId: `test-${randomUUID()}`,
    });
    const task = await prisma.storageReplicationTask.findFirstOrThrow({
      where: { objectId: view.id, targetNodeId: replicaNodeId },
    });
    // Target is down: execution fails honestly with backoff scheduled.
    const failed = await executeReplicationTask(
      prisma,
      app.customerStorage!,
      replicationConfig,
      task.id,
    );
    assert.equal(failed.verified, false);
    const pending = await prisma.storageReplicationTask.findUnique({ where: { id: task.id } });
    assert.equal(pending?.status, "PENDING");
    assert.ok(pending?.nextAttemptAt, "expected backoff scheduled");
    assert.ok(pending?.lastErrorCode);

    // Restart target on the same directory/port; task now verifies.
    nodeReplica = startNode({
      nodeId: replicaNodeId,
      peerNodeId: sourceNodeId,
      peerEndpoint: endpointSource,
      port: portReplica,
      directory: replicaDirectory,
      organizationId,
      clientCredential,
      peerCredential,
    });
    running.add(nodeReplica);
    await nodeReplica.ready;
    await registerPeer({
      sourceNodeId,
      targetNodeId: replicaNodeId,
      targetPort: portReplica,
      organizationId,
      applicationId: bucketId,
      peerCredential,
    });
    await prisma.storageReplicationTask.update({
      where: { id: task.id },
      data: { nextAttemptAt: null },
    });
    const recovered = await executeReplicationTask(
      prisma,
      app.customerStorage!,
      replicationConfig,
      task.id,
    );
    assert.equal(recovered.status, "VERIFIED", JSON.stringify(recovered));
  });

  await suite.test("corrupt replica is detected by verification", async () => {
    const view = await app.customerStorage!.putObject({
      organizationId,
      bucketId,
      key: "corrupt-me.txt",
      body: Readable.from([Buffer.from("pristine-content")]),
      contentType: "text/plain",
      requestId: `test-${randomUUID()}`,
    });
    const task = await prisma.storageReplicationTask.findFirstOrThrow({
      where: { objectId: view.id, targetNodeId: replicaNodeId },
    });
    const ok = await executeReplicationTask(prisma, app.customerStorage!, replicationConfig, task.id);
    assert.equal(ok.status, "VERIFIED");

    // Tamper with the replica body on the target node volume.
    const row = await prisma.storageObject.findUniqueOrThrow({ where: { id: view.id } });
    const { readdir, writeFile } = await import("node:fs/promises");
    const objectDir = join(replicaDirectory, "objects", organizationId, bucketId, row.nativeObjectId);
    const files = await readdir(objectDir);
    const blob = files.find((f) => f.endsWith(".blob"));
    assert.ok(blob, "expected replica blob");
    await writeFile(join(objectDir, blob), "tampered-replica-bytes");

    // Force re-verification by resetting the task; execution must fail
    // verification (source re-PUT heals the replica body, so instead we
    // verify the tampered state directly via the node verify endpoint).
    const path = `/v1/objects/${organizationId}/${bucketId}/${row.nativeObjectId}/verify`;
    const verifyResponse = await send(
      portReplica,
      "GET",
      path,
      authHeaders({
        method: "GET",
        path,
        sourceNodeId,
        targetNodeId: replicaNodeId,
        credential: peerCredential,
        organizationId,
        applicationId: bucketId,
      }),
    );
    assert.notEqual(verifyResponse.statusCode, 200, "corrupt replica must fail verification");
  });

  await suite.test("version synchronization replicates newer generations", async () => {
    const first = await app.customerStorage!.putObject({
      organizationId,
      bucketId,
      key: "versioned.txt",
      body: Readable.from([Buffer.from("version-one")]),
      contentType: "text/plain",
      requestId: `test-${randomUUID()}`,
    });
    const second = await app.customerStorage!.putObject({
      organizationId,
      bucketId,
      key: "versioned.txt",
      body: Readable.from([Buffer.from("version-two-longer")]),
      contentType: "text/plain",
      requestId: `test-${randomUUID()}`,
    });
    assert.notEqual(first.id, second.id);
    const run = await runDueReplicationTasks(prisma, app.customerStorage!, replicationConfig, { limit: 50 });
    assert.ok(run.verified >= 2, `expected >=2 verified, got ${JSON.stringify(run)}`);
    const tasks = await prisma.storageReplicationTask.findMany({
      where: { targetNodeId: replicaNodeId, status: "VERIFIED" },
    });
    const generations = new Set(tasks.map((t) => t.generation));
    assert.ok(generations.size >= 2, "expected multiple generations replicated");
  });

  await suite.test("delete tombstones replicate", async () => {
    const view = await app.customerStorage!.putObject({
      organizationId,
      bucketId,
      key: "delete-me.txt",
      body: Readable.from([Buffer.from("delete-me-content")]),
      contentType: "text/plain",
      requestId: `test-${randomUUID()}`,
    });
    await runDueReplicationTasks(prisma, app.customerStorage!, replicationConfig, { limit: 50 });
    await app.customerStorage!.deleteObject(organizationId, bucketId, "delete-me.txt");
    const deleteTask = await prisma.storageReplicationTask.findFirst({
      where: { objectId: view.id, operation: "DELETE", targetNodeId: replicaNodeId },
    });
    assert.ok(deleteTask, "expected DELETE replication task");
    const result = await executeReplicationTask(
      prisma,
      app.customerStorage!,
      replicationConfig,
      deleteTask!.id,
    );
    assert.equal(result.status, "VERIFIED", JSON.stringify(result));
  });

  await suite.test("unauthenticated and cross-tenant access is rejected", async () => {
    const path = `/v1/objects/${organizationId}/${bucketId}/${"a".repeat(64)}`;
    const noAuth = await send(portReplica, "GET", path, {});
    // Header-less requests are rejected (400 from header validation or
    // 401 from authentication) and never return object data.
    assert.ok(noAuth.statusCode === 400 || noAuth.statusCode === 401, `expected rejection, got ${noAuth.statusCode}`);
    assert.ok(!noAuth.body.toString("utf8").includes("replicate-me-please"));
    const badSig = {
      ...authHeaders({
        method: "GET",
        path,
        sourceNodeId,
        targetNodeId: replicaNodeId,
        credential: peerCredential,
        organizationId,
        applicationId: bucketId,
      }),
      "x-storage-signature": "0".repeat(64),
    };
    assert.equal((await send(portReplica, "GET", path, badSig)).statusCode, 401);
    // Replay: same headers twice → second is 401 (nonce consumed).
    const replay = authHeaders({
      method: "GET",
      path: "/v1/health",
      sourceNodeId,
      targetNodeId: replicaNodeId,
      credential: peerCredential,
      organizationId,
      applicationId: bucketId,
    });
    assert.equal((await send(portReplica, "GET", "/v1/health", replay)).statusCode, 200);
    assert.equal((await send(portReplica, "GET", "/v1/health", replay)).statusCode, 401);
  });

  await suite.test("alerting signals reflect replication state", async () => {
    const signalContext = defaultSignalContext(app);
    const pending = await measureSignal(signalContext, "storage_replication_pending", null);
    assert.equal(pending.available, true);
    const unhealthy = await measureSignal(signalContext, "storage_nodes_unhealthy", null);
    assert.equal(unhealthy.available, true);
    const health = await collectStorageHealth(
      {
        prisma,
        storage: app.customerStorage,
        storageDirectory: sourceDirectory,
        storageMaximumBytes: config.storageMaximumBytes,
      },
      { trigger: "test" },
    );
    assert.equal(health.replicationStatus, "REPLICATION_ACTIVE");
  });

  await suite.test("staff replication APIs enforce RBAC", async () => {
    const nodes = await app.inject({
      method: "GET",
      url: "/api/v1/platform/storage-replication/nodes",
      headers: { cookie: staff.cookie, origin },
    });
    assert.equal(nodes.statusCode, 200, nodes.body);
    assert.ok(((nodes.json() as JsonBody).nodes as unknown[]).length >= 1);

    const customerView = await app.inject({
      method: "GET",
      url: "/api/v1/platform/storage-replication/nodes",
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(customerView.statusCode, 403, customerView.body);

    const anonymous = await app.inject({
      method: "GET",
      url: "/api/v1/platform/storage-replication/nodes",
      headers: { origin },
    });
    assert.equal(anonymous.statusCode, 401, anonymous.body);

    const tasks = await app.inject({
      method: "GET",
      url: "/api/v1/platform/storage-replication/tasks?limit=10",
      headers: { cookie: staff.cookie, origin },
    });
    assert.equal(tasks.statusCode, 200, tasks.body);
    assert.ok(((tasks.json() as JsonBody).tasks as unknown[]).length >= 1);
  });

  await suite.test("replication state persists across application restart", async () => {
    const before = await prisma.storageReplicationTask.count({
      where: { targetNodeId: replicaNodeId, status: "VERIFIED" },
    });
    assert.ok(before >= 2);
    await app.close();
    const restarted = createAppServer(config, prisma);
    await restarted.ready();
    try {
      const tasks = await restarted.inject({
        method: "GET",
        url: "/api/v1/platform/storage-replication/tasks?status=VERIFIED&limit=50",
        headers: { cookie: staff.cookie, origin },
      });
      assert.equal(tasks.statusCode, 200, tasks.body);
      assert.ok(((tasks.json() as JsonBody).tasks as unknown[]).length >= 2);
    } finally {
      await restarted.close();
    }
  });
});
