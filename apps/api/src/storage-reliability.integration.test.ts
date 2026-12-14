import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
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
import { objectIdFor } from "./native-object-store.js";
import {
  executeReplicationTask,
  refreshStorageNodeHealth,
  runDueReplicationTasks,
  type ReplicationNodeConfig,
} from "./storage-replication.js";
import {
  auditNodeReplicas,
  cancelRecoveryTask,
  choosePlacementNode,
  eligibleReplicas,
  enqueueRecoveryTask,
  executeRecoveryTask,
  fetchVerifiedReplicaBody,
  refreshNodeCapacity,
  planRebalance,
  runDueRecoveryTasks,
  sweepReplicaOrphans,
  verifyAllReplicas,
  verifyReplicaAgainst,
} from "./storage-reliability.js";
import { defaultSignalContext } from "./alerting.js";
import { measureSignal } from "./alerting-signals.js";

/**
 * Phase 6 Step 7 — distributed storage reliability, failover & recovery.
 * Real two-node failure tests on disposable PostgreSQL. No fabricated
 * telemetry: nodes are real spawned processes, failures are real
 * process kills / volume tampering, and every assertion checks actual
 * object bytes and SHA-256 hashes.
 */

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

async function readAll(body: Readable): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of body) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks);
}

test("Phase 6 Step 7 distributed storage reliability, failover & recovery", async (suite) => {
  const root = await mkdtemp(join(tmpdir(), "novaedge-reliability-"));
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
  const owner = await registerUser(app, `rel-owner-${suffix}@example.test`);
  const staff = await registerUser(app, `rel-staff-${suffix}@example.test`);
  await prisma.supportAgent.create({
    data: { userId: staff.userId, role: SupportAgentRole.ADMIN },
  });
  const organizationId = await createOrganization(app, owner.cookie, `Rel Org ${suffix}`);

  const bucketResponse = await app.inject({
    method: "POST",
    url: `/api/v1/organizations/${organizationId}/storage/buckets`,
    headers: { cookie: owner.cookie, origin },
    payload: { name: "reliability-box" },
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

  async function putAndReplicate(key: string, content: string): Promise<string> {
    const view = await app.customerStorage!.putObject({
      organizationId,
      bucketId,
      key,
      body: Readable.from([Buffer.from(content)]),
      contentType: "text/plain",
      requestId: `test-${randomUUID()}`,
    });
    const task = await prisma.storageReplicationTask.findFirstOrThrow({
      where: { objectId: view.id, targetNodeId: replicaNodeId },
    });
    const result = await executeReplicationTask(prisma, app.customerStorage!, replicationConfig, task.id);
    assert.equal(result.status, "VERIFIED", JSON.stringify(result));
    return view.id;
  }

  async function authoritativeFor(objectId: string) {
    const row = await prisma.storageObject.findUniqueOrThrow({ where: { id: objectId } });
    return {
      organizationId: row.organizationId,
      bucketId: row.bucketId,
      objectId: row.id,
      nativeObjectId: row.nativeObjectId,
      generation: row.generation,
      fencingToken: row.fencingToken,
      bodySha256: row.sha256,
      bodyLength: row.sizeBytes,
    };
  }

  suite.after(async () => {
    for (const node of running) await stopNode(node).catch(() => undefined);
    await app.close().catch(() => undefined);
    await prisma.$disconnect();
    await rm(root, { recursive: true, force: true });
  });

  await suite.test("unit: placement prefers lowest measured utilization", async () => {
    const decision = choosePlacementNode([
      { id: randomUUID(), status: "HEALTHY", enabled: true, capacityBytes: 1000n, usedBytes: 900n },
      { id: randomUUID(), status: "HEALTHY", enabled: true, capacityBytes: 1000n, usedBytes: 100n },
      { id: randomUUID(), status: "UNHEALTHY", enabled: true, capacityBytes: 1000n, usedBytes: 0n },
      { id: randomUUID(), status: "HEALTHY", enabled: false, capacityBytes: 1000n, usedBytes: 0n },
    ]);
    assert.ok(decision);
    assert.equal(decision.reason, "lowest_measured_utilization");
    assert.ok((decision.utilizationPercent ?? 100) < 50);
    assert.equal(choosePlacementNode([]), null);
  });

  await suite.test("node failure threshold, health history and recovery detection", async () => {
    await startNodes();
    await registerReplicaNode();
    await putAndReplicate("health-history.txt", "health-history-content");

    const healthy = await refreshStorageNodeHealth(prisma, replicationConfig);
    assert.equal(healthy.healthy, 1);

    // Replica node down: repeated probes accumulate failures; the
    // confirmed-down signal only counts nodes at/over threshold (3).
    await stopNode(nodeReplica!);
    running.delete(nodeReplica!);
    for (let i = 0; i < 3; i += 1) {
      await refreshStorageNodeHealth(prisma, replicationConfig);
    }
    const down = await prisma.storageNode.findUnique({ where: { id: replicaNodeId } });
    assert.equal(down?.status, "UNHEALTHY");
    assert.ok((down?.consecutiveFailures ?? 0) >= 3, `expected >=3 failures, got ${down?.consecutiveFailures}`);

    const signalContext = defaultSignalContext(app);
    const downSignal = await measureSignal(signalContext, "storage_nodes_down", null);
    assert.equal(downSignal.available, true);
    assert.ok((downSignal.value as number) >= 1);

    // Health history records the HEALTHY -> UNHEALTHY transition.
    const events = await prisma.storageNodeHealthEvent.findMany({
      where: { nodeId: replicaNodeId },
      orderBy: { createdAt: "asc" },
    });
    assert.ok(events.some((e) => e.previousStatus === "HEALTHY" && e.newStatus === "UNHEALTHY"));

    // Restart replica: recovery transition recorded, failures reset.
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
    const recovered = await refreshStorageNodeHealth(prisma, replicationConfig);
    assert.equal(recovered.healthy, 1);
    const after = await prisma.storageNode.findUnique({ where: { id: replicaNodeId } });
    assert.equal(after?.status, "HEALTHY");
    assert.equal(after?.consecutiveFailures, 0);
    const recoveryEvents = await prisma.storageNodeHealthEvent.findMany({
      where: { nodeId: replicaNodeId, newStatus: "HEALTHY" },
    });
    assert.ok(recoveryEvents.length >= 1, "expected recovery transition event");
  });

  await suite.test("failover read serves verified replica when primary body is missing", async () => {
    const objectId = await putAndReplicate("failover-read.txt", "failover-content-123");
    const authoritative = await authoritativeFor(objectId);

    // Eligibility: exactly the verified replica, live-verified.
    const eligible = await eligibleReplicas(prisma, replicationConfig, authoritative);
    assert.equal(eligible.length, 1);
    assert.equal(eligible[0]!.nodeId, replicaNodeId);

    // Remove the primary body from the embedded source store.
    const objectDir = join(sourceDirectory, "objects", organizationId, bucketId, authoritative.nativeObjectId);
    const files = await readdir(objectDir);
    const blob = files.find((f) => f.endsWith(".blob"));
    assert.ok(blob, "expected primary blob");
    await rm(join(objectDir, blob));

    // Customer read path must fail over to the verified replica and
    // return byte-identical content.
    const { body } = await app.customerStorage!.getObject(organizationId, bucketId, "failover-read.txt");
    const bytes = await readAll(body);
    assert.equal(bytes.toString("utf8"), "failover-content-123");
    assert.equal(createHash("sha256").update(bytes).digest("hex"), authoritative.bodySha256);

    // HEAD also succeeds via failover.
    const head = await app.customerStorage!.headObject(organizationId, bucketId, "failover-read.txt");
    assert.equal(head.id, objectId);

    // L7-03 primary repair: the failover read restored the local body,
    // so the primary store verifies locally again without the replica.
    const repaired = await app.customerStorage!.store.verify(
      organizationId,
      bucketId,
      authoritative.nativeObjectId,
    );
    assert.equal(repaired.bodySha256, authoritative.bodySha256);
    assert.equal(repaired.generation, authoritative.generation);
  });

  await suite.test("per-node backoff policy overrides global defaults (L6-06)", async () => {
    // Node policy: dead-letter after a single attempt.
    await prisma.storageNode.update({
      where: { id: replicaNodeId },
      data: { maxAttempts: 1, backoffBaseMs: 60_000, backoffMaxMs: 120_000 },
    });
    try {
      const view = await app.customerStorage!.putObject({
        organizationId,
        bucketId,
        key: "policy.txt",
        body: Readable.from([Buffer.from("policy-content")]),
        contentType: "text/plain",
        requestId: `test-${randomUUID()}`,
      });
      const task = await prisma.storageReplicationTask.findFirstOrThrow({
        where: { objectId: view.id, targetNodeId: replicaNodeId },
      });
      // Stop the replica so execution fails; with maxAttempts=1 the
      // task must dead-letter immediately (not after 5 attempts).
      await stopNode(nodeReplica!);
      running.delete(nodeReplica!);
      const failed = await executeReplicationTask(prisma, app.customerStorage!, replicationConfig, task.id);
      assert.equal(failed.verified, false);
      const after = await prisma.storageReplicationTask.findUnique({ where: { id: task.id } });
      assert.equal(after?.status, "DEAD_LETTER", "maxAttempts=1 must dead-letter on first failure");
      assert.ok(after?.nextAttemptAt, "resurrection must be scheduled");
      const delayMs = after!.nextAttemptAt!.getTime() - Date.now();
      assert.ok(delayMs > 3_000_000 && delayMs <= 3_600_000, `resurrection delay ~1h expected, got ${delayMs}`);
    } finally {
      await prisma.storageNode.update({
        where: { id: replicaNodeId },
        data: { maxAttempts: null, backoffBaseMs: null, backoffMaxMs: null },
      });
      // Restart replica for subsequent subtests.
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
    }
  });

  await suite.test("dead-letter tasks resurrect automatically after the bounded delay (L6-05)", async () => {
    const view = await app.customerStorage!.putObject({
      organizationId,
      bucketId,
      key: "resurrect.txt",
      body: Readable.from([Buffer.from("resurrect-content")]),
      contentType: "text/plain",
      requestId: `test-${randomUUID()}`,
    });
    const task = await prisma.storageReplicationTask.findFirstOrThrow({
      where: { objectId: view.id, targetNodeId: replicaNodeId },
    });
    // Force dead-letter state with a due resurrection time.
    await prisma.storageReplicationTask.update({
      where: { id: task.id },
      data: {
        status: "DEAD_LETTER",
        attemptCount: 5,
        nextAttemptAt: new Date(Date.now() - 1_000),
        lastErrorCode: "replication_http_500",
      },
    });
    const run = await runDueReplicationTasks(prisma, app.customerStorage!, replicationConfig, { limit: 20 });
    assert.ok(run.verified >= 1, JSON.stringify(run));
    const after = await prisma.storageReplicationTask.findUnique({ where: { id: task.id } });
    assert.equal(after?.status, "VERIFIED");
    assert.ok((after?.attemptCount ?? 99) < 5, "resurrected task must get a fresh attempt budget");
  });

  await suite.test("no verified replica -> STORAGE_UNAVAILABLE, never stale data", async () => {
    const view = await app.customerStorage!.putObject({
      organizationId,
      bucketId,
      key: "no-replica.txt",
      body: Readable.from([Buffer.from("unreplicated-content")]),
      contentType: "text/plain",
      requestId: `test-${randomUUID()}`,
    });
    const authoritative = await authoritativeFor(view.id);
    // Remove primary body; replication task exists but was never executed.
    const objectDir = join(sourceDirectory, "objects", organizationId, bucketId, authoritative.nativeObjectId);
    const files = await readdir(objectDir);
    const blob = files.find((f) => f.endsWith(".blob"));
    assert.ok(blob);
    await rm(join(objectDir, blob));

    await assert.rejects(
      app.customerStorage!.getObject(organizationId, bucketId, "no-replica.txt"),
      (error: unknown) => {
        assert.ok(error instanceof Error);
        assert.match(error.message, /unavailable/u);
        return true;
      },
    );
  });

  await suite.test("corrupt replica is ineligible and resync restores it", async () => {
    const objectId = await putAndReplicate("corrupt-replica.txt", "pristine-replica-content");
    const authoritative = await authoritativeFor(objectId);

    // Tamper with the replica body.
    const objectDir = join(replicaDirectory, "objects", organizationId, bucketId, authoritative.nativeObjectId);
    const files = await readdir(objectDir);
    const blob = files.find((f) => f.endsWith(".blob"));
    assert.ok(blob);
    await writeFile(join(objectDir, blob), "tampered-bytes");

    const node = await prisma.storageNode.findUniqueOrThrow({ where: { id: replicaNodeId } });
    const verification = await verifyReplicaAgainst(replicationConfig, node, authoritative);
    assert.equal(verification.eligible, false);
    assert.equal(verification.reason, "replica_invalid");

    // Audit detects corruption and enqueues a RESYNC task.
    const audit = await auditNodeReplicas(prisma, replicationConfig, replicaNodeId, { limit: 100 });
    assert.ok(audit.corrupt >= 1, JSON.stringify(audit));
    const recoveryTask = await prisma.storageRecoveryTask.findFirst({
      where: { nativeObjectId: authoritative.nativeObjectId, kind: "RESYNC" },
    });
    assert.ok(recoveryTask, "expected RESYNC recovery task");

    // Execute recovery: replica body restored and verified.
    const result = await executeRecoveryTask(prisma, app.customerStorage!, replicationConfig, recoveryTask!.id);
    assert.equal(result.status, "VERIFIED", JSON.stringify(result));
    const after = await verifyReplicaAgainst(replicationConfig, node, authoritative);
    assert.equal(after.eligible, true);
    const fetched = await fetchVerifiedReplicaBody(replicationConfig, node, authoritative);
    assert.equal(fetched.toString("utf8"), "pristine-replica-content");
  });

  await suite.test("missing replica is detected and resynchronized", async () => {
    const objectId = await putAndReplicate("missing-replica.txt", "missing-replica-content");
    const authoritative = await authoritativeFor(objectId);

    // Delete the entire replica object directory.
    await rm(join(replicaDirectory, "objects", organizationId, bucketId, authoritative.nativeObjectId), {
      recursive: true,
      force: true,
    });
    const node = await prisma.storageNode.findUniqueOrThrow({ where: { id: replicaNodeId } });
    const verification = await verifyReplicaAgainst(replicationConfig, node, authoritative);
    assert.equal(verification.eligible, false);
    assert.equal(verification.reason, "replica_missing");

    const audit = await auditNodeReplicas(prisma, replicationConfig, replicaNodeId, { limit: 100 });
    assert.ok(audit.missing >= 1, JSON.stringify(audit));
    const run = await runDueRecoveryTasks(prisma, app.customerStorage!, replicationConfig, { limit: 20 });
    assert.ok(run.verified >= 1, JSON.stringify(run));
    const after = await verifyReplicaAgainst(replicationConfig, node, authoritative);
    assert.equal(after.eligible, true);
  });

  await suite.test("replica orphan sweep flags replica-only objects and spares healthy replicas", async () => {
    const healthyId = await putAndReplicate("orphan-healthy.txt", "healthy-replica-content");
    const healthy = await authoritativeFor(healthyId);

    // Write a replica-only object directly into the replica store:
    // no DB row, no replication task. This simulates a manual write
    // or a lost task record. The nativeObjectId must satisfy the
    // store identity rule or the listing skips it as corrupt.
    const orphanEntryHash = createHash("sha256").update(`orphan-${randomUUID()}`).digest("hex");
    const orphanNativeId = objectIdFor(organizationId, bucketId, orphanEntryHash);
    const orphanDir = join(replicaDirectory, "objects", organizationId, bucketId, orphanNativeId);
    const { mkdir } = await import("node:fs/promises");
    await mkdir(orphanDir, { recursive: true, mode: 0o700 });
    const orphanBody = Buffer.from("orphan-replica-body");
    const orphanSha = createHash("sha256").update(orphanBody).digest("hex");
    await writeFile(join(orphanDir, `1-1-${orphanSha}.blob`), orphanBody);
    await writeFile(join(orphanDir, "current.json"), JSON.stringify({
      version: 1,
      objectId: orphanNativeId,
      organizationId,
      applicationId: bucketId,
      entryHash: orphanEntryHash,
      hostname: "orphan.example.test",
      requestTarget: "/orphan",
      bodySha256: orphanSha,
      bodyLength: orphanBody.length,
      generation: 1,
      fencingToken: 1,
      expiresAt: Date.now() + 3_600_000,
      state: "STORED",
    }));

    const sweep = await sweepReplicaOrphans(prisma, replicationConfig, replicaNodeId);
    assert.ok(sweep.orphans >= 1, JSON.stringify(sweep));
    const findings = await prisma.storageIntegrityFinding.findMany({
      where: { scanId: sweep.scanId, kind: "REPLICA_ORPHAN_BODY" },
    });
    assert.ok(
      findings.some((f) => f.nativeObjectId === orphanNativeId),
      "expected orphan finding for the replica-only object",
    );
    assert.ok(
      !findings.some((f) => f.nativeObjectId === healthy.nativeObjectId),
      "healthy replicated object must not be flagged",
    );

    // Read-only: the orphan body is untouched by the sweep.
    const { readFile } = await import("node:fs/promises");
    assert.equal((await readFile(join(orphanDir, `1-1-${orphanSha}.blob`))).toString("utf8"), "orphan-replica-body");
  });

  await suite.test("periodic verification sweep detects tampered replica and resyncs it", async () => {
    const objectId = await putAndReplicate("sweep-tamper.txt", "sweep-pristine-content");
    const authoritative = await authoritativeFor(objectId);

    // Healthy sweep: everything verifies, no resync enqueued.
    const healthy = await verifyAllReplicas(prisma, replicationConfig, { limit: 500 });
    assert.ok(healthy.checked >= 1, JSON.stringify(healthy));
    assert.equal(healthy.corrupt, 0, JSON.stringify(healthy));
    assert.equal(healthy.missing, 0, JSON.stringify(healthy));

    // Tamper the replica body out-of-band.
    const objectDir = join(replicaDirectory, "objects", organizationId, bucketId, authoritative.nativeObjectId);
    const files = await readdir(objectDir);
    const blob = files.find((f) => f.endsWith(".blob"));
    assert.ok(blob);
    await writeFile(join(objectDir, blob), "tampered-by-sweep-test");

    // Sweep detects corruption and enqueues a RESYNC.
    const sweep = await verifyAllReplicas(prisma, replicationConfig, { limit: 500 });
    assert.ok(sweep.corrupt >= 1, JSON.stringify(sweep));
    assert.ok(sweep.resyncEnqueued >= 1, JSON.stringify(sweep));
    const recoveryTask = await prisma.storageRecoveryTask.findFirst({
      where: { nativeObjectId: authoritative.nativeObjectId, kind: "RESYNC" },
      orderBy: { createdAt: "desc" },
    });
    assert.ok(recoveryTask, "expected RESYNC recovery task from sweep");

    // Execute recovery: replica body restored and verified again.
    const result = await executeRecoveryTask(prisma, app.customerStorage!, replicationConfig, recoveryTask!.id);
    assert.equal(result.status, "VERIFIED", JSON.stringify(result));
    const node = await prisma.storageNode.findUniqueOrThrow({ where: { id: replicaNodeId } });
    const after = await verifyReplicaAgainst(replicationConfig, node, authoritative);
    assert.equal(after.eligible, true);
    const fetched = await fetchVerifiedReplicaBody(replicationConfig, node, authoritative);
    assert.equal(fetched.toString("utf8"), "sweep-pristine-content");
  });

  await suite.test("rebalance planner dry-run is side-effect free and apply enqueues moves", async () => {
    const objectId = await putAndReplicate("rebalance-me.txt", "rebalance-content");
    const authoritative = await authoritativeFor(objectId);

    // Skew capacity: replica node hot (90%). A third, empty node is
    // the only sensible destination (the object already lives on the
    // source), so register it in the DB; the planner only reads
    // persisted capacity and enqueues tasks, no process needed.
    const coolNodeId = randomUUID();
    await prisma.storageNode.update({
      where: { id: replicaNodeId },
      data: { capacityBytes: 1_000_000n, usedBytes: 900_000n, status: "HEALTHY", enabled: true },
    });
    await prisma.storageNode.create({
      data: {
        id: coolNodeId,
        name: "cool-1",
        endpoint: "http://127.0.0.1:1",
        status: "HEALTHY",
        enabled: true,
        credentialRef: "peer-cred",
        capacityBytes: 1_000_000n,
        usedBytes: 100_000n,
      },
    });

    // Dry-run proposes the move and enqueues nothing. The planner
    // considers largest objects first, so allow enough moves for
    // this object to be among the candidates.
    const dry = await planRebalance(prisma, { apply: false, maxMoves: 100 });
    assert.equal(dry.dryRun, true);
    assert.equal(dry.enqueued, 0);
    assert.ok(dry.moves.length >= 1, JSON.stringify(dry, (_, v) => typeof v === "bigint" ? v.toString() : v));
    assert.ok(dry.moves.some((m) => m.nativeObjectId === authoritative.nativeObjectId));
    const afterDry = await prisma.storageRecoveryTask.count({
      where: { nativeObjectId: authoritative.nativeObjectId, kind: "REBALANCE" },
    });
    assert.equal(afterDry, 0);

    // Apply enqueues a REBALANCE task to the cool node.
    const applied = await planRebalance(prisma, { apply: true, maxMoves: 100 });
    assert.equal(applied.dryRun, false);
    assert.ok(applied.enqueued >= 1, JSON.stringify(applied, (_, v) => typeof v === "bigint" ? v.toString() : v));
    const task = await prisma.storageRecoveryTask.findFirst({
      where: { nativeObjectId: authoritative.nativeObjectId, kind: "REBALANCE" },
    });
    assert.ok(task, "expected REBALANCE recovery task");
    assert.equal(task!.targetNodeId, coolNodeId);

    // Per-run cap respected.
    const capped = await planRebalance(prisma, { apply: false, maxMoves: 1 });
    assert.ok(capped.moves.length <= 1, JSON.stringify(capped, (_, v) => typeof v === "bigint" ? v.toString() : v));
  });

  await suite.test("multipart parts replicate incrementally and tombstone on abort", async () => {
    const initiated = await app.customerStorage!.initiateMultipart({
      organizationId,
      bucketId,
      key: "multipart-replicated.txt",
      contentType: "text/plain",
    });
    const uploadId = initiated.uploadId;
    await app.customerStorage!.uploadPart({
      organizationId,
      bucketId,
      uploadId,
      partNumber: 1,
      body: Readable.from([Buffer.from("part-one-body")]),
    });
    await app.customerStorage!.uploadPart({
      organizationId,
      bucketId,
      uploadId,
      partNumber: 2,
      body: Readable.from([Buffer.from("part-two-body")]),
    });

    // Part PUT tasks exist for the replica node before completion.
    const partTasks = await prisma.storageReplicationTask.findMany({
      where: { targetNodeId: replicaNodeId, operation: "PUT" },
    });
    const partNativeIds = new Set(partTasks.map((t) => t.nativeObjectId));
    assert.ok(partTasks.length >= 2, "expected part replication tasks");
    for (const task of partTasks) {
      assert.ok(task.generation === 1 || task.generation === 2, `unexpected part generation ${task.generation}`);
    }
    void partNativeIds;

    // Execute one part task: the part body verifies on the replica.
    const partTask = partTasks.find((t) => t.generation === 1)!;
    const executed = await executeReplicationTask(prisma, app.customerStorage!, replicationConfig, partTask.id);
    assert.equal(executed.status, "VERIFIED", JSON.stringify(executed));

    // Abort tombstones replica parts via DELETE tasks.
    await app.customerStorage!.abortMultipart(organizationId, bucketId, uploadId);
    const deleteTasks = await prisma.storageReplicationTask.findMany({
      where: { targetNodeId: replicaNodeId, operation: "DELETE" },
    });
    assert.ok(deleteTasks.length >= 2, "expected part DELETE tasks after abort");
    for (const task of deleteTasks) {
      assert.ok(task.generation >= 2, `delete generation ${task.generation} must fence the PUT`);
    }
  });

  await suite.test("duplicate recovery enqueue is idempotent; cancellation is safe", async () => {
    const objectId = await putAndReplicate("dup-recovery.txt", "dup-recovery-content");
    const authoritative = await authoritativeFor(objectId);
    const first = await enqueueRecoveryTask(prisma, {
      authoritative,
      targetNodeId: replicaNodeId,
      kind: "RESYNC",
      reason: "test",
    });
    const second = await enqueueRecoveryTask(prisma, {
      authoritative,
      targetNodeId: replicaNodeId,
      kind: "RESYNC",
      reason: "test",
    });
    assert.equal(first.taskId, second.taskId);
    const count = await prisma.storageRecoveryTask.count({
      where: { nativeObjectId: authoritative.nativeObjectId, kind: "RESYNC" },
    });
    assert.equal(count, 1);

    // Cancel the pending task; execution must refuse.
    const cancelled = await cancelRecoveryTask(prisma, first.taskId);
    assert.equal(cancelled, true);
    const result = await executeRecoveryTask(prisma, app.customerStorage!, replicationConfig, first.taskId);
    assert.equal(result.status, "CANCELLED");
  });

  await suite.test("concurrent PUTs and PUT/DELETE races keep authoritative version", async () => {
    // Concurrent PUTs to the same key: DB generation is authoritative;
    // both generations replicate; the replica ends at the latest.
    const [a, b] = await Promise.all([
      app.customerStorage!.putObject({
        organizationId,
        bucketId,
        key: "race.txt",
        body: Readable.from([Buffer.from("race-A")]),
        contentType: "text/plain",
        requestId: `test-${randomUUID()}`,
      }),
      app.customerStorage!.putObject({
        organizationId,
        bucketId,
        key: "race.txt",
        body: Readable.from([Buffer.from("race-B-longer")]),
        contentType: "text/plain",
        requestId: `test-${randomUUID()}`,
      }),
    ]);
    assert.notEqual(a.id, b.id);
    const run = await runDueReplicationTasks(prisma, app.customerStorage!, replicationConfig, { limit: 50 });
    assert.ok(run.verified >= 2, JSON.stringify(run));

    const latest = await app.customerStorage!.getObject(organizationId, bucketId, "race.txt");
    const latestBytes = (await readAll(latest.body)).toString("utf8");
    assert.ok(["race-A", "race-B-longer"].includes(latestBytes));
    const authoritative = await authoritativeFor(latest.view.id);
    const node = await prisma.storageNode.findUniqueOrThrow({ where: { id: replicaNodeId } });
    const verification = await verifyReplicaAgainst(replicationConfig, node, authoritative);
    assert.equal(verification.eligible, true, "replica must match authoritative latest generation");

    // PUT then DELETE: tombstone replicates; replica no longer serves body.
    await app.customerStorage!.deleteObject(organizationId, bucketId, "race.txt");
    const deleteRun = await runDueReplicationTasks(prisma, app.customerStorage!, replicationConfig, { limit: 50 });
    assert.ok(deleteRun.verified >= 1, JSON.stringify(deleteRun));
    await assert.rejects(app.customerStorage!.getObject(organizationId, bucketId, "race.txt"));
  });

  await suite.test("out-of-order replication cannot resurrect stale generation", async () => {
    const first = await app.customerStorage!.putObject({
      organizationId,
      bucketId,
      key: "ooo.txt",
      body: Readable.from([Buffer.from("ooo-v1")]),
      contentType: "text/plain",
      requestId: `test-${randomUUID()}`,
    });
    const second = await app.customerStorage!.putObject({
      organizationId,
      bucketId,
      key: "ooo.txt",
      body: Readable.from([Buffer.from("ooo-v2-newer")]),
      contentType: "text/plain",
      requestId: `test-${randomUUID()}`,
    });
    const taskV1 = await prisma.storageReplicationTask.findFirstOrThrow({
      where: { objectId: first.id, targetNodeId: replicaNodeId },
    });
    const taskV2 = await prisma.storageReplicationTask.findFirstOrThrow({
      where: { objectId: second.id, targetNodeId: replicaNodeId },
    });
    // Execute v2 first, then v1 (out of order). Each generation is a
    // distinct native object, so v1 may verify as its own object —
    // what must hold is that the authoritative latest (v2) replica is
    // intact and that v1 can never be served as the current version.
    const r2 = await executeReplicationTask(prisma, app.customerStorage!, replicationConfig, taskV2.id);
    assert.equal(r2.status, "VERIFIED", JSON.stringify(r2));
    await executeReplicationTask(prisma, app.customerStorage!, replicationConfig, taskV1.id);

    const authoritative = await authoritativeFor(second.id);
    const node = await prisma.storageNode.findUniqueOrThrow({ where: { id: replicaNodeId } });
    const verification = await verifyReplicaAgainst(replicationConfig, node, authoritative);
    assert.equal(verification.eligible, true);
    const fetched = await fetchVerifiedReplicaBody(replicationConfig, node, authoritative);
    assert.equal(fetched.toString("utf8"), "ooo-v2-newer");
  });

  await suite.test("node restart during recovery resumes and verifies", async () => {
    const objectId = await putAndReplicate("restart-recovery.txt", "restart-recovery-content");
    const authoritative = await authoritativeFor(objectId);
    const enqueued = await enqueueRecoveryTask(prisma, {
      authoritative,
      targetNodeId: replicaNodeId,
      kind: "RESYNC",
      reason: "restart-test",
    });

    // Kill the replica mid-flight: execution fails honestly, task
    // returns to PENDING with backoff (no silent loss).
    await stopNode(nodeReplica!);
    running.delete(nodeReplica!);
    const failed = await executeRecoveryTask(prisma, app.customerStorage!, replicationConfig, enqueued.taskId);
    assert.equal(failed.verified, false);
    const pending = await prisma.storageRecoveryTask.findUnique({ where: { id: enqueued.taskId } });
    assert.equal(pending?.status, "PENDING");
    assert.ok(pending?.nextAttemptAt);

    // Restart on same directory/port: recovery completes and verifies.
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
    await prisma.storageRecoveryTask.update({
      where: { id: enqueued.taskId },
      data: { nextAttemptAt: null },
    });
    const recovered = await executeRecoveryTask(prisma, app.customerStorage!, replicationConfig, enqueued.taskId);
    assert.equal(recovered.status, "VERIFIED", JSON.stringify(recovered));
  });

  await suite.test("both nodes unavailable: reads fail honestly, no fabricated data", async () => {
    const objectId = await putAndReplicate("both-down.txt", "both-down-content");
    const authoritative = await authoritativeFor(objectId);
    // Remove primary body AND stop the replica node.
    const objectDir = join(sourceDirectory, "objects", organizationId, bucketId, authoritative.nativeObjectId);
    const files = await readdir(objectDir);
    const blob = files.find((f) => f.endsWith(".blob"));
    assert.ok(blob);
    await rm(join(objectDir, blob));
    await stopNode(nodeReplica!);
    running.delete(nodeReplica!);

    await assert.rejects(
      app.customerStorage!.getObject(organizationId, bucketId, "both-down.txt"),
      /unavailable/u,
    );

    // Restart replica: failover read works again with identical bytes.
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
    const { body } = await app.customerStorage!.getObject(organizationId, bucketId, "both-down.txt");
    assert.equal((await readAll(body)).toString("utf8"), "both-down-content");
  });

  await suite.test("node capacity refresh reads real /v1/metrics", async () => {
    const node = await prisma.storageNode.findUniqueOrThrow({ where: { id: replicaNodeId } });
    const capacity = await refreshNodeCapacity(prisma, replicationConfig, node, organizationId, bucketId);
    assert.ok(
      capacity.capacityBytes !== null && capacity.capacityBytes > 0n,
      JSON.stringify(capacity, (_k, v) => (typeof v === "bigint" ? v.toString() : v)),
    );
    assert.ok(capacity.usedBytes !== null && capacity.usedBytes >= 0n);
    assert.ok(capacity.objectCount !== null && capacity.objectCount >= 1n);
    const persisted = await prisma.storageNode.findUnique({ where: { id: replicaNodeId } });
    assert.equal(persisted?.capacityBytes, capacity.capacityBytes);
    assert.ok(persisted?.capacityObservedAt);
  });

  await suite.test("recovery signals and staff APIs enforce RBAC", async () => {
    const signalContext = defaultSignalContext(app);
    const pending = await measureSignal(signalContext, "storage_recovery_pending", null);
    assert.equal(pending.available, true);
    const lag = await measureSignal(signalContext, "storage_recovery_lag_minutes", null);
    assert.equal(lag.available, true);

    const staffView = await app.inject({
      method: "GET",
      url: "/api/v1/platform/storage-replication/recovery-tasks?limit=10",
      headers: { cookie: staff.cookie, origin },
    });
    assert.equal(staffView.statusCode, 200, staffView.body);

    const customerView = await app.inject({
      method: "GET",
      url: "/api/v1/platform/storage-replication/recovery-tasks?limit=10",
      headers: { cookie: owner.cookie, origin },
    });
    assert.equal(customerView.statusCode, 403, customerView.body);

    const placement = await app.inject({
      method: "GET",
      url: "/api/v1/platform/storage-replication/placement",
      headers: { cookie: staff.cookie, origin },
    });
    assert.equal(placement.statusCode, 200, placement.body);

    const events = await app.inject({
      method: "GET",
      url: `/api/v1/platform/storage-replication/nodes/${replicaNodeId}/health-events?limit=10`,
      headers: { cookie: staff.cookie, origin },
    });
    assert.equal(events.statusCode, 200, events.body);
    assert.ok(((events.json() as JsonBody).events as unknown[]).length >= 1);
  });

  await suite.test("reliability state persists across application restart", async () => {
    const before = await prisma.storageRecoveryTask.count({ where: { status: "VERIFIED" } });
    assert.ok(before >= 1);
    await app.close();
    const restarted = createAppServer(config, prisma);
    await restarted.ready();
    try {
      const tasks = await restarted.inject({
        method: "GET",
        url: "/api/v1/platform/storage-replication/recovery-tasks?status=VERIFIED&limit=50",
        headers: { cookie: staff.cookie, origin },
      });
      assert.equal(tasks.statusCode, 200, tasks.body);
      assert.ok(((tasks.json() as JsonBody).tasks as unknown[]).length >= 1);
      const nodes = await restarted.inject({
        method: "GET",
        url: "/api/v1/platform/storage-replication/nodes",
        headers: { cookie: staff.cookie, origin },
      });
      assert.equal(nodes.statusCode, 200, nodes.body);
      const nodeList = (nodes.json() as JsonBody).nodes as JsonBody[];
      const replica = nodeList.find((n) => n.id === replicaNodeId);
      assert.ok(replica, "expected replica node persisted");
      assert.ok(replica.capacityBytes !== null, "capacity persisted across restart");
    } finally {
      await restarted.close();
    }
  });
});
