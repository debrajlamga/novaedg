import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { once } from "node:events";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import net from "node:net";
import test from "node:test";
import { createAppServer } from "./app.js";
import { readConfig } from "./config.js";
import { createEdgeCredential } from "./edge-network.js";
import { createPrismaClient } from "./database.js";
import { ACCESS_COOKIE, digestToken } from "./security.js";
import {
  getTestDatabaseUrl,
  verifyTestDatabaseIdentity,
} from "./test-database-safety.js";
import { ProxyCacheStorage } from "./proxy-cache-store.js";

const nodeProcessPath = fileURLToPath(new URL("./cache-node-process.fixture.js", import.meta.url));

async function seedCache(
  storage: ProxyCacheStorage,
  organizationId: string,
  applicationId: string,
  hostname: string,
): Promise<void> {
  const writer = await storage.createWriter({
    scope: { organizationId, applicationId, hostname },
    requestTarget: "/purge-me?key=one",
    requestHeaders: {},
    responseHeaders: {
      "content-type": "text/plain",
      "content-length": "6",
    },
    varyNames: [],
    expiresAt: Date.now() + 60_000,
    expectedBytes: 6,
  });
  assert.ok(writer);
  const completed = once(writer, "finish");
  writer.end("cached");
  await completed;
}

async function findFreePort(): Promise<number> {
  const server = net.createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  await new Promise<void>((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
  return address.port;
}

function startNodeProcess(
  input: {
    readonly apiUrl: string;
    readonly organizationId: string;
    readonly nodeId: string;
    readonly credential: string;
    readonly cacheDirectory: string;
    readonly port: number;
    readonly pauseAfterClaimMs?: number;
  },
): {
  readonly child: ChildProcess;
  readonly exit: Promise<[number | null, NodeJS.Signals | null]>;
  readonly diagnostics: () => string;
} {
  const child = spawn(process.execPath, [nodeProcessPath], {
    stdio: ["ignore", "ignore", "pipe"],
    env: {
      PATH: process.env.PATH ?? "",
      NODE_ENV: "test",
      EDGE_CONTROL_PLANE_URL: input.apiUrl,
      EDGE_ORGANIZATION_ID: input.organizationId,
      EDGE_NODE_ID: input.nodeId,
      EDGE_NODE_CREDENTIAL: input.credential,
      PROXY_CACHE_DIR: input.cacheDirectory,
      CACHE_NODE_TEST_PORT: String(input.port),
      CACHE_NODE_TEST_PAUSE_AFTER_CLAIM_MS: String(input.pauseAfterClaimMs ?? 0),
    },
  });
  const exit = new Promise<[number | null, NodeJS.Signals | null]>((resolve, reject) => {
    child.once("error", reject);
    child.once("exit", (code, signal) => resolve([code, signal]));
  });
  let stderr = "";
  child.stderr?.on("data", (chunk: Buffer | string) => {
    stderr = `${stderr}${chunk.toString()}`.slice(-4_096);
  });
  return { child, exit, diagnostics: () => stderr };
}

async function stopNodeProcess(agent: ReturnType<typeof startNodeProcess>): Promise<void> {
  if (agent.child.exitCode !== null || agent.child.signalCode !== null) return;
  agent.child.kill("SIGTERM");
  let timeout: NodeJS.Timeout | undefined;
  try {
    await Promise.race([
      agent.exit,
      new Promise<never>((_resolve, reject) => {
        timeout = setTimeout(() => reject(new Error("Cache node agent did not stop gracefully")), 5_000);
      }),
    ]);
  } finally {
    if (timeout) clearTimeout(timeout);
  }
}

async function waitFor(
  predicate: () => Promise<boolean>,
  description: string,
): Promise<void> {
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`Timed out waiting for ${description}`);
}

test("two independent cache-node processes deliver and recover persistent purges", async () => {
  const databaseUrl = getTestDatabaseUrl();
  const prisma = createPrismaClient(databaseUrl, { max: 8 });
  const organizationId = randomUUID();
  const otherOrganizationId = randomUUID();
  const userId = randomUUID();
  const familyId = randomUUID();
  const applicationId = randomUUID();
  const temporaryDirectory = await mkdtemp(join(tmpdir(), "novaedge-m28-"));
  const cacheDirectoryA = join(temporaryDirectory, "node-a");
  const cacheDirectoryB = join(temporaryDirectory, "node-b");
  const cacheA = new ProxyCacheStorage({ directory: cacheDirectoryA });
  const cacheB = new ProxyCacheStorage({ directory: cacheDirectoryB });
  const nodeProcesses: ReturnType<typeof startNodeProcess>[] = [];
  let app: ReturnType<typeof createAppServer> | undefined;
  let listening = false;
  try {
    await prisma.$connect();
    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    await prisma.organization.create({
      data: { id: organizationId, name: "M28 cache runtime", slug: `m28-${randomUUID().slice(0, 8)}` },
    });
    await prisma.organization.create({
      data: { id: otherOrganizationId, name: "M28 other tenant", slug: `m28b-${randomUUID().slice(0, 8)}` },
    });
    await prisma.user.create({
      data: { id: userId, email: `m28-${randomUUID().slice(0, 8)}@example.test`, passwordHash: "integration-test-only" },
    });
    await prisma.organizationMember.create({
      data: { organizationId, userId, role: "OWNER" },
    });
    await prisma.refreshToken.create({
      data: {
        userId,
        familyId,
        tokenHash: digestToken(randomUUID()),
        expiresAt: new Date(Date.now() + 60_000),
      },
    });
    await prisma.proxyApplication.create({
      data: {
        id: applicationId,
        organizationId,
        name: "M28 cache app",
        slug: `m28-${randomUUID().slice(0, 8)}`,
      },
    });
    const otherApplication = await prisma.proxyApplication.create({
      data: {
        organizationId: otherOrganizationId,
        name: "Other tenant app",
        slug: `m28b-${randomUUID().slice(0, 8)}`,
      },
    });
    const region = await prisma.edgeRegion.create({
      data: {
        organizationId,
        code: "M28-LOCAL",
        displayName: "Local test region",
        locationDescription: "Disposable process integration fixture",
      },
    });
    const expiresAt = new Date(Date.now() + 86_400_000);
    const nodeA = await prisma.edgeNode.create({
      data: {
        organizationId,
        regionId: region.id,
        name: "m28-node-a",
        softwareVersion: "m28-test",
        compatibilityVersion: 1,
        status: "REGISTERED",
        credentialExpiresAt: expiresAt,
      },
    });
    const nodeB = await prisma.edgeNode.create({
      data: {
        organizationId,
        regionId: region.id,
        name: "m28-node-b",
        softwareVersion: "m28-test",
        compatibilityVersion: 1,
        status: "REGISTERED",
        credentialExpiresAt: expiresAt,
      },
    });
    const credentialA = createEdgeCredential(nodeA.id);
    const credentialB = createEdgeCredential(nodeB.id);
    await prisma.edgeNodeCredential.createMany({
      data: [
        { nodeId: nodeA.id, tokenHash: credentialA.tokenHash, expiresAt },
        { nodeId: nodeB.id, tokenHash: credentialB.tokenHash, expiresAt },
      ],
    });

    await seedCache(cacheA, organizationId, applicationId, "cache.example.test");
    await seedCache(cacheB, organizationId, applicationId, "cache.example.test");
    assert.equal((await cacheA.lookup(
      { organizationId, applicationId, hostname: "cache.example.test" },
      "/purge-me?key=one",
      {},
      60,
    )).kind, "hit");
    assert.equal((await cacheB.lookup(
      { organizationId, applicationId, hostname: "cache.example.test" },
      "/purge-me?key=one",
      {},
      60,
    )).kind, "hit");

    const config = readConfig({
      ...process.env,
      NODE_ENV: "test",
      EMAIL_VERIFICATION_REQUIRED: "false",
      DATABASE_URL: databaseUrl,
      JWT_SECRET: "m28-test-jwt-secret-that-is-at-least-32-bytes",
      CORS_ORIGINS: "http://localhost:3000",
      DNS_RESOLVERS: "127.0.0.1",
      DOMAIN_VERIFICATION_RESOLVERS: "127.0.0.1",
      DNS_LOOKUP_TIMEOUT_MS: "100",
      DNSSEC_MASTER_KEY: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      CERTIFICATE_MASTER_KEY: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    });
    app = createAppServer(config, prisma);
    await app.listen({ host: "127.0.0.1", port: 0 });
    listening = true;
    const address = app.server.address();
    assert.ok(address && typeof address !== "string");
    const apiUrl = `http://127.0.0.1:${address.port}`;
    const sessionCookie = app.jwt.sign(
      { sub: userId, sid: familyId, tokenType: "access" },
      { expiresIn: "1m" },
    );
    const headers = {
      cookie: `${ACCESS_COOKIE}=${sessionCookie}`,
      origin: "http://localhost:3000",
    };
    const idempotencyKey = `m28-${randomUUID()}`;
    const purgePayload = {
      scope: "URL",
      target: "/purge-me?key=one",
      hostname: "cache.example.test",
      proxyApplicationId: applicationId,
      regionIds: [region.id],
      idempotencyKey,
    };
    const activeApp = app;
    assert.ok(activeApp);
    const purgeRequest = () => activeApp.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/cdn/purges`,
      headers,
      payload: purgePayload,
    });
    const [purgeResponse, concurrentDuplicate] = await Promise.all([
      purgeRequest(),
      purgeRequest(),
    ]);
    assert.deepEqual(
      [purgeResponse.statusCode, concurrentDuplicate.statusCode].sort(),
      [200, 201],
    );
    const purgeJobId = purgeResponse.json<{ purgeJob: { id: string; status: string } }>().purgeJob.id;
    assert.equal(purgeResponse.json<{ purgeJob: { status: string } }>().purgeJob.status, "PROPAGATING");
    assert.equal(concurrentDuplicate.json<{ purgeJob: { id: string } }>().purgeJob.id, purgeJobId);
    const idempotencyConflict = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/cdn/purges`,
      headers,
      payload: { ...purgePayload, target: "/different" },
    });
    assert.equal(idempotencyConflict.statusCode, 409);

    const crossTenantPurge = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/cdn/purges`,
      headers,
      payload: {
        ...purgePayload,
        proxyApplicationId: otherApplication.id,
        idempotencyKey: `m28-cross-${randomUUID()}`,
      },
    });
    assert.equal(crossTenantPurge.statusCode, 404);

    const unauthorized = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${organizationId}/edge/nodes/${nodeA.id}/cdn-purge-deliveries`,
      headers: { authorization: `Bearer ${credentialB.credential}` },
    });
    assert.equal(unauthorized.statusCode, 401);
    const crossTenantNodePath = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${otherOrganizationId}/edge/nodes/${nodeA.id}/cdn-purge-deliveries`,
      headers: { authorization: `Bearer ${credentialA.credential}` },
    });
    assert.equal(crossTenantNodePath.statusCode, 404);

    const nodeAProcess = startNodeProcess({
      apiUrl,
      organizationId,
      nodeId: nodeA.id,
      credential: credentialA.credential,
      cacheDirectory: cacheDirectoryA,
      port: await findFreePort(),
      pauseAfterClaimMs: 30_000,
    });
    nodeProcesses.push(nodeAProcess);
    await waitFor(async () =>
      {
        if (nodeAProcess.child.exitCode !== null || nodeAProcess.child.signalCode !== null) {
          throw new Error(`First proxy node process exited early: ${nodeAProcess.diagnostics()}`);
        }
        return (await prisma.cdnPurgeNodeAck.findFirstOrThrow({
          where: { purgeJobId, nodeId: nodeA.id },
        })).status === "PROPAGATING";
      },
    "the first node's claimed delivery");
    await stopNodeProcess(nodeAProcess);
    const interruptedClaim = await prisma.cdnPurgeNodeAck.findFirstOrThrow({
      where: { purgeJobId, nodeId: nodeA.id },
    });
    await prisma.cdnPurgeNodeAck.update({
      where: { id: interruptedClaim.id },
      data: { leaseUntil: new Date(Date.now() - 1_000) },
    });
    const recoveredNodeA = startNodeProcess({
      apiUrl,
      organizationId,
      nodeId: nodeA.id,
      credential: credentialA.credential,
      cacheDirectory: cacheDirectoryA,
      port: await findFreePort(),
    });
    nodeProcesses.push(recoveredNodeA);
    await waitFor(async () => {
      const ack = await prisma.cdnPurgeNodeAck.findUnique({
        where: {
          purgeJobId_regionId_nodeId: {
            purgeJobId,
            regionId: region.id,
            nodeId: nodeA.id,
          },
        },
      });
      return ack?.status === "COMPLETE";
    }, "the first node's real purge acknowledgement");
    assert.equal((await prisma.cdnPurgeJob.findUniqueOrThrow({ where: { id: purgeJobId } })).status, "PARTIAL");
    const replayedAck = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/edge/nodes/${nodeA.id}/cdn-purge-deliveries/${purgeJobId}/ack`,
      headers: { authorization: `Bearer ${credentialA.credential}` },
      payload: {
        status: "FAILED",
        entriesRemoved: 0,
        bytesRemoved: 0,
        errorCode: "replayed_failure",
      },
    });
    assert.equal(replayedAck.statusCode, 200);
    assert.equal(replayedAck.json<{ duplicate: boolean }>().duplicate, true);
    assert.equal((await prisma.cdnPurgeNodeAck.findFirstOrThrow({
      where: { purgeJobId, nodeId: nodeA.id },
    })).status, "COMPLETE");

    const nodeBProcess = startNodeProcess({
      apiUrl,
      organizationId,
      nodeId: nodeB.id,
      credential: credentialB.credential,
      cacheDirectory: cacheDirectoryB,
      port: await findFreePort(),
    });
    nodeProcesses.push(nodeBProcess);
    await waitFor(async () =>
      (await prisma.cdnPurgeJob.findUniqueOrThrow({ where: { id: purgeJobId } })).status === "COMPLETE",
    "global completion after the offline node reconnects");
    const purgeStatus = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${organizationId}/cdn/purges/${purgeJobId}`,
      headers,
    });
    assert.equal(purgeStatus.statusCode, 200);
    const statusPayload = purgeStatus.json<{
      purgeJob: { status: string; acknowledgements: readonly { bytesRemoved: string }[] };
    }>();
    assert.equal(statusPayload.purgeJob.status, "COMPLETE");
    assert.equal(statusPayload.purgeJob.acknowledgements.length, 2);
    assert.ok(statusPayload.purgeJob.acknowledgements.every((ack) => /^\d+$/u.test(ack.bytesRemoved)));

    await stopNodeProcess(recoveredNodeA);
    await stopNodeProcess(nodeBProcess);
    const verifiedCacheA = new ProxyCacheStorage({ directory: cacheDirectoryA });
    const verifiedCacheB = new ProxyCacheStorage({ directory: cacheDirectoryB });
    assert.equal((await verifiedCacheA.lookup(
      { organizationId, applicationId, hostname: "cache.example.test" },
      "/purge-me?key=one",
      {},
      60,
    )).kind, "miss");
    assert.equal((await verifiedCacheB.lookup(
      { organizationId, applicationId, hostname: "cache.example.test" },
      "/purge-me?key=one",
      {},
      60,
    )).kind, "miss");

    const emptyRegion = await prisma.edgeRegion.create({
      data: {
        organizationId,
        code: "M28-EMPTY",
        displayName: "Empty test region",
        locationDescription: "No eligible nodes",
      },
    });
    const emptyPurge = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/cdn/purges`,
      headers,
      payload: {
        scope: "APPLICATION",
        target: applicationId,
        proxyApplicationId: applicationId,
        regionIds: [emptyRegion.id],
        idempotencyKey: `m28-empty-${randomUUID()}`,
      },
    });
    assert.equal(emptyPurge.statusCode, 201);
    assert.equal(emptyPurge.json<{ purgeJob: { status: string; errorCode: string } }>().purgeJob.status, "FAILED");
    assert.equal(emptyPurge.json<{ purgeJob: { errorCode: string } }>().purgeJob.errorCode, "purge_no_eligible_nodes");

    const expiringPurge = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/cdn/purges`,
      headers,
      payload: {
        scope: "APPLICATION",
        target: applicationId,
        proxyApplicationId: applicationId,
        regionIds: [region.id],
        idempotencyKey: `m28-expiring-${randomUUID()}`,
      },
    });
    assert.equal(expiringPurge.statusCode, 201);
    const expiringJobId = expiringPurge.json<{ purgeJob: { id: string } }>().purgeJob.id;
    await prisma.cdnPurgeJob.update({
      where: { id: expiringJobId },
      data: { expiresAt: new Date(Date.now() - 1_000) },
    });
    const expiredStatus = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${organizationId}/cdn/purges/${expiringJobId}`,
      headers,
    });
    assert.equal(expiredStatus.statusCode, 200);
    assert.equal(expiredStatus.json<{ purgeJob: { status: string } }>().purgeJob.status, "EXPIRED");
    const expiredAcknowledgement = await prisma.cdnPurgeNodeAck.findFirstOrThrow({
      where: { purgeJobId: expiringJobId, nodeId: nodeA.id },
    });
    assert.equal(expiredAcknowledgement.status, "EXPIRED");

    await prisma.edgeNodeCredential.updateMany({
      where: { nodeId: nodeA.id },
      data: { revokedAt: new Date() },
    });
    const revokedCredential = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${organizationId}/edge/nodes/${nodeA.id}/cdn-purge-deliveries`,
      headers: { authorization: `Bearer ${credentialA.credential}` },
    });
    assert.equal(revokedCredential.statusCode, 401);
  } finally {
    let shutdownFailure: unknown;
    for (const agent of nodeProcesses) {
      try {
        await stopNodeProcess(agent);
      } catch (error) {
        shutdownFailure ??= error;
      }
    }
    if (app && listening) await app.close();
    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    await prisma.organization.deleteMany({ where: { id: { in: [organizationId, otherOrganizationId] } } });
    await prisma.user.deleteMany({ where: { id: userId } });
    await prisma.$disconnect();
    await rm(temporaryDirectory, { recursive: true, force: true });
    if (shutdownFailure) throw shutdownFailure;
  }
});
