import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { spawn, type ChildProcess } from "node:child_process";
import {
  mkdtemp,
  readFile,
  readdir,
  rm,
  symlink,
  stat,
  unlink,
  writeFile,
} from "node:fs/promises";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { request as httpRequest } from "node:http";
import { createStorageNodeAuthHeaders, errorCode } from "./native-storage-node-runtime.js";
import { objectIdFor, type ObjectMetadata } from "./native-object-store.js";
import test from "node:test";

test("replication errors retain bounded internal codes without exposing arbitrary messages", () => {
  assert.equal(errorCode(new Error("replication_http_422")), "replication_http_422");
  assert.equal(errorCode(new Error("replication_ack_invalid")), "replication_ack_invalid");
  assert.equal(errorCode(new Error("arbitrary_internal_detail")), "storage_operation_failed");
});

interface RunningNode {
  readonly child: ChildProcess;
  readonly exit: Promise<[number | null, NodeJS.Signals | null]>;
  readonly ready: Promise<number>;
  readonly diagnostics: () => string;
}

interface HttpResult {
  readonly statusCode: number;
  readonly headers: import("node:http").IncomingHttpHeaders;
  readonly body: Buffer;
}

interface ReplicationJobFile {
  readonly requestId: string;
  readonly objectId: string;
  readonly operation: "PUT" | "DELETE";
  readonly status: string;
  readonly generation: number;
  readonly fencingToken: number;
}

const applicationId = "00000000-0000-4000-8000-000000000001";

async function findFreePort(): Promise<number> {
  const { createServer } = await import("node:net");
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

function startNode(input: {
  readonly nodeId: string;
  readonly peerNodeId: string;
  readonly peerEndpoint: string;
  readonly port: number;
  readonly directory: string;
  readonly organizationId: string;
  readonly clientCredential: string;
  readonly peerCredential: string;
  readonly additionalPeers?: readonly {
    readonly nodeId: string;
    readonly endpoint: string;
  }[];
  readonly environment?: Readonly<Record<string, string>>;
}): RunningNode {
  const peers = [{
    nodeId: input.peerNodeId,
    endpoint: input.peerEndpoint,
    credential: input.peerCredential,
    organizationIds: [input.organizationId],
  }, ...(input.additionalPeers ?? []).map((peer) => ({
    ...peer,
    credential: input.peerCredential,
    organizationIds: [input.organizationId],
  }))];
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
        STORAGE_NODE_MINIMUM_REPLICAS: "2",
        STORAGE_NODE_MAX_RETRIES: "5",
        STORAGE_NODE_TIMEOUT_MS: "2000",
        STORAGE_NODE_CLIENT_CREDENTIAL: input.clientCredential,
        STORAGE_NODE_CLIENT_ORGANIZATIONS: JSON.stringify([input.organizationId]),
        STORAGE_NODE_PEERS: JSON.stringify(peers),
        STORAGE_NODE_ALLOW_HTTP_LOOPBACK_TESTS: "true",
        ...(input.environment ?? {}),
      },
    },
  );
  const exit = new Promise<[number | null, NodeJS.Signals | null]>((resolveExit, rejectExit) => {
    child.once("error", rejectExit);
    child.once("exit", (code, signal) => resolveExit([code, signal]));
  });
  let diagnostics = "";
  child.stderr?.on("data", (chunk: Buffer | string) => {
    diagnostics = `${diagnostics}${chunk.toString()}`.slice(-8_192);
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
    child.once("exit", (code, signal) => {
      lines.close();
      rejectReady(new Error(
        `Storage node exited before ready (${code ?? signal}): ${diagnostics}`,
      ));
    });
  });
  return { child, exit, ready, diagnostics: () => diagnostics };
}

async function stopNode(node: RunningNode): Promise<void> {
  if (node.child.exitCode !== null || node.child.signalCode !== null) return;
  node.child.kill("SIGTERM");
  let timeout: NodeJS.Timeout | undefined;
  try {
    await Promise.race([
      node.exit,
      new Promise<never>((_resolveTimeout, rejectTimeout) => {
        timeout = setTimeout(
          () => rejectTimeout(new Error(`Storage node did not stop: ${node.diagnostics()}`)),
          8_000,
        );
      }),
    ]);
  } finally {
    if (timeout) clearTimeout(timeout);
  }
}

async function send(
  port: number,
  method: string,
  path: string,
  headers: Record<string, string>,
  body: Buffer<ArrayBufferLike> = Buffer.alloc(0),
): Promise<HttpResult> {
  return new Promise((resolveResponse, rejectResponse) => {
    const request = httpRequest({
      host: "127.0.0.1",
      port,
      method,
      path,
      headers: { ...headers, "content-length": String(body.length) },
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
    request.once("error", rejectResponse);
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
  readonly body?: Buffer<ArrayBufferLike>;
  readonly metadataEncoded?: string;
  readonly replicationRequestId?: string;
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
    ...(input.metadataEncoded !== undefined
      ? { metadataEncoded: input.metadataEncoded }
      : {}),
    ...(input.replicationRequestId !== undefined
      ? { replicationRequestId: input.replicationRequestId }
      : {}),
  });
}

function objectMetadata(
  organizationId: string,
  tenantApplicationId: string,
  entry: string,
  body: Buffer,
  generation = 1,
  fencingToken = 1,
): ObjectMetadata {
  const entryHash = createHash("sha256").update(entry).digest("hex");
  return {
    version: 1,
    objectId: objectIdFor(organizationId, tenantApplicationId, entryHash),
    organizationId,
    applicationId: tenantApplicationId,
    entryHash,
    hostname: "cache.example.test",
    requestTarget: `/${entry}`,
    bodySha256: createHash("sha256").update(body).digest("hex"),
    bodyLength: body.length,
    generation,
    fencingToken,
    expiresAt: Date.now() + 60_000,
    state: "STORED",
  };
}

async function findReplicationJobFile(
  directory: string,
  objectId: string,
  operation: "PUT" | "DELETE",
): Promise<ReplicationJobFile | null> {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
    const parsed: unknown = JSON.parse(await readFile(join(directory, entry.name), "utf8"));
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      throw new Error("Replication job file must contain an object");
    }
    const job = parsed as Record<string, unknown>;
    if (job.objectId === objectId && job.operation === operation) {
      if (
        typeof job.requestId !== "string" ||
        typeof job.status !== "string" ||
        typeof job.generation !== "number" ||
        !Number.isSafeInteger(job.generation) ||
        typeof job.fencingToken !== "number" ||
        !Number.isSafeInteger(job.fencingToken)
      ) {
        throw new Error("Replication job file is missing required fields");
      }
      return {
        requestId: job.requestId,
        objectId,
        operation,
        status: job.status,
        generation: job.generation,
        fencingToken: job.fencingToken,
      };
    }
  }
  return null;
}

async function registerPeer(input: {
  readonly sourceNodeId: string;
  readonly targetNodeId: string;
  readonly targetPort: number;
  readonly organizationId: string;
  readonly peerCredential: string;
}): Promise<void> {
  const body = Buffer.from(JSON.stringify({
    nodeId: input.sourceNodeId,
    regionId: null,
    protocolVersion: 1,
  }));
  const path = "/v1/register";
  const response = await send(
    input.targetPort,
    "POST",
    path,
    authHeaders({
      method: "POST",
      path,
      sourceNodeId: input.sourceNodeId,
      targetNodeId: input.targetNodeId,
      credential: input.peerCredential,
      organizationId: input.organizationId,
      applicationId,
      body,
    }),
    body,
  );
  assert.equal(response.statusCode, 201, response.body.toString());
}

test("independent storage-node processes replicate and persist object bytes", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "novaedge-native-nodes-"));
  const directoryA = join(root, "node-a-volume");
  const directoryB = join(root, "node-b-volume");
  const directoryC = join(root, "node-c-volume");
  const nodeAId = randomUUID();
  const nodeBId = randomUUID();
  const nodeCId = randomUUID();
  const organizationId = randomUUID();
  const tenantApplicationId = randomUUID();
  const peerCredential = randomBytes(32).toString("base64url");
  const clientCredential = randomBytes(32).toString("base64url");
  const portA = await findFreePort();
  const portB = await findFreePort();
  const portC = await findFreePort();
  const endpointA = `http://127.0.0.1:${portA}/`;
  const endpointB = `http://127.0.0.1:${portB}/`;
  const endpointC = `http://127.0.0.1:${portC}/`;
  let nodeA: RunningNode | undefined;
  let nodeC: RunningNode | undefined;
  const runningNodes = new Set<RunningNode>();
  t.after(async () => {
    for (const node of runningNodes) await stopNode(node);
    await rm(root, { recursive: true, force: true });
  });

  nodeA = startNode({
    nodeId: nodeAId,
    peerNodeId: nodeBId,
    peerEndpoint: endpointB,
    port: portA,
    directory: directoryA,
    organizationId,
    clientCredential,
    peerCredential,
    additionalPeers: [{ nodeId: nodeCId, endpoint: endpointC }],
  });
  runningNodes.add(nodeA);
  const nodeB = startNode({
    nodeId: nodeBId,
    peerNodeId: nodeAId,
    peerEndpoint: endpointA,
    port: portB,
    directory: directoryB,
    organizationId,
    clientCredential,
    peerCredential,
    additionalPeers: [{ nodeId: nodeCId, endpoint: endpointC }],
  });
  runningNodes.add(nodeB);
  nodeC = startNode({
    nodeId: nodeCId,
    peerNodeId: nodeAId,
    peerEndpoint: endpointA,
    port: portC,
    directory: directoryC,
    organizationId,
    clientCredential,
    peerCredential,
    additionalPeers: [{ nodeId: nodeBId, endpoint: endpointB }],
  });
  runningNodes.add(nodeC);
  await Promise.all([nodeA.ready, nodeB.ready, nodeC.ready]);
  const identityPath = "/v1/identity";
  const replayHeaders = authHeaders({
    method: "GET",
    path: identityPath,
    sourceNodeId: "client",
    targetNodeId: nodeAId,
    credential: clientCredential,
    organizationId,
    applicationId: tenantApplicationId,
  });
  assert.equal((await send(portA, "GET", identityPath, replayHeaders)).statusCode, 200);
  assert.equal((await send(portA, "GET", identityPath, replayHeaders)).statusCode, 401);
  const invalidHmacHeaders = {
    ...authHeaders({
      method: "GET",
      path: identityPath,
      sourceNodeId: "client",
      targetNodeId: nodeAId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
    }),
    "x-storage-signature": "0".repeat(64),
  };
  assert.equal((await send(portA, "GET", identityPath, invalidHmacHeaders)).statusCode, 401);
  await registerPeer({
    sourceNodeId: nodeAId,
    targetNodeId: nodeBId,
    targetPort: portB,
    organizationId,
    peerCredential,
  });
  await registerPeer({
    sourceNodeId: nodeBId,
    targetNodeId: nodeAId,
    targetPort: portA,
    organizationId,
    peerCredential,
  });
  await registerPeer({
    sourceNodeId: nodeAId,
    targetNodeId: nodeCId,
    targetPort: portC,
    organizationId,
    peerCredential,
  });
  await registerPeer({
    sourceNodeId: nodeBId,
    targetNodeId: nodeCId,
    targetPort: portC,
    organizationId,
    peerCredential,
  });
  await registerPeer({
    sourceNodeId: nodeCId,
    targetNodeId: nodeAId,
    targetPort: portA,
    organizationId,
    peerCredential,
  });
  await registerPeer({
    sourceNodeId: nodeCId,
    targetNodeId: nodeBId,
    targetPort: portB,
    organizationId,
    peerCredential,
  });

  const nodeMembership = [nodeAId, nodeBId, nodeCId].sort();
  const configurationBody = (configuration: {
    version: number;
    replicationFactor: number;
    minimumReplicas: number;
    nodeMembership: string[];
  }): Buffer => Buffer.from(JSON.stringify({
    ...configuration,
    configurationHash: createHash("sha256").update(JSON.stringify({
      ...configuration,
      nodeMembership: [...configuration.nodeMembership].sort(),
    })).digest("hex"),
  }));
  const applyConfiguration = async (body: Buffer): Promise<HttpResult> => {
    const path = "/v1/config";
    return send(portA, "POST", path, authHeaders({
      method: "POST",
      path,
      sourceNodeId: nodeBId,
      targetNodeId: nodeAId,
      credential: peerCredential,
      organizationId,
      applicationId: tenantApplicationId,
      body,
    }), body);
  };
  const configV2 = {
    version: 2,
    replicationFactor: 2,
    minimumReplicas: 2,
    nodeMembership,
  };
  assert.equal((await applyConfiguration(configurationBody(configV2))).statusCode, 200);
  const readNodeConfig = async (
    port: number,
    targetNodeId: string,
    sourceNodeId: string,
  ): Promise<HttpResult> => {
    const path = "/v1/config";
    return send(port, "GET", path, authHeaders({
      method: "GET",
      path,
      sourceNodeId,
      targetNodeId,
      credential: peerCredential,
      organizationId,
      applicationId: tenantApplicationId,
    }));
  };
  for (const [port, targetId, sourceId] of [
    [portA, nodeAId, nodeBId],
    [portB, nodeBId, nodeAId],
    [portC, nodeCId, nodeAId],
  ] as const) {
    const result = await readNodeConfig(port, targetId, sourceId);
    assert.equal(result.statusCode, 200);
    const active = JSON.parse(result.body.toString()) as {
      version: number;
      configurationHash: string;
      minimumReplicas: number;
    };
    assert.equal(active.version, 2);
    assert.equal(active.configurationHash, JSON.parse(configurationBody(configV2).toString()).configurationHash);
    assert.equal(active.minimumReplicas, 2);
  }
  await stopNode(nodeC!);
  const partialRollout = await applyConfiguration(configurationBody({
    ...configV2,
    version: 3,
    minimumReplicas: 1,
  }));
  assert.equal(partialRollout.statusCode, 503);
  const partialResult = JSON.parse(partialRollout.body.toString()) as {
    status: string;
    configurationVersion: number;
    minimumReplicas: number;
    failedNodes: string[];
    rollbackFailedNodes: string[];
  };
  assert.equal(partialResult.status, "PARTIAL_ROLLBACK");
  assert.equal(partialResult.configurationVersion, 4);
  assert.equal(partialResult.minimumReplicas, 2);
  assert.deepEqual(partialResult.failedNodes, [nodeCId]);
  assert.deepEqual(partialResult.rollbackFailedNodes, [nodeCId]);
  const rolledBackPeer = await readNodeConfig(portB, nodeBId, nodeAId);
  assert.equal(rolledBackPeer.statusCode, 200);
  assert.equal(JSON.parse(rolledBackPeer.body.toString()).version, 4);
  nodeC = startNode({
    nodeId: nodeCId,
    peerNodeId: nodeAId,
    peerEndpoint: endpointA,
    port: portC,
    directory: directoryC,
    organizationId,
    clientCredential,
    peerCredential,
    additionalPeers: [{ nodeId: nodeBId, endpoint: endpointB }],
  });
  runningNodes.add(nodeC);
  await nodeC.ready;
  await registerPeer({
    sourceNodeId: nodeCId,
    targetNodeId: nodeAId,
    targetPort: portA,
    organizationId,
    peerCredential,
  });
  const recoveredCConfig = await readNodeConfig(portC, nodeCId, nodeAId);
  assert.equal(recoveredCConfig.statusCode, 200);
  assert.equal(JSON.parse(recoveredCConfig.body.toString()).version, 2);
  const reconciledRollout = await applyConfiguration(configurationBody({
    ...configV2,
    version: 5,
    minimumReplicas: 2,
  }));
  assert.equal(reconciledRollout.statusCode, 200);
  for (const [port, targetId, sourceId] of [
    [portA, nodeAId, nodeBId],
    [portB, nodeBId, nodeAId],
    [portC, nodeCId, nodeAId],
  ] as const) {
    const result = await readNodeConfig(port, targetId, sourceId);
    assert.equal(result.statusCode, 200);
    const active = JSON.parse(result.body.toString()) as {
      version: number;
      configurationHash: string;
      minimumReplicas: number;
    };
    assert.equal(active.version, 5);
    assert.equal(active.configurationHash, JSON.parse(configurationBody({
      ...configV2,
      version: 5,
      minimumReplicas: 2,
    }).toString()).configurationHash);
    assert.equal(active.minimumReplicas, 2);
  }
  assert.equal((await applyConfiguration(configurationBody({
    ...configV2,
    version: 1,
  }))).statusCode, 409);
  assert.equal((await applyConfiguration(configurationBody({
    ...configV2,
    minimumReplicas: 1,
  }))).statusCode, 409);
  const unauthorizedConfiguration = Buffer.from(JSON.stringify(configV2));
  assert.equal((await send(portA, "POST", "/v1/config", authHeaders({
    method: "POST",
    path: "/v1/config",
    sourceNodeId: "client",
    targetNodeId: nodeAId,
    credential: clientCredential,
    organizationId,
    applicationId: tenantApplicationId,
    body: unauthorizedConfiguration,
  }), unauthorizedConfiguration)).statusCode, 403);

  const payload = randomBytes(2 * 1024 * 1024);
  const metadata = objectMetadata(
    organizationId,
    tenantApplicationId,
    "process-replication",
    payload,
  );
  const objectPath =
    `/v1/objects/${organizationId}/${tenantApplicationId}/${metadata.objectId}`;
  const encodedMetadata = Buffer.from(JSON.stringify(metadata)).toString("base64url");
  const uploadResponse = await send(
    portA,
    "POST",
    "/v1/objects",
    authHeaders({
      method: "POST",
      path: "/v1/objects",
      sourceNodeId: "client",
      targetNodeId: nodeAId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
      body: payload,
      metadataEncoded: encodedMetadata,
    }),
    payload,
  );
  assert.equal(uploadResponse.statusCode, 201, uploadResponse.body.toString());
  assert.match(uploadResponse.body.toString(), /"durability":"DURABLE"/u);
  const replicationJobFile = (await readdir(join(directoryA, "replication-jobs"))).find(
    (name) => name.endsWith(".json"),
  );
  assert.ok(replicationJobFile);
  const replicationJob = JSON.parse(
    await readFile(join(directoryA, "replication-jobs", replicationJobFile), "utf8"),
  ) as {
    requestId: string;
    objectId: string;
    generation: number;
    fencingToken: number;
    bodySha256: string;
    bodyLength: number;
  };
  const forgedAcknowledgement = Buffer.from(JSON.stringify({
    requestId: replicationJob.requestId,
    sourceNodeId: nodeAId,
    targetNodeId: nodeBId,
    organizationId: randomUUID(),
    applicationId: randomUUID(),
    objectId: replicationJob.objectId,
    generation: replicationJob.generation,
    fencingToken: replicationJob.fencingToken,
    bodySha256: replicationJob.bodySha256,
    bodyLength: replicationJob.bodyLength,
    acknowledgedAt: Date.now(),
  }));
  const acknowledgementPath = `/v1/replications/${replicationJob.requestId}/ack`;
  const forgedAckResponse = await send(
    portA,
    "POST",
    acknowledgementPath,
    authHeaders({
      method: "POST",
      path: acknowledgementPath,
      sourceNodeId: nodeBId,
      targetNodeId: nodeAId,
      credential: peerCredential,
      organizationId,
      applicationId: tenantApplicationId,
      body: forgedAcknowledgement,
    }),
    forgedAcknowledgement,
  );
  assert.equal(forgedAckResponse.statusCode, 409);

  const retrieveFromB = async (): Promise<HttpResult> => {
    const headers = authHeaders({
      method: "GET",
      path: objectPath,
      sourceNodeId: "client",
      targetNodeId: nodeBId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
    });
    return send(portB, "GET", objectPath, headers);
  };
  const retrieved = await retrieveFromB();
  assert.equal(retrieved.statusCode, 200);
  assert.equal(createHash("sha256").update(retrieved.body).digest("hex"), metadata.bodySha256);

  await stopNode(nodeA);
  runningNodes.delete(nodeA);
  nodeA = undefined;
  const afterSourceStop = await retrieveFromB();
  assert.equal(afterSourceStop.statusCode, 200);
  assert.deepEqual(afterSourceStop.body, payload);

  nodeA = startNode({
    nodeId: nodeAId,
    peerNodeId: nodeBId,
    peerEndpoint: endpointB,
    port: portA,
    directory: directoryA,
    organizationId,
    clientCredential,
    peerCredential,
    additionalPeers: [{ nodeId: nodeCId, endpoint: endpointC }],
  });
  runningNodes.add(nodeA);
  await nodeA.ready;
  const retrieveFromA = await send(
    portA,
    "GET",
    objectPath,
    authHeaders({
      method: "GET",
      path: objectPath,
      sourceNodeId: "client",
      targetNodeId: nodeAId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
    }),
  );
  assert.equal(retrieveFromA.statusCode, 200);
  assert.deepEqual(retrieveFromA.body, payload);

  const crossTenantPath =
    `/v1/objects/${randomUUID()}/${tenantApplicationId}/${metadata.objectId}`;
  const crossTenant = await send(
    portB,
    "GET",
    crossTenantPath,
    authHeaders({
      method: "GET",
      path: crossTenantPath,
      sourceNodeId: "client",
      targetNodeId: nodeBId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
    }),
  );
  assert.ok(crossTenant.statusCode === 400 || crossTenant.statusCode === 403);

  const otherApplicationId = randomUUID();
  const crossApplicationRead = await send(
    portA,
    "GET",
    objectPath,
    authHeaders({
      method: "GET",
      path: objectPath,
      sourceNodeId: "client",
      targetNodeId: nodeAId,
      credential: clientCredential,
      organizationId,
      applicationId: otherApplicationId,
    }),
  );
  assert.notEqual(crossApplicationRead.statusCode, 200);

  const foreignOrganizationId = randomUUID();
  const foreignOrganizationMetadata = objectMetadata(
    foreignOrganizationId,
    tenantApplicationId,
    "cross-organization-write",
    payload,
  );
  const foreignMetadataEncoded = Buffer.from(
    JSON.stringify(foreignOrganizationMetadata),
  ).toString("base64url");
  const crossOrganizationWrite = await send(
    portA,
    "POST",
    "/v1/objects",
    authHeaders({
      method: "POST",
      path: "/v1/objects",
      sourceNodeId: "client",
      targetNodeId: nodeAId,
      credential: clientCredential,
      organizationId: foreignOrganizationId,
      applicationId: tenantApplicationId,
      body: payload,
      metadataEncoded: foreignMetadataEncoded,
    }),
    payload,
  );
  assert.equal(crossOrganizationWrite.statusCode, 401);
  const foreignTombstone = {
    ...metadata,
    bodySha256: createHash("sha256").digest("hex"),
    bodyLength: 0,
    generation: metadata.generation + 1,
    fencingToken: metadata.fencingToken + 1,
    state: "DELETED" as const,
  };
  const crossOrganizationDeletePath =
    `/v1/objects/${organizationId}/${tenantApplicationId}/${metadata.objectId}`;
  const crossOrganizationDelete = await send(
    portA,
    "DELETE",
    crossOrganizationDeletePath,
    authHeaders({
      method: "DELETE",
      path: crossOrganizationDeletePath,
      sourceNodeId: "client",
      targetNodeId: nodeAId,
      credential: clientCredential,
      organizationId: foreignOrganizationId,
      applicationId: tenantApplicationId,
      metadataEncoded: Buffer.from(JSON.stringify(foreignTombstone)).toString("base64url"),
    }),
  );
  assert.equal(crossOrganizationDelete.statusCode, 401);
  const stillOwnedObject = await send(
    portA,
    "GET",
    objectPath,
    authHeaders({
      method: "GET",
      path: objectPath,
      sourceNodeId: "client",
      targetNodeId: nodeAId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
    }),
  );
  assert.equal(stillOwnedObject.statusCode, 200);
  assert.deepEqual(stillOwnedObject.body, payload);

  const traversalPath =
    `/v1/objects/${organizationId}/${tenantApplicationId}/..%2f..%2fetc%2fpasswd`;
  const traversal = await send(
    portB,
    "GET",
    traversalPath,
    authHeaders({
      method: "GET",
      path: traversalPath,
      sourceNodeId: "client",
      targetNodeId: nodeBId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
    }),
  );
  assert.notEqual(traversal.statusCode, 200);

  const corruptDirectory = join(
    directoryB,
    "objects",
    organizationId,
    tenantApplicationId,
    metadata.objectId,
  );
  const bodyName = (await readdir(corruptDirectory)).find((name) => name.endsWith(".blob"));
  assert.ok(bodyName);
  await writeFile(join(corruptDirectory, bodyName), "corrupt");
  const verifyPath = `${objectPath}/verify`;
  const verify = await send(
    portB,
    "GET",
    verifyPath,
    authHeaders({
      method: "GET",
      path: verifyPath,
      sourceNodeId: "client",
      targetNodeId: nodeBId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
    }),
  );
  assert.equal(verify.statusCode, 422);
  const symlinkTarget = join(root, "outside-object-body");
  await writeFile(symlinkTarget, payload);
  const bodyPath = join(corruptDirectory, bodyName);
  await unlink(bodyPath);
  await symlink(symlinkTarget, bodyPath);
  const symlinkVerify = await send(
    portB,
    "GET",
    verifyPath,
    authHeaders({
      method: "GET",
      path: verifyPath,
      sourceNodeId: "client",
      targetNodeId: nodeBId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
    }),
  );
  assert.equal(symlinkVerify.statusCode, 422);
  await unlink(bodyPath);
  await writeFile(bodyPath, payload, { mode: 0o600 });

  const staleMetadata = objectMetadata(
    organizationId,
    tenantApplicationId,
    "process-replication",
    payload,
    0,
    0,
  );
  const staleEncoded = Buffer.from(JSON.stringify(staleMetadata)).toString("base64url");
  const stale = await send(
    portA,
    "POST",
    "/v1/objects",
    authHeaders({
      method: "POST",
      path: "/v1/objects",
      sourceNodeId: "client",
      targetNodeId: nodeAId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
      body: payload,
      metadataEncoded: staleEncoded,
    }),
    payload,
  );
  assert.equal(stale.statusCode, 409);

  const deleteBody = Buffer.from("offline destination delete fixture");
  const deleteMetadata = objectMetadata(
    organizationId,
    tenantApplicationId,
    "offline-destination-delete",
    deleteBody,
  );
  const deleteObjectPath =
    `/v1/objects/${organizationId}/${tenantApplicationId}/${deleteMetadata.objectId}`;
  const deleteUpload = await send(
    portA,
    "POST",
    "/v1/objects",
    authHeaders({
      method: "POST",
      path: "/v1/objects",
      sourceNodeId: "client",
      targetNodeId: nodeAId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
      body: deleteBody,
      metadataEncoded: Buffer.from(JSON.stringify(deleteMetadata)).toString("base64url"),
    }),
    deleteBody,
  );
  assert.equal(deleteUpload.statusCode, 201, deleteUpload.body.toString());
  const deleteUploadStatus = JSON.parse(deleteUpload.body.toString()) as {
    durability: string;
    replicaCount: number;
    minimumReplicaCount: number;
  };
  assert.equal(deleteUploadStatus.durability, "DURABLE");
  assert.equal(deleteUploadStatus.replicaCount, 2);
  assert.equal(deleteUploadStatus.minimumReplicaCount, 2);
  const replicaBeforeDelete = await send(
    portB,
    "GET",
    deleteObjectPath,
    authHeaders({
      method: "GET",
      path: deleteObjectPath,
      sourceNodeId: "client",
      targetNodeId: nodeBId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
    }),
  );
  assert.equal(replicaBeforeDelete.statusCode, 200);
  assert.deepEqual(replicaBeforeDelete.body, deleteBody);

  await stopNode(nodeB);
  runningNodes.delete(nodeB);
  const deleteTombstone: ObjectMetadata = {
    ...deleteMetadata,
    bodySha256: createHash("sha256").digest("hex"),
    bodyLength: 0,
    generation: deleteMetadata.generation + 1,
    fencingToken: deleteMetadata.fencingToken + 1,
    expiresAt: Date.now() + 1_000,
    state: "DELETED",
  };
  const deleteResponse = await send(
    portA,
    "DELETE",
    deleteObjectPath,
    authHeaders({
      method: "DELETE",
      path: deleteObjectPath,
      sourceNodeId: "client",
      targetNodeId: nodeAId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
      metadataEncoded: Buffer.from(JSON.stringify(deleteTombstone)).toString("base64url"),
    }),
  );
  assert.equal(deleteResponse.statusCode, 202, deleteResponse.body.toString());
  assert.match(deleteResponse.body.toString(), /DELETE_PROPAGATING/u);
  const sourceDeletedObject = await send(
    portA,
    "GET",
    deleteObjectPath,
    authHeaders({
      method: "GET",
      path: deleteObjectPath,
      sourceNodeId: "client",
      targetNodeId: nodeAId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
    }),
  );
  assert.equal(sourceDeletedObject.statusCode, 404);
  const sourceTombstonePath = join(
    directoryA,
    "objects",
    organizationId,
    tenantApplicationId,
    deleteMetadata.objectId,
    "current.json",
  );
  const persistedSourceTombstone = JSON.parse(
    await readFile(sourceTombstonePath, "utf8"),
  ) as ObjectMetadata;
  assert.equal(persistedSourceTombstone.state, "DELETED");
  assert.equal(persistedSourceTombstone.generation, deleteTombstone.generation);

  nodeA.child.kill("SIGKILL");
  const [, deleteSourceSignal] = await nodeA.exit;
  assert.equal(deleteSourceSignal, "SIGKILL");
  runningNodes.delete(nodeA);
  nodeA = undefined;
  nodeA = startNode({
    nodeId: nodeAId,
    peerNodeId: nodeBId,
    peerEndpoint: endpointB,
    port: portA,
    directory: directoryA,
    organizationId,
    clientCredential,
    peerCredential,
    additionalPeers: [{ nodeId: nodeCId, endpoint: endpointC }],
  });
  runningNodes.add(nodeA);
  await nodeA.ready;
  const unacknowledgedDelete = await findReplicationJobFile(
    join(directoryA, "replication-jobs"),
    deleteMetadata.objectId,
    "DELETE",
  );
  assert.ok(unacknowledgedDelete);
  assert.notEqual(unacknowledgedDelete.status, "ACKNOWLEDGED");

  const nodeBAfterDelete = startNode({
    nodeId: nodeBId,
    peerNodeId: nodeAId,
    peerEndpoint: endpointA,
    port: portB,
    directory: directoryB,
    organizationId,
    clientCredential,
    peerCredential,
    additionalPeers: [{ nodeId: nodeCId, endpoint: endpointC }],
  });
  runningNodes.add(nodeBAfterDelete);
  await nodeBAfterDelete.ready;
  await Promise.all([
    registerPeer({
      sourceNodeId: nodeAId,
      targetNodeId: nodeBId,
      targetPort: portB,
      organizationId,
      peerCredential,
    }),
    registerPeer({
      sourceNodeId: nodeBId,
      targetNodeId: nodeAId,
      targetPort: portA,
      organizationId,
      peerCredential,
    }),
  ]);
  const deleteAckDeadline = Date.now() + 20_000;
  let acknowledgedDelete = await findReplicationJobFile(
    join(directoryA, "replication-jobs"),
    deleteMetadata.objectId,
    "DELETE",
  );
  while (
    acknowledgedDelete?.status !== "ACKNOWLEDGED" &&
    Date.now() < deleteAckDeadline
  ) {
    await delay(100);
    acknowledgedDelete = await findReplicationJobFile(
      join(directoryA, "replication-jobs"),
      deleteMetadata.objectId,
      "DELETE",
    );
  }
  assert.ok(acknowledgedDelete);
  assert.equal(acknowledgedDelete.status, "ACKNOWLEDGED");
  const destinationObjectDirectory = join(
    directoryB,
    "objects",
    organizationId,
    tenantApplicationId,
    deleteMetadata.objectId,
  );
  const destinationTombstonePath = join(destinationObjectDirectory, "current.json");
  const persistedDestinationTombstone = JSON.parse(
    await readFile(destinationTombstonePath, "utf8"),
  ) as ObjectMetadata;
  assert.equal(persistedDestinationTombstone.state, "DELETED");
  assert.equal(persistedDestinationTombstone.generation, deleteTombstone.generation);
  assert.deepEqual(
    (await readdir(destinationObjectDirectory)).filter((name) => name.endsWith(".blob")),
    [],
  );

  const duplicateDelete = await send(
    portB,
    "DELETE",
    deleteObjectPath,
    authHeaders({
      method: "DELETE",
      path: deleteObjectPath,
      sourceNodeId: nodeAId,
      targetNodeId: nodeBId,
      credential: peerCredential,
      organizationId,
      applicationId: tenantApplicationId,
      metadataEncoded: Buffer.from(JSON.stringify(deleteTombstone)).toString("base64url"),
      replicationRequestId: acknowledgedDelete.requestId,
    }),
  );
  assert.equal(duplicateDelete.statusCode, 200, duplicateDelete.body.toString());
  const delayedStaleReplication = await send(
    portB,
    "PUT",
    deleteObjectPath,
    authHeaders({
      method: "PUT",
      path: deleteObjectPath,
      sourceNodeId: nodeAId,
      targetNodeId: nodeBId,
      credential: peerCredential,
      organizationId,
      applicationId: tenantApplicationId,
      body: deleteBody,
      metadataEncoded: Buffer.from(JSON.stringify(deleteMetadata)).toString("base64url"),
      replicationRequestId: randomUUID(),
    }),
    deleteBody,
  );
  assert.equal(delayedStaleReplication.statusCode, 409);
  const deletedAfterStaleReplication = await send(
    portB,
    "GET",
    deleteObjectPath,
    authHeaders({
      method: "GET",
      path: deleteObjectPath,
      sourceNodeId: "client",
      targetNodeId: nodeBId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
    }),
  );
  assert.equal(deletedAfterStaleReplication.statusCode, 404);

  await delay(Math.max(0, deleteTombstone.expiresAt - Date.now() + 10));
  await stopNode(nodeBAfterDelete);
  runningNodes.delete(nodeBAfterDelete);
  const nodeBAfterTombstoneRestart = startNode({
    nodeId: nodeBId,
    peerNodeId: nodeAId,
    peerEndpoint: endpointA,
    port: portB,
    directory: directoryB,
    organizationId,
    clientCredential,
    peerCredential,
    additionalPeers: [{ nodeId: nodeCId, endpoint: endpointC }],
  });
  runningNodes.add(nodeBAfterTombstoneRestart);
  await nodeBAfterTombstoneRestart.ready;
  const retainedDestinationTombstone = JSON.parse(
    await readFile(destinationTombstonePath, "utf8"),
  ) as ObjectMetadata;
  assert.equal(retainedDestinationTombstone.state, "DELETED");
  assert.equal(retainedDestinationTombstone.generation, deleteTombstone.generation);
  assert.ok(retainedDestinationTombstone.expiresAt <= Date.now());
  assert.equal(
    (await send(
      portB,
      "GET",
      deleteObjectPath,
      authHeaders({
        method: "GET",
        path: deleteObjectPath,
        sourceNodeId: "client",
        targetNodeId: nodeBId,
        credential: clientCredential,
        organizationId,
        applicationId: tenantApplicationId,
      }),
    )).statusCode,
    404,
  );

  const persistedIdentity = JSON.parse(
    await readFile(join(directoryA, "node-identity.json"), "utf8"),
  ) as { nodeId: string };
  assert.equal(persistedIdentity.nodeId, nodeAId);
  const persistedConfiguration = JSON.parse(
    await readFile(join(directoryA, "storage-config.json"), "utf8"),
  ) as { version: number; configurationHash: string };
  assert.equal(persistedConfiguration.version, 5);
  assert.equal(
    persistedConfiguration.configurationHash,
    createHash("sha256").update(JSON.stringify({
      ...configV2,
      version: 5,
    })).digest("hex"),
  );
  assert.notEqual(directoryA, directoryB);

  const interruptedPayload = randomBytes(8 * 1024 * 1024);
  const interruptedMetadata = objectMetadata(
    organizationId,
    tenantApplicationId,
    "source-killed-during-upload",
    interruptedPayload,
  );
  const interruptedPath =
    `/v1/objects/${organizationId}/${tenantApplicationId}/${interruptedMetadata.objectId}`;
  const interruptedMetadataEncoded = Buffer.from(
    JSON.stringify(interruptedMetadata),
  ).toString("base64url");
  const uploadRequest = httpRequest({
    host: "127.0.0.1",
    port: portA,
    method: "POST",
    path: "/v1/objects",
    headers: {
      ...authHeaders({
        method: "POST",
        path: "/v1/objects",
        sourceNodeId: "client",
        targetNodeId: nodeAId,
        credential: clientCredential,
        organizationId,
        applicationId: tenantApplicationId,
        body: interruptedPayload,
        metadataEncoded: interruptedMetadataEncoded,
      }),
      "content-length": String(interruptedPayload.length),
    },
  });
  const interruptedRequestClosed = new Promise<void>((resolveRequest) => {
    uploadRequest.once("error", () => resolveRequest());
    uploadRequest.once("response", (response) => {
      response.resume();
      response.once("end", () => resolveRequest());
    });
  });
  uploadRequest.write(interruptedPayload.subarray(0, 512 * 1024));
  const interruptedDirectory = join(
    directoryA,
    "objects",
    organizationId,
    tenantApplicationId,
    interruptedMetadata.objectId,
  );
  let observedTemporaryBytes = 0;
  for (let attempt = 0; attempt < 200 && observedTemporaryBytes === 0; attempt += 1) {
    for (const name of await readdir(interruptedDirectory).catch(() => [])) {
      if (!/^\.upload-[0-9a-f-]{36}\.tmp$/u.test(name)) continue;
      observedTemporaryBytes = (await stat(join(interruptedDirectory, name))).size;
      if (observedTemporaryBytes > 0) break;
    }
    if (observedTemporaryBytes === 0) await delay(10);
  }
  assert.ok(observedTemporaryBytes > 0, "source node did not receive interrupted upload bytes");
  nodeA!.child.kill("SIGKILL");
  const [, sourceSignal] = await nodeA!.exit;
  assert.equal(sourceSignal, "SIGKILL");
  runningNodes.delete(nodeA!);
  nodeA = undefined;
  uploadRequest.destroy();
  await interruptedRequestClosed;
  nodeA = startNode({
    nodeId: nodeAId,
    peerNodeId: nodeBId,
    peerEndpoint: endpointB,
    port: portA,
    directory: directoryA,
    organizationId,
    clientCredential,
    peerCredential,
    additionalPeers: [{ nodeId: nodeCId, endpoint: endpointC }],
  });
  runningNodes.add(nodeA);
  await nodeA.ready;
  const interruptedObjectRead = await send(
    portA,
    "GET",
    interruptedPath,
    authHeaders({
      method: "GET",
      path: interruptedPath,
      sourceNodeId: "client",
      targetNodeId: nodeAId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
    }),
  );
  assert.equal(interruptedObjectRead.statusCode, 404);
  assert.deepEqual(
    (await readdir(interruptedDirectory)).filter((name) =>
      /^\.upload-[0-9a-f-]{36}\.tmp$/u.test(name),
    ),
    [],
  );
  const visibleOriginalAfterCrash = await send(
    portA,
    "GET",
    objectPath,
    authHeaders({
      method: "GET",
      path: objectPath,
      sourceNodeId: "client",
      targetNodeId: nodeAId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
    }),
  );
  assert.equal(visibleOriginalAfterCrash.statusCode, 200);
  assert.deepEqual(visibleOriginalAfterCrash.body, payload);
});

async function waitForValue<T>(
  label: string,
  timeoutMs: number,
  probe: () => Promise<T | null>,
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let lastError: unknown;
  while (Date.now() < deadline) {
    try {
      const value = await probe();
      if (value !== null && value !== undefined) return value;
    } catch (error) {
      lastError = error;
    }
    await delay(50);
  }
  throw new Error(
    `Timed out waiting for ${label}${lastError ? `: ${lastError instanceof Error ? lastError.message : "unknown error"}` : ""}`,
  );
}

function storageConfigBody(configuration: {
  version: number;
  replicationFactor: number;
  minimumReplicas: number;
  nodeMembership: string[];
}): Buffer {
  return Buffer.from(JSON.stringify({
    ...configuration,
    configurationHash: createHash("sha256").update(JSON.stringify({
      ...configuration,
      nodeMembership: [...configuration.nodeMembership].sort(),
    })).digest("hex"),
  }));
}

async function readPersistedConfigVersion(directory: string): Promise<number | null> {
  try {
    const parsed = JSON.parse(
      await readFile(join(directory, "storage-config.json"), "utf8"),
    ) as { version?: unknown; configurationHash?: unknown };
    assert.equal(typeof parsed.version, "number");
    assert.equal(typeof parsed.configurationHash, "string");
    assert.match(parsed.configurationHash as string, /^[a-f0-9]{64}$/u);
    return parsed.version as number;
  } catch (error) {
    if (
      error !== null &&
      typeof error === "object" &&
      "code" in error &&
      error.code === "ENOENT"
    ) return null;
    throw error;
  }
}

test("tombstone garbage collection respects acknowledgements, grace, corruption and crash recovery", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "novaedge-native-gc-"));
  const directoryA = join(root, "node-a-volume");
  const directoryB = join(root, "node-b-volume");
  const nodeAId = randomUUID();
  const nodeBId = randomUUID();
  const organizationId = randomUUID();
  const tenantApplicationId = randomUUID();
  const peerCredential = randomBytes(32).toString("base64url");
  const clientCredential = randomBytes(32).toString("base64url");
  const portA = await findFreePort();
  const portB = await findFreePort();
  const endpointA = `http://127.0.0.1:${portA}/`;
  const endpointB = `http://127.0.0.1:${portB}/`;
  const runningNodes = new Set<RunningNode>();
  t.after(async () => {
    for (const node of runningNodes) await stopNode(node);
    await rm(root, { recursive: true, force: true });
  });
  const gcEnvironment = {
    STORAGE_NODE_TOMBSTONE_GC_GRACE_MS: "1500",
    STORAGE_NODE_TOMBSTONE_GC_INTERVAL_MS: "200",
    STORAGE_NODE_TOMBSTONE_GC_BATCH_SIZE: "10",
  };
  const startA = (environment: Record<string, string> = gcEnvironment) => {
    const node = startNode({
      nodeId: nodeAId,
      peerNodeId: nodeBId,
      peerEndpoint: endpointB,
      port: portA,
      directory: directoryA,
      organizationId,
      clientCredential,
      peerCredential,
      environment,
    });
    runningNodes.add(node);
    return node;
  };
  let nodeB = startNode({
    nodeId: nodeBId,
    peerNodeId: nodeAId,
    peerEndpoint: endpointA,
    port: portB,
    directory: directoryB,
    organizationId,
    clientCredential,
    peerCredential,
    environment: gcEnvironment,
  });
  runningNodes.add(nodeB);
  let nodeA = startA();
  await Promise.all([nodeA.ready, nodeB.ready]);
  await registerPeer({ sourceNodeId: nodeAId, targetNodeId: nodeBId, targetPort: portB, organizationId, peerCredential });
  await registerPeer({ sourceNodeId: nodeBId, targetNodeId: nodeAId, targetPort: portA, organizationId, peerCredential });

  const uploadAndDelete = async (entry: string): Promise<{ objectId: string; generation: number; tombstone: ObjectMetadata }> => {
    const body = Buffer.from(`gc-fixture-${entry}`);
    const metadata = objectMetadata(organizationId, tenantApplicationId, entry, body);
    const upload = await send(portA, "POST", "/v1/objects", authHeaders({
      method: "POST",
      path: "/v1/objects",
      sourceNodeId: "client",
      targetNodeId: nodeAId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
      body,
      metadataEncoded: Buffer.from(JSON.stringify(metadata)).toString("base64url"),
    }), body);
    assert.ok(
      upload.statusCode === 201 || upload.statusCode === 202,
      upload.body.toString(),
    );
    const tombstone: ObjectMetadata = {
      ...metadata,
      bodySha256: createHash("sha256").digest("hex"),
      bodyLength: 0,
      generation: metadata.generation + 1,
      fencingToken: metadata.fencingToken + 1,
      expiresAt: Date.now() + 60_000,
      state: "DELETED",
    };
    const objectPath = `/v1/objects/${organizationId}/${tenantApplicationId}/${metadata.objectId}`;
    const deleted = await send(portA, "DELETE", objectPath, authHeaders({
      method: "DELETE",
      path: objectPath,
      sourceNodeId: "client",
      targetNodeId: nodeAId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
      metadataEncoded: Buffer.from(JSON.stringify(tombstone)).toString("base64url"),
    }));
    assert.equal(deleted.statusCode, 202, deleted.body.toString());
    return { objectId: metadata.objectId, generation: metadata.generation, tombstone };
  };
  const objectDirectoryFor = (objectId: string) =>
    join(directoryA, "objects", organizationId, tenantApplicationId, objectId);
  const waitForDeleteAck = async (objectId: string): Promise<ReplicationJobFile> =>
    waitForValue("delete acknowledgement", 15_000, async () => {
      const job = await findReplicationJobFile(
        join(directoryA, "replication-jobs"),
        objectId,
        "DELETE",
      );
      return job?.status === "ACKNOWLEDGED" ? job : null;
    });
  const metricsText = async (): Promise<string> => {
    const result = await send(portA, "GET", "/v1/metrics", authHeaders({
      method: "GET",
      path: "/v1/metrics",
      sourceNodeId: "client",
      targetNodeId: nodeAId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
    }));
    assert.equal(result.statusCode, 200, result.body.toString());
    return result.body.toString();
  };

  // 1. All replicas acknowledge; grace period delays collection, then the
  //    tombstone is collected while the watermark prevents resurrection.
  const first = await uploadAndDelete("gc-main");
  await waitForDeleteAck(first.objectId);
  const firstDirectory = objectDirectoryFor(first.objectId);
  assert.ok(
    await stat(join(firstDirectory, "current.json")).then(() => true, () => false),
    "tombstone must survive inside the grace period",
  );
  await waitForValue("tombstone collection", 15_000, async () => {
    const exists = await stat(join(firstDirectory, "current.json")).then(() => true, () => false);
    return exists ? null : true;
  });
  const watermark = JSON.parse(await readFile(join(firstDirectory, "watermark.json"), "utf8")) as {
    state: string;
    generation: number;
  };
  assert.equal(watermark.state, "DELETED");
  assert.equal(watermark.generation, first.tombstone.generation);
  assert.match(await metricsText(), /novaedge_native_tombstone_gc_collected_total\{node_id="[^"]+"\} [1-9]/u);

  // Delayed stale PUT (generation 1) must not resurrect the object.
  const staleBody = Buffer.from("gc-fixture-gc-main");
  const staleMetadata = objectMetadata(organizationId, tenantApplicationId, "gc-main", staleBody);
  const stalePut = await send(portA, "POST", "/v1/objects", authHeaders({
    method: "POST",
    path: "/v1/objects",
    sourceNodeId: "client",
    targetNodeId: nodeAId,
    credential: clientCredential,
    organizationId,
    applicationId: tenantApplicationId,
    body: staleBody,
    metadataEncoded: Buffer.from(JSON.stringify(staleMetadata)).toString("base64url"),
  }), staleBody);
  assert.equal(stalePut.statusCode, 409);
  const readAfterGc = await send(
    portA,
    "GET",
    `/v1/objects/${organizationId}/${tenantApplicationId}/${first.objectId}`,
    authHeaders({
      method: "GET",
      path: `/v1/objects/${organizationId}/${tenantApplicationId}/${first.objectId}`,
      sourceNodeId: "client",
      targetNodeId: nodeAId,
      credential: clientCredential,
      organizationId,
      applicationId: tenantApplicationId,
    }),
  );
  assert.equal(readAfterGc.statusCode, 404);

  // 2. Corrupted acknowledgement evidence aborts the sweep fail-closed:
  //    the tombstone is retained until the evidence is restored.
  const second = await uploadAndDelete("gc-corrupt-evidence");
  const secondAck = await waitForDeleteAck(second.objectId);
  const deleteJobPath = join(directoryA, "replication-jobs", `${secondAck.requestId}.json`);
  const originalJobFile = await readFile(deleteJobPath, "utf8");
  await writeFile(deleteJobPath, "not-json");
  await delay(900);
  const secondDirectory = objectDirectoryFor(second.objectId);
  assert.ok(
    await stat(join(secondDirectory, "current.json")).then(() => true, () => false),
    "tombstone must be retained when collection evidence is unavailable",
  );
  assert.match(await metricsText(), /novaedge_native_tombstone_gc_failures_total\{node_id="[^"]+"\} [1-9]/u);
  await writeFile(deleteJobPath, originalJobFile);
  await waitForValue("collection after evidence restore", 15_000, async () => {
    const exists = await stat(join(secondDirectory, "current.json")).then(() => true, () => false);
    return exists ? null : true;
  });

  // 3. Offline peer blocks collection; a crash with a persisted GC intent
  //    aborting recovery must retain the tombstone.
  await stopNode(nodeB);
  runningNodes.delete(nodeB);
  const third = await uploadAndDelete("gc-offline-peer");
  const thirdDirectory = objectDirectoryFor(third.objectId);
  await delay(700);
  assert.ok(
    await stat(join(thirdDirectory, "current.json")).then(() => true, () => false),
    "tombstone must be retained while an eligible peer has not acknowledged",
  );
  await writeFile(
    join(directoryA, "gc-intent", `${third.objectId}.json`),
    JSON.stringify({
      version: 1,
      organizationId,
      applicationId: tenantApplicationId,
      objectId: third.objectId,
      generation: third.tombstone.generation,
      fencingToken: third.tombstone.fencingToken,
      createdAt: Date.now(),
    }),
  );
  nodeA.child.kill("SIGKILL");
  const [, gcSignal] = await nodeA.exit;
  assert.equal(gcSignal, "SIGKILL");
  runningNodes.delete(nodeA);
  nodeA = startA({
    STORAGE_NODE_TOMBSTONE_GC_GRACE_MS: "0",
    STORAGE_NODE_TOMBSTONE_GC_INTERVAL_MS: "60000",
    STORAGE_NODE_TOMBSTONE_GC_BATCH_SIZE: "10",
  });
  await nodeA.ready;
  assert.ok(
    await stat(join(thirdDirectory, "current.json")).then(() => true, () => false),
    "aborted GC intent recovery must retain the unacknowledged tombstone",
  );
  await assert.rejects(stat(join(directoryA, "gc-intent", `${third.objectId}.json`)));

  // Peer rejoins, acknowledges; with the long interval there is no sweep,
  // so write a fresh intent and restart: recovery now collects safely.
  nodeB = startNode({
    nodeId: nodeBId,
    peerNodeId: nodeAId,
    peerEndpoint: endpointA,
    port: portB,
    directory: directoryB,
    organizationId,
    clientCredential,
    peerCredential,
    environment: gcEnvironment,
  });
  runningNodes.add(nodeB);
  await nodeB.ready;
  await registerPeer({ sourceNodeId: nodeAId, targetNodeId: nodeBId, targetPort: portB, organizationId, peerCredential });
  await registerPeer({ sourceNodeId: nodeBId, targetNodeId: nodeAId, targetPort: portA, organizationId, peerCredential });
  await waitForDeleteAck(third.objectId);
  await writeFile(
    join(directoryA, "gc-intent", `${third.objectId}.json`),
    JSON.stringify({
      version: 1,
      organizationId,
      applicationId: tenantApplicationId,
      objectId: third.objectId,
      generation: third.tombstone.generation,
      fencingToken: third.tombstone.fencingToken,
      createdAt: Date.now(),
    }),
  );
  nodeA.child.kill("SIGKILL");
  await nodeA.exit;
  runningNodes.delete(nodeA);
  nodeA = startA({
    STORAGE_NODE_TOMBSTONE_GC_GRACE_MS: "0",
    STORAGE_NODE_TOMBSTONE_GC_INTERVAL_MS: "60000",
    STORAGE_NODE_TOMBSTONE_GC_BATCH_SIZE: "10",
  });
  await nodeA.ready;
  assert.equal(
    await stat(join(thirdDirectory, "current.json")).then(() => true, () => false),
    false,
    "restart recovery must collect the fully acknowledged tombstone",
  );
  assert.ok(await stat(join(thirdDirectory, "watermark.json")));
});

test("configuration rollout crash recovery converges deterministically after coordinator SIGKILL", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "novaedge-native-config-crash-"));
  const directoryA = join(root, "node-a-volume");
  const directoryB = join(root, "node-b-volume");
  const directoryC = join(root, "node-c-volume");
  const nodeAId = randomUUID();
  const nodeBId = randomUUID();
  const nodeCId = randomUUID();
  const organizationId = randomUUID();
  const tenantApplicationId = randomUUID();
  const peerCredential = randomBytes(32).toString("base64url");
  const clientCredential = randomBytes(32).toString("base64url");
  const portA = await findFreePort();
  const portB = await findFreePort();
  const portC = await findFreePort();
  const endpointA = `http://127.0.0.1:${portA}/`;
  const endpointB = `http://127.0.0.1:${portB}/`;
  const endpointC = `http://127.0.0.1:${portC}/`;
  const runningNodes = new Set<RunningNode>();
  t.after(async () => {
    for (const node of runningNodes) {
      try { node.child.kill("SIGCONT"); } catch { /* already exited */ }
      await stopNode(node);
    }
    await rm(root, { recursive: true, force: true });
  });
  let nodeA = startNode({
    nodeId: nodeAId, peerNodeId: nodeBId, peerEndpoint: endpointB, port: portA,
    directory: directoryA, organizationId, clientCredential, peerCredential,
    additionalPeers: [{ nodeId: nodeCId, endpoint: endpointC }],
    environment: { STORAGE_NODE_TOMBSTONE_GC_INTERVAL_MS: "0" },
  });
  runningNodes.add(nodeA);
  const nodeB = startNode({
    nodeId: nodeBId, peerNodeId: nodeAId, peerEndpoint: endpointA, port: portB,
    directory: directoryB, organizationId, clientCredential, peerCredential,
    additionalPeers: [{ nodeId: nodeCId, endpoint: endpointC }],
    environment: { STORAGE_NODE_TOMBSTONE_GC_INTERVAL_MS: "0" },
  });
  runningNodes.add(nodeB);
  const nodeC = startNode({
    nodeId: nodeCId, peerNodeId: nodeAId, peerEndpoint: endpointA, port: portC,
    directory: directoryC, organizationId, clientCredential, peerCredential,
    additionalPeers: [{ nodeId: nodeBId, endpoint: endpointB }],
    environment: { STORAGE_NODE_TOMBSTONE_GC_INTERVAL_MS: "0" },
  });
  runningNodes.add(nodeC);
  await Promise.all([nodeA.ready, nodeB.ready, nodeC.ready]);
  await registerPeer({ sourceNodeId: nodeAId, targetNodeId: nodeBId, targetPort: portB, organizationId, peerCredential });
  await registerPeer({ sourceNodeId: nodeBId, targetNodeId: nodeAId, targetPort: portA, organizationId, peerCredential });
  await registerPeer({ sourceNodeId: nodeCId, targetNodeId: nodeAId, targetPort: portA, organizationId, peerCredential });
  await registerPeer({ sourceNodeId: nodeCId, targetNodeId: nodeBId, targetPort: portB, organizationId, peerCredential });

  const nodeMembership = [nodeAId, nodeBId, nodeCId].sort();
  const applyConfiguration = async (body: Buffer): Promise<HttpResult> => {
    const path = "/v1/config";
    return send(portA, "POST", path, authHeaders({
      method: "POST",
      path,
      sourceNodeId: nodeBId,
      targetNodeId: nodeAId,
      credential: peerCredential,
      organizationId,
      applicationId: tenantApplicationId,
      body,
    }), body);
  };
  const readNodeConfig = async (port: number, targetNodeId: string, sourceNodeId: string) => {
    const path = "/v1/config";
    const result = await send(port, "GET", path, authHeaders({
      method: "GET",
      path,
      sourceNodeId,
      targetNodeId,
      credential: peerCredential,
      organizationId,
      applicationId: tenantApplicationId,
    }));
    assert.equal(result.statusCode, 200, result.body.toString());
    return JSON.parse(result.body.toString()) as { version: number; configurationHash: string };
  };
  const restartCoordinator = async (): Promise<RunningNode> => {
    const restarted = startNode({
      nodeId: nodeAId, peerNodeId: nodeBId, peerEndpoint: endpointB, port: portA,
      directory: directoryA, organizationId, clientCredential, peerCredential,
      additionalPeers: [{ nodeId: nodeCId, endpoint: endpointC }],
      environment: { STORAGE_NODE_TOMBSTONE_GC_INTERVAL_MS: "0" },
    });
    runningNodes.add(restarted);
    await restarted.ready;
    return restarted;
  };
  const journalPath = join(directoryA, "storage-config-transaction.json");

  // Window W1: peer B installs v2, coordinator A is SIGKILLed before its
  // own install; C is frozen so the fan-out cannot complete.
  nodeC.child.kill("SIGSTOP");
  const rolloutPromise = applyConfiguration(storageConfigBody({
    version: 2,
    replicationFactor: 2,
    minimumReplicas: 1,
    nodeMembership,
  })).catch(() => null);
  await waitForValue("peer B installed v2", 15_000, async () => {
    const version = await readPersistedConfigVersion(directoryB);
    return version === 2 ? version : null;
  });
  nodeA.child.kill("SIGKILL");
  const [, attemptSignal] = await nodeA.exit;
  assert.equal(attemptSignal, "SIGKILL");
  runningNodes.delete(nodeA);
  await rolloutPromise;
  const journalDuringAttempt = JSON.parse(await readFile(journalPath, "utf8")) as {
    phase: string;
    attempted: { version: number };
  };
  assert.equal(journalDuringAttempt.phase, "ATTEMPTING");
  assert.equal(journalDuringAttempt.attempted.version, 2);
  assert.equal(await readPersistedConfigVersion(directoryA), null);
  nodeC.child.kill("SIGCONT");
  nodeA = await restartCoordinator();
  for (const [port, targetId, sourceId] of [
    [portA, nodeAId, nodeBId],
    [portB, nodeBId, nodeAId],
    [portC, nodeCId, nodeAId],
  ] as const) {
    const active = await readNodeConfig(port, targetId, sourceId);
    assert.equal(active.version, 2);
  }
  await assert.rejects(stat(journalPath));
  // Stale configuration is still rejected after recovery.
  assert.equal((await applyConfiguration(storageConfigBody({
    version: 1,
    replicationFactor: 2,
    minimumReplicas: 2,
    nodeMembership,
  }))).statusCode, 409);

  // Window W4: crash during rollback fan-out. C is frozen; v3 attempt fails
  // over to rollback v4; B installs v4 while A is SIGKILLed mid-rollback.
  nodeC.child.kill("SIGSTOP");
  const rollbackAttempt = applyConfiguration(storageConfigBody({
    version: 3,
    replicationFactor: 2,
    minimumReplicas: 1,
    nodeMembership,
  })).catch(() => null);
  await waitForValue("peer B installed rollback v4", 20_000, async () => {
    const version = await readPersistedConfigVersion(directoryB);
    return version === 4 ? version : null;
  });
  nodeA.child.kill("SIGKILL");
  const [, rollbackSignal] = await nodeA.exit;
  assert.equal(rollbackSignal, "SIGKILL");
  runningNodes.delete(nodeA);
  await rollbackAttempt;
  const journalDuringRollback = JSON.parse(await readFile(journalPath, "utf8")) as {
    phase: string;
    rollback: { version: number } | null;
  };
  assert.equal(journalDuringRollback.phase, "ROLLING_BACK");
  assert.equal(journalDuringRollback.rollback?.version, 4);
  nodeC.child.kill("SIGCONT");
  nodeA = await restartCoordinator();
  const finalHashes = new Set<string>();
  for (const [port, targetId, sourceId] of [
    [portA, nodeAId, nodeBId],
    [portB, nodeBId, nodeAId],
    [portC, nodeCId, nodeAId],
  ] as const) {
    const active = await readNodeConfig(port, targetId, sourceId);
    assert.equal(active.version, 4);
    finalHashes.add(active.configurationHash);
  }
  assert.equal(finalHashes.size, 1);
  await assert.rejects(stat(journalPath));

  // Membership removal must be committable: v5 removes C from membership.
  // The departing peer cannot accept a config requiring self-membership,
  // so the coordinator commits without pushing to it.
  const removal = await applyConfiguration(storageConfigBody({
    version: 5,
    replicationFactor: 2,
    minimumReplicas: 2,
    nodeMembership: [nodeAId, nodeBId].sort(),
  }));
  assert.equal(removal.statusCode, 200, removal.body.toString());
  assert.equal((await readNodeConfig(portA, nodeAId, nodeBId)).version, 5);
  assert.equal((await readNodeConfig(portB, nodeBId, nodeAId)).version, 5);
  assert.equal(await readPersistedConfigVersion(directoryC), 4);
  // Re-adding C in v6 converges all three nodes again.
  const readded = await applyConfiguration(storageConfigBody({
    version: 6,
    replicationFactor: 2,
    minimumReplicas: 2,
    nodeMembership,
  }));
  assert.equal(readded.statusCode, 200, readded.body.toString());
  for (const [port, targetId, sourceId] of [
    [portA, nodeAId, nodeBId],
    [portB, nodeBId, nodeAId],
    [portC, nodeCId, nodeAId],
  ] as const) {
    assert.equal((await readNodeConfig(port, targetId, sourceId)).version, 6);
  }
  await assert.rejects(stat(journalPath));

  // Ordinary replication still works after both recoveries.
  const body = Buffer.from("post-crash-replication");
  const metadata = objectMetadata(organizationId, tenantApplicationId, "post-crash", body);
  const upload = await send(portA, "POST", "/v1/objects", authHeaders({
    method: "POST",
    path: "/v1/objects",
    sourceNodeId: "client",
    targetNodeId: nodeAId,
    credential: clientCredential,
    organizationId,
    applicationId: tenantApplicationId,
    body,
    metadataEncoded: Buffer.from(JSON.stringify(metadata)).toString("base64url"),
  }), body);
  assert.equal(upload.statusCode, 201, upload.body.toString());
});
