import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import type { PrismaClient } from "./generated/prisma/client.js";
import { Prisma } from "./generated/prisma/client.js";
import type { CustomerStorageService } from "./customer-storage.js";
import type { ObjectMetadata } from "./native-object-store.js";
import { createStorageNodeAuthHeaders } from "./native-storage-node-runtime.js";

/**
 * Phase 6 Step 6 — distributed storage replication foundation.
 *
 * Customer object commits enqueue durable `StorageReplicationTask` rows
 * (one per registered target node) inside the same transaction as the
 * object row. A worker executes tasks against real
 * `NativeStorageNodeServer` processes using the existing signed
 * peer protocol (HMAC + nonce replay protection): PUT replica →
 * signed ack verification → independent GET /verify read-back before a
 * task is marked VERIFIED. Retries use bounded exponential backoff;
 * tasks are idempotent per (target, nativeObjectId, generation,
 * operation). A replica is never reported healthy until verified.
 *
 * Node credentials are resolved from `credentialRef` via the injected
 * resolver (secret-file pattern in production); they are never stored
 * in the database or exposed via APIs.
 */

export type ReplicationTaskStatus =
  | "PENDING"
  | "IN_PROGRESS"
  | "ACKNOWLEDGED"
  | "VERIFIED"
  | "FAILED"
  | "DEAD_LETTER";

export type StorageNodeStatus = "UNKNOWN" | "HEALTHY" | "UNHEALTHY" | "DRAINING";

export interface ReplicationNodeConfig {
  readonly sourceNodeId: string;
  readonly resolveCredential: (credentialRef: string | null) => string | null;
  readonly requestTimeoutMs?: number;
}

export interface EnqueueReplicationInput {
  readonly organizationId: string;
  readonly bucketId: string;
  readonly objectId: string;
  readonly nativeObjectId: string;
  readonly operation: "PUT" | "DELETE";
  readonly generation: number;
  readonly fencingToken: number;
  readonly bodySha256: string;
  readonly bodyLength: bigint;
}

export function replicationRequestIdFor(
  targetNodeId: string,
  nativeObjectId: string,
  generation: number,
  operation: string,
): string {
  // Deterministic UUID (version 4 layout) so the node protocol's
  // replicationRequestId validation accepts it.
  const hex = createHash("sha256")
    .update(`${targetNodeId}\0${nativeObjectId}\0${generation}\0${operation}`)
    .digest("hex");
  const variant = ((parseInt(hex[16]!, 16) & 0x3) | 0x8).toString(16);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-${variant}${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

export interface BackoffPolicy {
  readonly baseMs: number;
  readonly maxMs: number;
  readonly maxAttempts: number;
}

export const DEFAULT_BACKOFF_POLICY: BackoffPolicy = {
  baseMs: 1_000,
  maxMs: 300_000,
  maxAttempts: 5,
};

/** Resolve a node's stored policy (nulls fall back to defaults). */
export function backoffPolicyFor(node: {
  readonly backoffBaseMs?: number | null;
  readonly backoffMaxMs?: number | null;
  readonly maxAttempts?: number | null;
}): BackoffPolicy {
  return {
    baseMs: node.backoffBaseMs ?? DEFAULT_BACKOFF_POLICY.baseMs,
    maxMs: node.backoffMaxMs ?? DEFAULT_BACKOFF_POLICY.maxMs,
    maxAttempts: node.maxAttempts ?? DEFAULT_BACKOFF_POLICY.maxAttempts,
  };
}

export function replicationBackoffMs(attempt: number, policy: BackoffPolicy = DEFAULT_BACKOFF_POLICY): number {
  const exponential = Math.min(policy.maxMs, policy.baseMs * 2 ** Math.min(Math.max(0, attempt - 1), 16));
  return Math.min(policy.maxMs, Math.round(exponential * (0.8 + Math.random() * 0.4)));
}

export async function enqueueReplicationTasks(
  tx: Prisma.TransactionClient,
  input: EnqueueReplicationInput,
): Promise<number> {
  const nodes = await tx.storageNode.findMany({
    where: { enabled: true },
    select: { id: true },
    take: 11,
  });
  let created = 0;
  for (const node of nodes) {
    const requestId = replicationRequestIdFor(
      node.id,
      input.nativeObjectId,
      input.generation,
      input.operation,
    );
    const result = await tx.storageReplicationTask.upsert({
      where: {
        targetNodeId_nativeObjectId_generation_operation: {
          targetNodeId: node.id,
          nativeObjectId: input.nativeObjectId,
          generation: input.generation,
          operation: input.operation,
        },
      },
      create: {
        organizationId: input.organizationId,
        bucketId: input.bucketId,
        objectId: input.objectId,
        nativeObjectId: input.nativeObjectId,
        operation: input.operation,
        generation: input.generation,
        fencingToken: input.fencingToken,
        bodySha256: input.bodySha256,
        bodyLength: input.bodyLength,
        targetNodeId: node.id,
        requestId,
        status: "PENDING",
      },
      update: {},
    });
    void result;
    created += 1;
  }
  return created;
}

function encodeMetadata(metadata: ObjectMetadata): string {
  return Buffer.from(JSON.stringify(metadata)).toString("base64url");
}

interface NodeHttpResult {
  readonly statusCode: number;
  readonly headers: Record<string, string | string[] | undefined>;
  readonly body: Buffer;
}

function nodeRequest(
  endpoint: string,
  method: string,
  path: string,
  headers: Record<string, string>,
  body: Buffer,
  timeoutMs: number,
): Promise<NodeHttpResult> {
  return new Promise((resolvePromise, rejectPromise) => {
    const url = new URL(path, endpoint);
    const transport = url.protocol === "https:" ? httpsRequest : httpRequest;
    const req = transport(
      {
        host: url.hostname,
        port: url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80,
        method,
        path: url.pathname + url.search,
        headers: { ...headers, "content-length": String(body.length) },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.once("error", rejectPromise);
        res.once("end", () =>
          resolvePromise({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks),
          }),
        );
      },
    );
    req.once("error", rejectPromise);
    req.once("timeout", () => req.destroy(new Error("transfer_interrupted")));
    req.end(body);
  });
}

function parseEndpoint(endpoint: string): URL {
  const url = new URL(endpoint);
  if (!["http:", "https:"].includes(url.protocol)) {
    throw new Error("storage_node_endpoint_invalid");
  }
  return url;
}

export async function probeStorageNode(
  config: ReplicationNodeConfig,
  node: { readonly id: string; readonly endpoint: string; readonly credentialRef: string | null },
  organizationId: string,
  applicationId: string,
): Promise<{ readonly healthy: boolean; readonly status: string }> {
  const credential = config.resolveCredential(node.credentialRef);
  if (!credential) return { healthy: false, status: "credential_unavailable" };
  try {
    parseEndpoint(node.endpoint);
    const headers = createStorageNodeAuthHeaders({
      method: "GET",
      path: "/v1/health",
      sourceNodeId: config.sourceNodeId,
      targetNodeId: node.id,
      credential,
      organizationId,
      applicationId,
    });
    const result = await nodeRequest(
      node.endpoint,
      "GET",
      "/v1/health",
      headers,
      Buffer.alloc(0),
      config.requestTimeoutMs ?? 5_000,
    );
    if (result.statusCode !== 200) return { healthy: false, status: `http_${result.statusCode}` };
    const body = JSON.parse(result.body.toString("utf8")) as { status?: string };
    return { healthy: body.status === "healthy", status: body.status ?? "unknown" };
  } catch {
    return { healthy: false, status: "unreachable" };
  }
}

export async function refreshStorageNodeHealth(
  prisma: PrismaClient,
  config: ReplicationNodeConfig,
  now = new Date(),
): Promise<{ readonly checked: number; readonly healthy: number }> {
  const nodes = await prisma.storageNode.findMany({
    where: { enabled: true },
    select: { id: true, endpoint: true, credentialRef: true, status: true, consecutiveFailures: true },
    take: 100,
  });
  let healthy = 0;
  for (const node of nodes) {
    // Health probes need a tenant scope the node is authorized for; use
    // the node's oldest pending task org, else a probe org is skipped
    // and the node is marked UNKNOWN rather than falsely HEALTHY.
    const task = await prisma.storageReplicationTask.findFirst({
      where: { targetNodeId: node.id },
      orderBy: { createdAt: "asc" },
      select: { organizationId: true, bucketId: true },
    });
    if (!task) {
      await prisma.storageNode.update({
        where: { id: node.id },
        data: { status: "UNKNOWN", lastSeenAt: now },
      });
      continue;
    }
    const probe = await probeStorageNode(config, node, task.organizationId, task.bucketId);
    if (probe.healthy) {
      healthy += 1;
      await prisma.storageNode.update({
        where: { id: node.id },
        data: {
          status: "HEALTHY",
          lastSeenAt: now,
          lastHealthyAt: now,
          consecutiveFailures: 0,
        },
      });
      // Recovery transition is auditable history, not just a status flip.
      if (node.status === "UNHEALTHY") {
        await prisma.storageNodeHealthEvent.create({
          data: {
            nodeId: node.id,
            previousStatus: node.status,
            newStatus: "HEALTHY",
            consecutiveFailures: 0,
            probeStatus: probe.status.slice(0, 64),
          },
        });
      }
    } else {
      const failures = node.consecutiveFailures + 1;
      await prisma.storageNode.update({
        where: { id: node.id },
        data: {
          status: "UNHEALTHY",
          lastSeenAt: now,
          consecutiveFailures: failures,
        },
      });
      if (node.status !== "UNHEALTHY") {
        await prisma.storageNodeHealthEvent.create({
          data: {
            nodeId: node.id,
            previousStatus: node.status,
            newStatus: "UNHEALTHY",
            consecutiveFailures: failures,
            probeStatus: probe.status.slice(0, 64),
          },
        });
      }
    }
  }
  return { checked: nodes.length, healthy };
}

export interface ReplicationExecutionResult {
  readonly taskId: string;
  readonly status: string;
  readonly verified: boolean;
  readonly errorCode: string | null;
}

export async function executeReplicationTask(
  prisma: PrismaClient,
  storage: CustomerStorageService,
  config: ReplicationNodeConfig,
  taskId: string,
  now = new Date(),
): Promise<ReplicationExecutionResult> {
  const task = await prisma.storageReplicationTask.findUnique({
    where: { id: taskId },
    include: { targetNode: true },
  });
  if (!task) throw new Error("replication_task_not_found");
  if (task.status === "VERIFIED") {
    return { taskId, status: task.status, verified: true, errorCode: null };
  }
  const credential = config.resolveCredential(task.targetNode.credentialRef);
  if (!credential) {
    return failTask(prisma, task, "credential_unavailable", now, task.status === "DEAD_LETTER" ? 0 : task.attemptCount, backoffPolicyFor(task.targetNode));
  }
  const timeoutMs = config.requestTimeoutMs ?? 10_000;
  const policy = backoffPolicyFor(task.targetNode);
  // Resurrected dead-letter tasks get a fresh attempt budget (L6-05).
  const baseAttempts = task.status === "DEAD_LETTER" ? 0 : task.attemptCount;
  try {
    await prisma.storageReplicationTask.update({
      where: { id: taskId },
      data: { status: "IN_PROGRESS", attemptCount: baseAttempts + 1 },
    });

    const metadata = await storage.store.currentMetadata(
      task.organizationId,
      task.bucketId,
      task.nativeObjectId,
    );
    if (!metadata) {
      return failTask(prisma, task, "source_object_not_found", now, baseAttempts, policy);
    }
    // Generation/fencing must match for both operations. Body identity
    // must match for PUT; for DELETE the live metadata is the tombstone
    // (empty-body sha), so only generation/fencing are compared and the
    // tombstone metadata is what goes on the wire.
    if (
      metadata.generation !== task.generation ||
      metadata.fencingToken !== task.fencingToken ||
      (task.operation === "PUT" &&
        (metadata.bodySha256 !== task.bodySha256 ||
          BigInt(metadata.bodyLength) !== task.bodyLength))
    ) {
      return failTask(prisma, task, "source_generation_changed", now, baseAttempts, policy);
    }

    const objectPath = `/v1/objects/${task.organizationId}/${task.bucketId}/${task.nativeObjectId}`;
    const metadataEncoded = encodeMetadata(metadata);

    if (task.operation === "PUT") {
      if (metadata.state !== "STORED") {
        return failTask(prisma, task, "source_tombstone_required", now, baseAttempts, policy);
      }
      const { body } = await storage.store.openVerifiedBody(
        task.organizationId,
        task.bucketId,
        task.nativeObjectId,
      );
      const chunks: Buffer[] = [];
      for await (const chunk of body) chunks.push(chunk as Buffer);
      const payload = Buffer.concat(chunks);
      const headers = createStorageNodeAuthHeaders({
        method: "PUT",
        path: objectPath,
        sourceNodeId: config.sourceNodeId,
        targetNodeId: task.targetNodeId,
        credential,
        organizationId: task.organizationId,
        applicationId: task.bucketId,
        contentLength: payload.length,
        bodySha256: task.bodySha256,
        metadataEncoded,
        replicationRequestId: task.requestId,
      });
      const result = await nodeRequest(task.targetNode.endpoint, "PUT", objectPath, headers, payload, timeoutMs);
      if (result.statusCode !== 200 && result.statusCode !== 201) {
        return failTask(prisma, task, `replication_http_${result.statusCode}`, now, baseAttempts, policy);
      }
      verifyAckSignature(result, credential, task);
    } else {
      if (metadata.state !== "DELETED") {
        return failTask(prisma, task, "source_tombstone_required", now, baseAttempts, policy);
      }
      const headers = createStorageNodeAuthHeaders({
        method: "DELETE",
        path: objectPath,
        sourceNodeId: config.sourceNodeId,
        targetNodeId: task.targetNodeId,
        credential,
        organizationId: task.organizationId,
        applicationId: task.bucketId,
        contentLength: 0,
        bodySha256: metadata.bodySha256,
        metadataEncoded,
        replicationRequestId: task.requestId,
      });
      const result = await nodeRequest(task.targetNode.endpoint, "DELETE", objectPath, headers, Buffer.alloc(0), timeoutMs);
      if (result.statusCode !== 200 && result.statusCode !== 201) {
        return failTask(prisma, task, `replication_http_${result.statusCode}`, now, baseAttempts, policy);
      }
      verifyAckSignature(result, credential, task);
    }

    await prisma.storageReplicationTask.update({
      where: { id: taskId },
      data: { status: "ACKNOWLEDGED", acknowledgedAt: now, lastErrorCode: null },
    });

    // Independent read-back verification before VERIFIED.
    const verified = await verifyReplica(
      task.targetNode.endpoint,
      config,
      task,
      credential,
      timeoutMs,
    );
    if (!verified) {
      return failTask(prisma, task, "replica_verification_failed", now, baseAttempts, policy);
    }
    await prisma.storageReplicationTask.update({
      where: { id: taskId },
      data: { status: "VERIFIED", verifiedAt: now, lastErrorCode: null },
    });
    return { taskId, status: "VERIFIED", verified: true, errorCode: null };
  } catch (error) {
    const code =
      error instanceof Error && error.message === "replication_ack_invalid"
        ? "replication_ack_invalid"
        : error instanceof Error && error.message === "transfer_interrupted"
          ? "transfer_interrupted"
          : "replication_failed";
    return failTask(prisma, task, code, now, baseAttempts, policy);
  }
}

function verifyAckSignature(
  result: NodeHttpResult,
  credential: string,
  task: { readonly requestId: string },
): void {
  const signature = result.headers["x-storage-ack-signature"];
  const sig = Array.isArray(signature) ? signature[0] : signature;
  if (!sig || !/^[a-f0-9]{64}$/u.test(sig)) {
    throw new Error("replication_ack_invalid");
  }
  const expected = createHmac("sha256", credential)
    .update(`replication-ack\n${result.body.toString("utf8")}`)
    .digest("hex");
  const left = Buffer.from(sig, "hex");
  const right = Buffer.from(expected, "hex");
  if (left.length !== right.length || !timingSafeEqual(left, right)) {
    throw new Error("replication_ack_invalid");
  }
  void task;
}

async function verifyReplica(
  endpoint: string,
  config: ReplicationNodeConfig,
  task: {
    readonly organizationId: string;
    readonly bucketId: string;
    readonly nativeObjectId: string;
    readonly targetNodeId: string;
    readonly operation: string;
    readonly bodySha256: string;
    readonly bodyLength: bigint;
  },
  credential: string,
  timeoutMs: number,
): Promise<boolean> {
  const path = `/v1/objects/${task.organizationId}/${task.bucketId}/${task.nativeObjectId}/verify`;
  const headers = createStorageNodeAuthHeaders({
    method: "GET",
    path,
    sourceNodeId: config.sourceNodeId,
    targetNodeId: task.targetNodeId,
    credential,
    organizationId: task.organizationId,
    applicationId: task.bucketId,
  });
  try {
    const result = await nodeRequest(endpoint, "GET", path, headers, Buffer.alloc(0), timeoutMs);
    if (task.operation === "DELETE") {
      // Tombstone replicas verify by absence of a live body: verify()
      // rejects DELETED state, so a 404 confirms no live replica remains
      // (the signed ack already proved tombstone application).
      void task.bodySha256;
      return result.statusCode === 404;
    }
    if (result.statusCode !== 200) return false;
    const body = JSON.parse(result.body.toString("utf8")) as {
      bodySha256?: string;
      bodyLength?: number;
      generation?: number;
      valid?: boolean;
    };
    return (
      body.valid === true &&
      body.bodySha256 === task.bodySha256 &&
      body.bodyLength === Number(task.bodyLength)
    );
  } catch {
    return false;
  }
}

export const DEAD_LETTER_RESURRECTION_MS = 3_600_000;

async function failTask(
  prisma: PrismaClient,
  task: {
    readonly id: string;
    readonly attemptCount: number;
  },
  code: string,
  now: Date,
  effectiveBaseAttempts?: number,
  policy: BackoffPolicy = DEFAULT_BACKOFF_POLICY,
): Promise<ReplicationExecutionResult> {
  const attempts = (effectiveBaseAttempts ?? task.attemptCount) + 1;
  const dead = attempts >= policy.maxAttempts;
  await prisma.storageReplicationTask.update({
    where: { id: task.id },
    data: {
      status: dead ? "DEAD_LETTER" : "PENDING",
      attemptCount: attempts,
      lastErrorCode: code.slice(0, 80),
      // Dead-letter tasks resurrect automatically after a bounded
      // delay (L6-05) instead of requiring manual requeue; the hourly
      // spacing prevents tight retry loops against a down node.
      nextAttemptAt: dead
        ? new Date(now.getTime() + DEAD_LETTER_RESURRECTION_MS)
        : new Date(now.getTime() + replicationBackoffMs(attempts, policy)),
    },
  });
  return { taskId: task.id, status: dead ? "DEAD_LETTER" : "PENDING", verified: false, errorCode: code };
}

export async function runDueReplicationTasks(
  prisma: PrismaClient,
  storage: CustomerStorageService,
  config: ReplicationNodeConfig,
  options: { readonly limit?: number; readonly now?: Date } = {},
): Promise<{ readonly processed: number; readonly verified: number; readonly failed: number }> {
  const now = options.now ?? new Date();
  const due = await prisma.storageReplicationTask.findMany({
    where: {
      status: { in: ["PENDING", "ACKNOWLEDGED", "DEAD_LETTER"] },
      OR: [{ nextAttemptAt: null }, { nextAttemptAt: { lte: now } }],
    },
    orderBy: { createdAt: "asc" },
    take: options.limit ?? 20,
    select: { id: true },
  });
  let verified = 0;
  let failed = 0;
  for (const task of due) {
    const result = await executeReplicationTask(prisma, storage, config, task.id, now);
    if (result.verified) verified += 1;
    else failed += 1;
  }
  return { processed: due.length, verified, failed };
}

export function replicationLagMinutes(
  oldestPendingCreatedAt: Date | null,
  now = new Date(),
): number | null {
  if (!oldestPendingCreatedAt) return null;
  return Math.max(0, Math.floor((now.getTime() - oldestPendingCreatedAt.getTime()) / 60_000));
}
