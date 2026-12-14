import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import type { PrismaClient } from "./generated/prisma/client.js";
import type { CustomerStorageService } from "./customer-storage.js";
import type { ObjectMetadata } from "./native-object-store.js";
import { createStorageNodeAuthHeaders } from "./native-storage-node-runtime.js";
import {
  backoffPolicyFor,
  DEAD_LETTER_RESURRECTION_MS,
  replicationBackoffMs,
  replicationRequestIdFor,
  type BackoffPolicy,
  type ReplicationNodeConfig,
} from "./storage-replication.js";

/**
 * Phase 6 Step 7 — distributed storage reliability, failover & recovery.
 *
 * Authoritative version semantics: the PostgreSQL `StorageObject` row
 * (generation, fencingToken, sha256, sizeBytes) is authoritative. A
 * replica is eligible to serve or to be trusted only when an
 * independent signed `/verify` read-back matches the authoritative
 * tuple exactly. Stale replicas (older generation/fencing) are
 * rejected; corrupt replicas fail verification and are resynchronized
 * from the source store — never the reverse. Recovery never overwrites
 * a newer valid replica: the native store's stale guard rejects
 * older-generation writes, and the executor re-checks the source
 * tuple before every transfer.
 *
 * Failover reads: when the local embedded store cannot serve the
 * authoritative body (missing/corrupt), the read falls back to the
 * best verified replica. If no verified replica exists, the caller
 * gets STORAGE_UNAVAILABLE (503) — unverified or stale data is never
 * served as authoritative.
 */

export const NODE_FAILURE_THRESHOLD = 3;

export type RecoveryTaskKind = "RESYNC" | "REBALANCE";
export type RecoveryTaskStatus =
  | "PENDING"
  | "IN_PROGRESS"
  | "VERIFIED"
  | "FAILED"
  | "DEAD_LETTER"
  | "CANCELLED";

export interface ReplicaVerification {
  readonly nodeId: string;
  readonly eligible: boolean;
  readonly reason: string;
  readonly generation: number | null;
  readonly fencingToken: number | null;
  readonly bodySha256: string | null;
  readonly bodyLength: number | null;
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

function signedHeaders(
  config: ReplicationNodeConfig,
  input: {
    readonly method: string;
    readonly path: string;
    readonly targetNodeId: string;
    readonly credential: string;
    readonly organizationId: string;
    readonly applicationId: string;
    readonly contentLength?: number;
    readonly bodySha256?: string;
    readonly metadataEncoded?: string;
    readonly replicationRequestId?: string;
  },
): Record<string, string> {
  return createStorageNodeAuthHeaders({
    method: input.method,
    path: input.path,
    sourceNodeId: config.sourceNodeId,
    targetNodeId: input.targetNodeId,
    credential: input.credential,
    organizationId: input.organizationId,
    applicationId: input.applicationId,
    ...(input.contentLength !== undefined ? { contentLength: input.contentLength } : {}),
    ...(input.bodySha256 !== undefined ? { bodySha256: input.bodySha256 } : {}),
    ...(input.metadataEncoded !== undefined ? { metadataEncoded: input.metadataEncoded } : {}),
    ...(input.replicationRequestId !== undefined
      ? { replicationRequestId: input.replicationRequestId }
      : {}),
  });
}

export interface AuthoritativeObject {
  readonly organizationId: string;
  readonly bucketId: string;
  readonly objectId: string;
  readonly nativeObjectId: string;
  readonly generation: number;
  readonly fencingToken: number;
  readonly bodySha256: string;
  readonly bodyLength: bigint;
}

/**
 * Independently verify one replica against the authoritative tuple.
 * Never trusts a prior task status alone: the node must answer a
 * signed /verify whose generation/fencing/sha256/length match.
 */
export async function verifyReplicaAgainst(
  config: ReplicationNodeConfig,
  node: { readonly id: string; readonly endpoint: string; readonly credentialRef: string | null },
  authoritative: AuthoritativeObject,
): Promise<ReplicaVerification> {
  const credential = config.resolveCredential(node.credentialRef);
  if (!credential) {
    return { nodeId: node.id, eligible: false, reason: "credential_unavailable", generation: null, fencingToken: null, bodySha256: null, bodyLength: null };
  }
  const path = `/v1/objects/${authoritative.organizationId}/${authoritative.bucketId}/${authoritative.nativeObjectId}/verify`;
  try {
    const result = await nodeRequest(
      node.endpoint,
      "GET",
      path,
      signedHeaders(config, {
        method: "GET",
        path,
        targetNodeId: node.id,
        credential,
        organizationId: authoritative.organizationId,
        applicationId: authoritative.bucketId,
      }),
      Buffer.alloc(0),
      config.requestTimeoutMs ?? 10_000,
    );
    if (result.statusCode === 404) {
      return { nodeId: node.id, eligible: false, reason: "replica_missing", generation: null, fencingToken: null, bodySha256: null, bodyLength: null };
    }
    if (result.statusCode === 422) {
      // Node verify() rejects bodies whose SHA-256/size do not match
      // stored metadata with INTEGRITY_ERROR → HTTP 422: corrupt replica.
      return { nodeId: node.id, eligible: false, reason: "replica_invalid", generation: null, fencingToken: null, bodySha256: null, bodyLength: null };
    }
    if (result.statusCode !== 200) {
      return { nodeId: node.id, eligible: false, reason: `http_${result.statusCode}`, generation: null, fencingToken: null, bodySha256: null, bodyLength: null };
    }
    const body = JSON.parse(result.body.toString("utf8")) as {
      generation?: number;
      fencingToken?: number;
      bodySha256?: string;
      bodyLength?: number;
      valid?: boolean;
    };
    const generation = body.generation ?? null;
    const fencingToken = body.fencingToken ?? null;
    const bodySha256 = body.bodySha256 ?? null;
    const bodyLength = body.bodyLength ?? null;
    if (body.valid !== true) {
      return { nodeId: node.id, eligible: false, reason: "replica_invalid", generation, fencingToken, bodySha256, bodyLength };
    }
    const stale =
      generation === null ||
      generation < authoritative.generation ||
      (generation === authoritative.generation &&
        (fencingToken === null || fencingToken < authoritative.fencingToken));
    if (stale) {
      return { nodeId: node.id, eligible: false, reason: "replica_stale", generation, fencingToken, bodySha256, bodyLength };
    }
    if (
      generation !== authoritative.generation ||
      fencingToken !== authoritative.fencingToken ||
      bodySha256 !== authoritative.bodySha256 ||
      bodyLength !== Number(authoritative.bodyLength)
    ) {
      return { nodeId: node.id, eligible: false, reason: "replica_mismatch", generation, fencingToken, bodySha256, bodyLength };
    }
    return { nodeId: node.id, eligible: true, reason: "verified", generation, fencingToken, bodySha256, bodyLength };
  } catch {
    return { nodeId: node.id, eligible: false, reason: "unreachable", generation: null, fencingToken: null, bodySha256: null, bodyLength: null };
  }
}

/**
 * Fetch the authoritative body from a verified replica node. The
 * returned bytes are hashed by the caller and compared to the
 * authoritative SHA-256 before being served — transport integrity is
 * never assumed.
 */
export async function fetchVerifiedReplicaBody(
  config: ReplicationNodeConfig,
  node: { readonly id: string; readonly endpoint: string; readonly credentialRef: string | null },
  authoritative: AuthoritativeObject,
): Promise<Buffer> {
  const credential = config.resolveCredential(node.credentialRef);
  if (!credential) throw new Error("credential_unavailable");
  const path = `/v1/objects/${authoritative.organizationId}/${authoritative.bucketId}/${authoritative.nativeObjectId}`;
  const result = await nodeRequest(
    node.endpoint,
    "GET",
    path,
    signedHeaders(config, {
      method: "GET",
      path,
      targetNodeId: node.id,
      credential,
      organizationId: authoritative.organizationId,
      applicationId: authoritative.bucketId,
    }),
    Buffer.alloc(0),
    config.requestTimeoutMs ?? 10_000,
  );
  if (result.statusCode !== 200) throw new Error(`replica_http_${result.statusCode}`);
  const digest = createHash("sha256").update(result.body).digest("hex");
  if (digest !== authoritative.bodySha256 || BigInt(result.body.length) !== authoritative.bodyLength) {
    throw new Error("replica_body_mismatch");
  }
  return result.body;
}

export interface VerifiedReplicaFetch {
  readonly body: Buffer;
  readonly metadata: ObjectMetadata;
}

/**
 * Fetch body + native metadata from a verified replica (L7-03 primary
 * repair). The metadata header is decoded and checked field-by-field
 * against the authoritative tuple before it can be trusted for a
 * local restore; any mismatch throws.
 */
export async function fetchVerifiedReplicaWithMetadata(
  config: ReplicationNodeConfig,
  node: { readonly id: string; readonly endpoint: string; readonly credentialRef: string | null },
  authoritative: AuthoritativeObject,
): Promise<VerifiedReplicaFetch> {
  const credential = config.resolveCredential(node.credentialRef);
  if (!credential) throw new Error("credential_unavailable");
  const path = `/v1/objects/${authoritative.organizationId}/${authoritative.bucketId}/${authoritative.nativeObjectId}`;
  const result = await nodeRequest(
    node.endpoint,
    "GET",
    path,
    signedHeaders(config, {
      method: "GET",
      path,
      targetNodeId: node.id,
      credential,
      organizationId: authoritative.organizationId,
      applicationId: authoritative.bucketId,
    }),
    Buffer.alloc(0),
    config.requestTimeoutMs ?? 10_000,
  );
  if (result.statusCode !== 200) throw new Error(`replica_http_${result.statusCode}`);
  const digest = createHash("sha256").update(result.body).digest("hex");
  if (digest !== authoritative.bodySha256 || BigInt(result.body.length) !== authoritative.bodyLength) {
    throw new Error("replica_body_mismatch");
  }
  const encoded = result.headers["x-storage-metadata"];
  const encodedText = Array.isArray(encoded) ? encoded[0] : encoded;
  if (!encodedText) throw new Error("replica_metadata_missing");
  let metadata: ObjectMetadata;
  try {
    metadata = JSON.parse(Buffer.from(encodedText, "base64url").toString("utf8")) as ObjectMetadata;
  } catch {
    throw new Error("replica_metadata_invalid");
  }
  if (
    metadata.objectId !== authoritative.nativeObjectId ||
    metadata.organizationId !== authoritative.organizationId ||
    metadata.applicationId !== authoritative.bucketId ||
    metadata.state !== "STORED" ||
    metadata.generation !== authoritative.generation ||
    metadata.fencingToken !== authoritative.fencingToken ||
    metadata.bodySha256 !== authoritative.bodySha256 ||
    metadata.bodyLength !== Number(authoritative.bodyLength)
  ) {
    throw new Error("replica_metadata_mismatch");
  }
  return { body: result.body, metadata };
}

export interface FailoverCandidate {
  readonly nodeId: string;
  readonly verification: ReplicaVerification;
}

/**
 * Rank verified replicas for failover: only nodes whose task for this
 * exact generation is VERIFIED *and* whose live /verify matches the
 * authoritative tuple are eligible. Ordered by verifiedAt descending
 * (freshest verification first), then node id for determinism.
 */
export async function eligibleReplicas(
  prisma: PrismaClient,
  config: ReplicationNodeConfig,
  authoritative: AuthoritativeObject,
): Promise<FailoverCandidate[]> {
  const tasks = await prisma.storageReplicationTask.findMany({
    where: {
      nativeObjectId: authoritative.nativeObjectId,
      generation: authoritative.generation,
      operation: "PUT",
      status: "VERIFIED",
    },
    select: { targetNodeId: true, verifiedAt: true },
    orderBy: { verifiedAt: "desc" },
    take: 20,
  });
  const candidates: FailoverCandidate[] = [];
  for (const task of tasks) {
    const node = await prisma.storageNode.findUnique({
      where: { id: task.targetNodeId },
      select: { id: true, endpoint: true, credentialRef: true, enabled: true },
    });
    if (!node || !node.enabled) continue;
    const verification = await verifyReplicaAgainst(config, node, authoritative);
    if (verification.eligible) candidates.push({ nodeId: node.id, verification });
  }
  return candidates;
}

export function recoveryRequestIdFor(
  targetNodeId: string,
  nativeObjectId: string,
  generation: number,
  kind: string,
): string {
  return replicationRequestIdFor(targetNodeId, nativeObjectId, generation, `RECOVERY:${kind}`);
}

export interface EnqueueRecoveryInput {
  readonly authoritative: AuthoritativeObject;
  readonly targetNodeId: string;
  readonly kind: RecoveryTaskKind;
  readonly reason: string;
}

/** Idempotent recovery enqueue: unique (target, object, generation, kind). */
export async function enqueueRecoveryTask(
  prisma: PrismaClient,
  input: EnqueueRecoveryInput,
): Promise<{ readonly taskId: string; readonly created: boolean }> {
  const a = input.authoritative;
  const requestId = recoveryRequestIdFor(input.targetNodeId, a.nativeObjectId, a.generation, input.kind);
  const existing = await prisma.storageRecoveryTask.findUnique({
    where: {
      targetNodeId_nativeObjectId_generation_kind: {
        targetNodeId: input.targetNodeId,
        nativeObjectId: a.nativeObjectId,
        generation: a.generation,
        kind: input.kind,
      },
    },
    select: { id: true, status: true },
  });
  if (existing && existing.status !== "DEAD_LETTER" && existing.status !== "CANCELLED") {
    return { taskId: existing.id, created: false };
  }
  const task = await prisma.storageRecoveryTask.upsert({
    where: {
      targetNodeId_nativeObjectId_generation_kind: {
        targetNodeId: input.targetNodeId,
        nativeObjectId: a.nativeObjectId,
        generation: a.generation,
        kind: input.kind,
      },
    },
    create: {
      organizationId: a.organizationId,
      bucketId: a.bucketId,
      objectId: a.objectId,
      nativeObjectId: a.nativeObjectId,
      generation: a.generation,
      fencingToken: a.fencingToken,
      bodySha256: a.bodySha256,
      bodyLength: a.bodyLength,
      targetNodeId: input.targetNodeId,
      kind: input.kind,
      reason: input.reason.slice(0, 32),
      requestId,
      status: "PENDING",
    },
    update: {
      status: "PENDING",
      attemptCount: 0,
      nextAttemptAt: null,
      lastErrorCode: null,
      verifiedAt: null,
      reason: input.reason.slice(0, 32),
    },
  });
  return { taskId: task.id, created: true };
}

export interface RecoveryExecutionResult {
  readonly taskId: string;
  readonly status: string;
  readonly verified: boolean;
  readonly errorCode: string | null;
}

function encodeMetadata(metadata: {
  readonly objectId: string;
  readonly organizationId: string;
  readonly applicationId: string;
  readonly entryHash: string;
  readonly hostname: string;
  readonly requestTarget: string;
  readonly bodySha256: string;
  readonly bodyLength: number;
  readonly generation: number;
  readonly fencingToken: number;
  readonly expiresAt: number;
  readonly state: "STORED" | "DELETED";
}): string {
  return Buffer.from(JSON.stringify(metadata)).toString("base64url");
}

function verifyAck(
  result: NodeHttpResult,
  credential: string,
): void {
  const signature = result.headers["x-storage-ack-signature"];
  const sig = Array.isArray(signature) ? signature[0] : signature;
  if (!sig || !/^[a-f0-9]{64}$/u.test(sig)) throw new Error("replication_ack_invalid");
  const expected = createHmac("sha256", credential)
    .update(`replication-ack\n${result.body.toString("utf8")}`)
    .digest("hex");
  const left = Buffer.from(sig, "hex");
  const right = Buffer.from(expected, "hex");
  if (left.length !== right.length || !timingSafeEqual(left, right)) {
    throw new Error("replication_ack_invalid");
  }
}

/**
 * Execute one recovery/rebalance task: re-transfer the authoritative
 * body from the source store to the target node (signed PUT), verify
 * the ack, then independently verify the replica. The source tuple is
 * re-read immediately before transfer; if the source has moved to a
 * newer generation the task fails with `source_generation_changed`
 * rather than overwriting anything. The native store's stale guard
 * additionally rejects any write older than the target's watermark.
 */
export async function executeRecoveryTask(
  prisma: PrismaClient,
  storage: CustomerStorageService,
  config: ReplicationNodeConfig,
  taskId: string,
  now = new Date(),
): Promise<RecoveryExecutionResult> {
  const task = await prisma.storageRecoveryTask.findUnique({
    where: { id: taskId },
    include: { targetNode: true },
  });
  if (!task) throw new Error("recovery_task_not_found");
  if (task.status === "VERIFIED") {
    return { taskId, status: "VERIFIED", verified: true, errorCode: null };
  }
  if (task.status === "CANCELLED") {
    return { taskId, status: "CANCELLED", verified: false, errorCode: "task_cancelled" };
  }
  const credential = config.resolveCredential(task.targetNode.credentialRef);
  if (!credential) {
    return failRecoveryTask(prisma, task, "credential_unavailable", now, task.status === "DEAD_LETTER" ? 0 : task.attemptCount, backoffPolicyFor(task.targetNode));
  }
  const baseAttempts = task.status === "DEAD_LETTER" ? 0 : task.attemptCount;
  const policy = backoffPolicyFor(task.targetNode);
  const timeoutMs = config.requestTimeoutMs ?? 10_000;
  try {
    await prisma.storageRecoveryTask.update({
      where: { id: taskId },
      data: { status: "IN_PROGRESS", attemptCount: baseAttempts + 1 },
    });
    const metadata = await storage.store.currentMetadata(
      task.organizationId,
      task.bucketId,
      task.nativeObjectId,
    );
    if (!metadata) return failRecoveryTask(prisma, task, "source_object_not_found", now, baseAttempts, policy);
    if (
      metadata.state !== "STORED" ||
      metadata.generation !== task.generation ||
      metadata.fencingToken !== task.fencingToken ||
      metadata.bodySha256 !== task.bodySha256 ||
      BigInt(metadata.bodyLength) !== task.bodyLength
    ) {
      return failRecoveryTask(prisma, task, "source_generation_changed", now, baseAttempts, policy);
    }
    const { body } = await storage.store.openVerifiedBody(
      task.organizationId,
      task.bucketId,
      task.nativeObjectId,
    );
    const chunks: Buffer[] = [];
    for await (const chunk of body) chunks.push(chunk as Buffer);
    const payload = Buffer.concat(chunks);
    const objectPath = `/v1/objects/${task.organizationId}/${task.bucketId}/${task.nativeObjectId}`;
    const result = await nodeRequest(
      task.targetNode.endpoint,
      "PUT",
      objectPath,
      signedHeaders(config, {
        method: "PUT",
        path: objectPath,
        targetNodeId: task.targetNodeId,
        credential,
        organizationId: task.organizationId,
        applicationId: task.bucketId,
        contentLength: payload.length,
        bodySha256: task.bodySha256,
        metadataEncoded: encodeMetadata(metadata),
        replicationRequestId: task.requestId,
      }),
      payload,
      timeoutMs,
    );
    if (result.statusCode !== 200 && result.statusCode !== 201) {
      return failRecoveryTask(prisma, task, `replication_http_${result.statusCode}`, now, baseAttempts, policy);
    }
    verifyAck(result, credential);
    const verification = await verifyReplicaAgainst(config, task.targetNode, {
      organizationId: task.organizationId,
      bucketId: task.bucketId,
      objectId: task.objectId,
      nativeObjectId: task.nativeObjectId,
      generation: task.generation,
      fencingToken: task.fencingToken,
      bodySha256: task.bodySha256,
      bodyLength: task.bodyLength,
    });
    if (!verification.eligible) {
      return failRecoveryTask(prisma, task, "replica_verification_failed", now, baseAttempts, policy);
    }
    await prisma.storageRecoveryTask.update({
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
          : "recovery_failed";
    return failRecoveryTask(prisma, task, code, now, baseAttempts, policy);
  }
}

async function failRecoveryTask(
  prisma: PrismaClient,
  task: { readonly id: string; readonly attemptCount: number },
  code: string,
  now: Date,
  effectiveBaseAttempts?: number,
  policy?: BackoffPolicy,
): Promise<RecoveryExecutionResult> {
  const attempts = (effectiveBaseAttempts ?? task.attemptCount) + 1;
  const dead = attempts >= (policy?.maxAttempts ?? 5);
  await prisma.storageRecoveryTask.update({
    where: { id: task.id },
    data: {
      status: dead ? "DEAD_LETTER" : "PENDING",
      attemptCount: attempts,
      lastErrorCode: code.slice(0, 80),
      nextAttemptAt: dead
        ? new Date(now.getTime() + DEAD_LETTER_RESURRECTION_MS)
        : new Date(now.getTime() + replicationBackoffMs(attempts, policy)),
    },
  });
  return { taskId: task.id, status: dead ? "DEAD_LETTER" : "PENDING", verified: false, errorCode: code };
}

export async function runDueRecoveryTasks(
  prisma: PrismaClient,
  storage: CustomerStorageService,
  config: ReplicationNodeConfig,
  options: { readonly limit?: number; readonly now?: Date } = {},
): Promise<{ readonly processed: number; readonly verified: number; readonly failed: number }> {
  const now = options.now ?? new Date();
  const due = await prisma.storageRecoveryTask.findMany({
    where: {
      status: { in: ["PENDING", "DEAD_LETTER"] },
      OR: [{ nextAttemptAt: null }, { nextAttemptAt: { lte: now } }],
    },
    orderBy: { createdAt: "asc" },
    take: options.limit ?? 20,
    select: { id: true },
  });
  let verified = 0;
  let failed = 0;
  for (const task of due) {
    const result = await executeRecoveryTask(prisma, storage, config, task.id, now);
    if (result.verified) verified += 1;
    else failed += 1;
  }
  return { processed: due.length, verified, failed };
}

/** Safe cancellation: only PENDING tasks can be cancelled. */
export async function cancelRecoveryTask(
  prisma: PrismaClient,
  taskId: string,
): Promise<boolean> {
  const result = await prisma.storageRecoveryTask.updateMany({
    where: { id: taskId, status: "PENDING" },
    data: { status: "CANCELLED" },
  });
  return result.count > 0;
}

export interface ReplicaAuditResult {
  readonly nodeId: string;
  readonly checked: number;
  readonly missing: number;
  readonly corrupt: number;
  readonly stale: number;
  readonly unreachable: number;
  readonly verified: number;
  readonly orphans: number;
}

/**
 * Bounded replica audit for one node: for each VERIFIED replication
 * task (latest generation per object), independently re-verify the
 * replica. Missing/corrupt/stale replicas enqueue RESYNC recovery
 * tasks. Never deletes or overwrites anything on the target directly —
 * resync goes through the normal signed transfer + verification path.
 */
export async function auditNodeReplicas(
  prisma: PrismaClient,
  config: ReplicationNodeConfig,
  nodeId: string,
  options: { readonly limit?: number } = {},
): Promise<ReplicaAuditResult> {
  const node = await prisma.storageNode.findUnique({
    where: { id: nodeId },
    select: { id: true, endpoint: true, credentialRef: true },
  });
  if (!node) throw new Error("storage_node_not_found");
  const tasks = await prisma.storageReplicationTask.findMany({
    where: { targetNodeId: nodeId, status: "VERIFIED", operation: "PUT" },
    orderBy: { createdAt: "desc" },
    take: options.limit ?? 100,
    select: {
      organizationId: true, bucketId: true, objectId: true, nativeObjectId: true,
      generation: true, fencingToken: true, bodySha256: true, bodyLength: true,
    },
  });
  // Latest generation per native object only.
  const latest = new Map<string, (typeof tasks)[number]>();
  for (const task of tasks) {
    const current = latest.get(task.nativeObjectId);
    if (!current || task.generation > current.generation) latest.set(task.nativeObjectId, task);
  }
  const result = {
    nodeId, checked: 0, missing: 0, corrupt: 0, stale: 0, unreachable: 0, verified: 0, orphans: 0,
  };
  for (const task of latest.values()) {
    result.checked += 1;
    const verification = await verifyReplicaAgainst(config, node, {
      organizationId: task.organizationId,
      bucketId: task.bucketId,
      objectId: task.objectId,
      nativeObjectId: task.nativeObjectId,
      generation: task.generation,
      fencingToken: task.fencingToken,
      bodySha256: task.bodySha256,
      bodyLength: task.bodyLength,
    });
    if (verification.eligible) {
      result.verified += 1;
      continue;
    }
    if (verification.reason === "replica_missing") result.missing += 1;
    else if (verification.reason === "replica_stale") result.stale += 1;
    else if (verification.reason === "unreachable") result.unreachable += 1;
    else result.corrupt += 1;
    if (verification.reason !== "unreachable") {
      await enqueueRecoveryTask(prisma, {
        authoritative: {
          organizationId: task.organizationId,
          bucketId: task.bucketId,
          objectId: task.objectId,
          nativeObjectId: task.nativeObjectId,
          generation: task.generation,
          fencingToken: task.fencingToken,
          bodySha256: task.bodySha256,
          bodyLength: task.bodyLength,
        },
        targetNodeId: nodeId,
        kind: "RESYNC",
        reason: verification.reason,
      });
    }
  }
  // Orphan sweep is best-effort within the audit: a listing failure
  // must not discard the verification results above.
  try {
    const sweep = await sweepReplicaOrphans(prisma, config, nodeId, {
      trigger: "replica-audit",
    });
    result.orphans = sweep.orphans;
  } catch {
    result.orphans = 0;
  }
  return result;
}

export interface ReplicaVerificationSweepResult {
  readonly checked: number;
  readonly verified: number;
  readonly missing: number;
  readonly corrupt: number;
  readonly stale: number;
  readonly unreachable: number;
  readonly resyncEnqueued: number;
  readonly nextCursor: string | null;
  readonly complete: boolean;
}

/**
 * Periodic full replica verification sweep (prompt 06, L6-07):
 * unlike the bounded audit (latest generation per object), this
 * walks every VERIFIED PUT task in cursor batches and independently
 * re-verifies each replica generation. Mismatches enqueue RESYNC
 * recovery tasks through the existing verified path. Superseded
 * generations are verified against their own task tuple; a replica
 * holding a newer generation than the task is reported stale for
 * that task, never overwritten.
 */
export async function verifyAllReplicas(
  prisma: PrismaClient,
  config: ReplicationNodeConfig,
  options: { readonly limit?: number; readonly cursor?: string } = {},
): Promise<ReplicaVerificationSweepResult> {
  const limit = Math.min(Math.max(options.limit ?? 100, 1), 500);
  const tasks = await prisma.storageReplicationTask.findMany({
    where: {
      status: "VERIFIED",
      operation: "PUT",
      ...(options.cursor ? { id: { gt: options.cursor } } : {}),
    },
    orderBy: { id: "asc" },
    take: limit + 1,
    select: {
      id: true, targetNodeId: true,
      organizationId: true, bucketId: true, objectId: true, nativeObjectId: true,
      generation: true, fencingToken: true, bodySha256: true, bodyLength: true,
    },
  });
  const complete = tasks.length <= limit;
  const batch = complete ? tasks : tasks.slice(0, limit);
  const nextCursor = complete ? null : batch[batch.length - 1]!.id;

  const result = {
    checked: 0, verified: 0, missing: 0, corrupt: 0, stale: 0,
    unreachable: 0, resyncEnqueued: 0,
    nextCursor, complete,
  };

  const nodes = new Map<string, { id: string; endpoint: string; credentialRef: string | null }>();
  for (const task of batch) {
    if (!nodes.has(task.targetNodeId)) {
      const node = await prisma.storageNode.findUnique({
        where: { id: task.targetNodeId },
        select: { id: true, endpoint: true, credentialRef: true },
      });
      if (node) nodes.set(node.id, node);
    }
    const node = nodes.get(task.targetNodeId);
    result.checked += 1;
    if (!node) {
      result.unreachable += 1;
      continue;
    }
    const verification = await verifyReplicaAgainst(config, node, {
      organizationId: task.organizationId,
      bucketId: task.bucketId,
      objectId: task.objectId,
      nativeObjectId: task.nativeObjectId,
      generation: task.generation,
      fencingToken: task.fencingToken,
      bodySha256: task.bodySha256,
      bodyLength: task.bodyLength,
    });
    if (verification.eligible) {
      result.verified += 1;
      continue;
    }
    if (verification.reason === "replica_missing") result.missing += 1;
    else if (verification.reason === "replica_stale") result.stale += 1;
    else if (verification.reason === "unreachable") result.unreachable += 1;
    else result.corrupt += 1;
    if (verification.reason !== "unreachable") {
      await enqueueRecoveryTask(prisma, {
        authoritative: {
          organizationId: task.organizationId,
          bucketId: task.bucketId,
          objectId: task.objectId,
          nativeObjectId: task.nativeObjectId,
          generation: task.generation,
          fencingToken: task.fencingToken,
          bodySha256: task.bodySha256,
          bodyLength: task.bodyLength,
        },
        targetNodeId: task.targetNodeId,
        kind: "RESYNC",
        reason: verification.reason,
      });
      result.resyncEnqueued += 1;
    }
  }
  return result;
}

export interface ReplicaOrphanSweepResult {
  readonly nodeId: string;
  readonly scanId: string;
  readonly listed: number;
  readonly known: number;
  readonly orphans: number;
  readonly truncated: boolean;
}

const REPLICA_ORPHAN_LIST_LIMIT = 1_000;
const REPLICA_ORPHAN_MAX_PAGES = 20;

/**
 * Bounded replica orphan sweep (prompt 05, L6-03): enumerate the
 * node's STORED objects through its signed listing endpoint and
 * flag any whose nativeObjectId has no replication task for that
 * node and no source StorageObject row. Read-only — findings are
 * recorded under a dedicated integrity scan; replica bodies are
 * never deleted or quarantined automatically.
 */
export async function sweepReplicaOrphans(
  prisma: PrismaClient,
  config: ReplicationNodeConfig,
  nodeId: string,
  options: { readonly trigger?: string } = {},
): Promise<ReplicaOrphanSweepResult> {
  const node = await prisma.storageNode.findUnique({
    where: { id: nodeId },
    select: { id: true, endpoint: true, credentialRef: true },
  });
  if (!node) throw new Error("storage_node_not_found");
  const credential = config.resolveCredential(node.credentialRef);
  if (!credential) throw new Error("storage_node_credential_unavailable");

  const scan = await prisma.storageIntegrityScan.create({
    data: {
      trigger: options.trigger ?? "replica-orphan-sweep",
      status: "RUNNING",
      batchSize: REPLICA_ORPHAN_LIST_LIMIT,
    },
  });

  try {
    // The listing endpoint is peer-authenticated per organization;
    // authenticate with an organization that has tasks on this node
    // (the node only ever stores objects for its peer organizations).
    const orgRow = await prisma.storageReplicationTask.findFirst({
      where: { targetNodeId: nodeId },
      select: { organizationId: true, bucketId: true },
    });
    const authOrganizationId = orgRow?.organizationId ?? "00000000-0000-0000-0000-000000000000";
    const authApplicationId = orgRow?.bucketId ?? "00000000-0000-0000-0000-000000000000";

    const listed: Array<{
      objectId: string;
      organizationId: string;
      applicationId: string;
    }> = [];
    let cursor: string | null = null;
    let truncated = false;
    for (let page = 0; page < REPLICA_ORPHAN_MAX_PAGES; page += 1) {
      const path = `/v1/objects/list/${cursor ?? "start"}`;
      const result = await nodeRequest(
        node.endpoint,
        "GET",
        path,
        signedHeaders(config, {
          method: "GET",
          path,
          targetNodeId: node.id,
          credential,
          organizationId: authOrganizationId,
          applicationId: authApplicationId,
        }),
        Buffer.alloc(0),
        config.requestTimeoutMs ?? 10_000,
      );
      if (result.statusCode !== 200) {
        throw new Error(`replica_listing_failed_http_${result.statusCode}`);
      }
      const body = JSON.parse(result.body.toString("utf8")) as {
        objects?: Array<{ objectId: string; organizationId: string; applicationId: string }>;
        nextCursor?: string | null;
      };
      for (const entry of body.objects ?? []) listed.push(entry);
      cursor = body.nextCursor ?? null;
      if (!cursor) break;
      if (page === REPLICA_ORPHAN_MAX_PAGES - 1) truncated = true;
    }

    const nativeObjectIds = [...new Set(listed.map((entry) => entry.objectId))];
    const [taskRows, objectRows] = await Promise.all([
      prisma.storageReplicationTask.findMany({
        where: { targetNodeId: nodeId, nativeObjectId: { in: nativeObjectIds } },
        select: { nativeObjectId: true },
        distinct: ["nativeObjectId"],
      }),
      prisma.storageObject.findMany({
        where: { nativeObjectId: { in: nativeObjectIds } },
        select: { nativeObjectId: true },
        distinct: ["nativeObjectId"],
      }),
    ]);
    const knownIds = new Set<string>([
      ...taskRows.map((row) => row.nativeObjectId),
      ...objectRows.map((row) => row.nativeObjectId),
    ]);

    let orphans = 0;
    for (const entry of listed) {
      if (knownIds.has(entry.objectId)) continue;
      orphans += 1;
      await prisma.storageIntegrityFinding.create({
        data: {
          scanId: scan.id,
          organizationId: entry.organizationId,
          bucketId: entry.applicationId,
          objectId: "00000000-0000-0000-0000-000000000000",
          nativeObjectId: entry.objectId,
          kind: "REPLICA_ORPHAN_BODY",
          detail: `replica object on node ${nodeId} has no replication task or source row`,
        },
      });
    }

    await prisma.storageIntegrityScan.update({
      where: { id: scan.id },
      data: {
        status: "COMPLETED",
        scannedCount: listed.length,
        orphanCount: orphans,
        completedAt: new Date(),
      },
    });
    return {
      nodeId,
      scanId: scan.id,
      listed: listed.length,
      known: knownIds.size,
      orphans,
      truncated,
    };
  } catch (error) {
    await prisma.storageIntegrityScan.update({
      where: { id: scan.id },
      data: { status: "FAILED", errorCount: 1, completedAt: new Date() },
    }).catch(() => undefined);
    throw error;
  }
}

export interface NodeCapacity {
  readonly nodeId: string;
  readonly capacityBytes: bigint | null;
  readonly usedBytes: bigint | null;
  readonly objectCount: bigint | null;
  readonly utilizationPercent: number | null;
}

/**
 * Refresh node capacity from the node's own /v1/metrics endpoint
 * (real measurements only; unavailable stays null). Persisted for
 * placement decisions and dashboards.
 */
export async function refreshNodeCapacity(
  prisma: PrismaClient,
  config: ReplicationNodeConfig,
  node: { readonly id: string; readonly endpoint: string; readonly credentialRef: string | null },
  organizationId: string,
  applicationId: string,
  now = new Date(),
): Promise<NodeCapacity> {
  const unavailable: NodeCapacity = {
    nodeId: node.id, capacityBytes: null, usedBytes: null, objectCount: null, utilizationPercent: null,
  };
  const credential = config.resolveCredential(node.credentialRef);
  if (!credential) return unavailable;
  try {
    const result = await nodeRequest(
      node.endpoint,
      "GET",
      "/v1/metrics",
      signedHeaders(config, {
        method: "GET",
        path: "/v1/metrics",
        targetNodeId: node.id,
        credential,
        organizationId,
        applicationId,
      }),
      Buffer.alloc(0),
      config.requestTimeoutMs ?? 10_000,
    );
    if (result.statusCode !== 200) return unavailable;
    const text = result.body.toString("utf8");
    const read = (name: string): bigint | null => {
      const match = new RegExp(`^${name}\\{node_id="[^"]+"\\} ([0-9]+)$`, "mu").exec(text);
      return match?.[1] ? BigInt(match[1]) : null;
    };
    const capacityBytes = read("novaedge_native_storage_capacity_bytes");
    const usedBytes = read("novaedge_native_storage_used_bytes");
    const objectCount = read("novaedge_native_storage_object_count");
    if (capacityBytes !== null && usedBytes !== null) {
      await prisma.storageNode.update({
        where: { id: node.id },
        data: { capacityBytes, usedBytes, objectCount, capacityObservedAt: now },
      });
    }
    return {
      nodeId: node.id,
      capacityBytes,
      usedBytes,
      objectCount,
      utilizationPercent:
        capacityBytes !== null && usedBytes !== null && capacityBytes > 0n
          ? Number((usedBytes * 10_000n) / capacityBytes) / 100
          : null,
    };
  } catch {
    return unavailable;
  }
}

export interface PlacementDecision {
  readonly nodeId: string;
  readonly utilizationPercent: number | null;
  readonly reason: string;
}

/**
 * Placement policy: among enabled, HEALTHY nodes with known capacity,
 * prefer the lowest utilization; nodes with unknown capacity are
 * deprioritized (never preferred over a measured node). Returns null
 * when no node is eligible — callers must not invent a placement.
 */
export function choosePlacementNode(
  nodes: readonly {
    readonly id: string;
    readonly status: string;
    readonly enabled: boolean;
    readonly capacityBytes: bigint | null;
    readonly usedBytes: bigint | null;
  }[],
): PlacementDecision | null {
  const eligible = nodes.filter((n) => n.enabled && n.status === "HEALTHY");
  if (eligible.length === 0) return null;
  const measured = eligible.filter((n) => n.capacityBytes !== null && n.usedBytes !== null);
  const pool = measured.length > 0 ? measured : eligible;
  let best: (typeof pool)[number] | null = null;
  let bestUtil = Number.POSITIVE_INFINITY;
  for (const node of pool) {
    const util =
      node.capacityBytes !== null && node.usedBytes !== null && node.capacityBytes > 0n
        ? Number(node.usedBytes) / Number(node.capacityBytes)
        : Number.POSITIVE_INFINITY;
    if (util < bestUtil) {
      bestUtil = util;
      best = node;
    }
  }
  if (!best) return null;
  return {
    nodeId: best.id,
    utilizationPercent: Number.isFinite(bestUtil) ? bestUtil * 100 : null,
    reason: measured.length > 0 ? "lowest_measured_utilization" : "no_measured_capacity",
  };
}

export interface RebalanceMove {
  readonly objectId: string;
  readonly nativeObjectId: string;
  readonly organizationId: string;
  readonly bucketId: string;
  readonly generation: number;
  readonly fencingToken: number;
  readonly bodySha256: string;
  readonly bodyLength: bigint;
  readonly fromNodeId: string;
  readonly toNodeId: string;
}

export interface RebalancePlan {
  readonly dryRun: boolean;
  readonly targetUtilizationPercent: number;
  readonly moves: readonly RebalanceMove[];
  readonly skippedHotNodes: number;
  readonly enqueued: number;
}

export const REBALANCE_TARGET_UTILIZATION_PERCENT = 70;
export const REBALANCE_DEFAULT_MAX_MOVES = 20;

/**
 * Scheduled storage rebalance planner (prompt 07, L7-05).
 *
 * Conservative by design: computes moves off over-target nodes to
 * the healthiest under-target node and — only when `apply` is true —
 * enqueues REBALANCE recovery tasks through the existing verified
 * replication path. Dry-run (default) is side-effect free. Source
 * copies are never deleted by the planner; drained/unhealthy/
 * disabled nodes are excluded as destinations, and objects with
 * in-flight replication or recovery tasks are skipped.
 */
export async function planRebalance(
  prisma: PrismaClient,
  options: {
    readonly apply?: boolean;
    readonly maxMoves?: number;
    readonly targetUtilizationPercent?: number;
  } = {},
): Promise<RebalancePlan> {
  const apply = options.apply ?? false;
  const maxMoves = Math.min(Math.max(options.maxMoves ?? REBALANCE_DEFAULT_MAX_MOVES, 1), 100);
  const targetPercent = options.targetUtilizationPercent ?? REBALANCE_TARGET_UTILIZATION_PERCENT;

  const nodes = await prisma.storageNode.findMany({
    where: { enabled: true },
    select: {
      id: true, status: true, enabled: true,
      capacityBytes: true, usedBytes: true,
    },
  });
  const utilization = (node: (typeof nodes)[number]): number | null =>
    node.capacityBytes !== null && node.usedBytes !== null && node.capacityBytes > 0n
      ? Number(node.usedBytes) / Number(node.capacityBytes) * 100
      : null;

  const hotNodes = nodes.filter((node) => {
    const util = utilization(node);
    return util !== null && util > targetPercent;
  });
  const destinations = nodes
    .filter((node) => node.status === "HEALTHY")
    .map((node) => ({ node, util: utilization(node) }))
    .filter((entry) => entry.util !== null && entry.util <= targetPercent)
    .sort((a, b) => a.util! - b.util!);

  const moves: RebalanceMove[] = [];
  let enqueued = 0;
  if (hotNodes.length === 0 || destinations.length === 0) {
    return {
      dryRun: !apply,
      targetUtilizationPercent: targetPercent,
      moves,
      skippedHotNodes: hotNodes.length,
      enqueued,
    };
  }

  for (const hot of hotNodes) {
    if (moves.length >= maxMoves) break;
    const destination = destinations.find((entry) => entry.node.id !== hot.id);
    if (!destination) continue;
    const tasks = await prisma.storageReplicationTask.findMany({
      where: {
        targetNodeId: hot.id,
        status: "VERIFIED",
        operation: "PUT",
      },
      orderBy: { bodyLength: "desc" },
      take: maxMoves * 4,
      select: {
        organizationId: true, bucketId: true, objectId: true, nativeObjectId: true,
        generation: true, fencingToken: true, bodySha256: true, bodyLength: true,
      },
    });
    for (const task of tasks) {
      if (moves.length >= maxMoves) break;
      // Skip objects already replicating or recovering anywhere.
      const [inFlightReplication, inFlightRecovery, alreadyOnDestination] = await Promise.all([
        prisma.storageReplicationTask.findFirst({
          where: {
            nativeObjectId: task.nativeObjectId,
            status: { in: ["PENDING", "IN_PROGRESS", "ACKNOWLEDGED"] },
          },
          select: { id: true },
        }),
        prisma.storageRecoveryTask.findFirst({
          where: {
            nativeObjectId: task.nativeObjectId,
            status: { in: ["PENDING", "IN_PROGRESS"] },
          },
          select: { id: true },
        }),
        prisma.storageReplicationTask.findFirst({
          where: {
            nativeObjectId: task.nativeObjectId,
            targetNodeId: destination.node.id,
            status: "VERIFIED",
            operation: "PUT",
          },
          select: { id: true },
        }),
      ]);
      if (inFlightReplication || inFlightRecovery || alreadyOnDestination) continue;
      const move: RebalanceMove = {
        objectId: task.objectId,
        nativeObjectId: task.nativeObjectId,
        organizationId: task.organizationId,
        bucketId: task.bucketId,
        generation: task.generation,
        fencingToken: task.fencingToken,
        bodySha256: task.bodySha256,
        bodyLength: task.bodyLength,
        fromNodeId: hot.id,
        toNodeId: destination.node.id,
      };
      moves.push(move);
      if (apply) {
        await enqueueRecoveryTask(prisma, {
          authoritative: {
            organizationId: task.organizationId,
            bucketId: task.bucketId,
            objectId: task.objectId,
            nativeObjectId: task.nativeObjectId,
            generation: task.generation,
            fencingToken: task.fencingToken,
            bodySha256: task.bodySha256,
            bodyLength: task.bodyLength,
          },
          targetNodeId: destination.node.id,
          kind: "REBALANCE",
          reason: "rebalance_planner",
        });
        enqueued += 1;
      }
    }
  }

  return {
    dryRun: !apply,
    targetUtilizationPercent: targetPercent,
    moves,
    skippedHotNodes: 0,
    enqueued,
  };
}
