import { createHash, randomBytes, randomUUID } from "node:crypto";
import type { Prisma, PrismaClient } from "./generated/prisma/client.js";

const workerIdPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const workerTokenPattern = /^[A-Za-z0-9_-]{43}$/;
const workerNamePattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/;
const credentialLifetimeMs = 90 * 86_400_000;

export interface QueueWorkerCredentials {
  readonly workerId: string;
  readonly token: string;
}

export interface IssuedQueueWorkerCredential extends QueueWorkerCredentials {
  readonly credentialId: string;
}

export class QueueWorkerAuthenticationError extends Error {
  readonly code = "queue_worker_authentication_failed";

  constructor() {
    super("Queue worker authentication failed");
    this.name = "QueueWorkerAuthenticationError";
  }
}

export class QueueWorkerCredentialRotationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "QueueWorkerCredentialRotationError";
  }
}

export function createQueueWorkerToken(): string {
  return randomBytes(32).toString("base64url");
}

export function hashQueueWorkerToken(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

function assertWorkerName(name: string): void {
  if (!workerNamePattern.test(name)) {
    throw new Error("Worker name must be 3-128 safe characters");
  }
}

function assertWorkerCredentials(credentials: QueueWorkerCredentials): void {
  if (
    !workerIdPattern.test(credentials.workerId) ||
    !workerTokenPattern.test(credentials.token)
  ) {
    throw new QueueWorkerAuthenticationError();
  }
}

function credentialExpiry(now: Date): Date {
  return new Date(now.getTime() + credentialLifetimeMs);
}

function auditRecord(
  action: string,
  workerId: string,
  requestId: string,
  metadata: Prisma.InputJsonObject,
): Prisma.AuditLogCreateManyInput {
  return {
    action,
    resourceType: "queue_worker",
    resourceId: workerId,
    requestId,
    metadata,
  };
}

export async function issueQueueWorkerIdentityInTransaction(
  transaction: Prisma.TransactionClient,
  name: string,
): Promise<IssuedQueueWorkerCredential> {
  assertWorkerName(name);
  const token = createQueueWorkerToken();
  const now = new Date();
  const identity = await transaction.queueWorkerIdentity.create({
    data: { name },
    select: { id: true },
  });
  const credential = await transaction.queueWorkerCredential.create({
    data: {
      workerId: identity.id,
      tokenHash: hashQueueWorkerToken(token),
      expiresAt: credentialExpiry(now),
    },
    select: { id: true },
  });
  await transaction.auditLog.create({
    data: auditRecord(
      "queue_worker.credential_issued",
      identity.id,
      randomUUID(),
      { credentialId: credential.id },
    ),
  });
  return { workerId: identity.id, credentialId: credential.id, token };
}

export async function issueQueueWorkerIdentity(
  prisma: PrismaClient,
  name: string,
): Promise<IssuedQueueWorkerCredential> {
  return prisma.$transaction((transaction) =>
    issueQueueWorkerIdentityInTransaction(transaction, name),
  );
}

export async function rotateQueueWorkerCredentialInTransaction(
  transaction: Prisma.TransactionClient,
  workerId: string,
): Promise<IssuedQueueWorkerCredential> {
  if (!workerIdPattern.test(workerId)) {
    throw new QueueWorkerCredentialRotationError("Worker identity was not found");
  }
  const token = createQueueWorkerToken();
  const now = new Date();
  const [identity] = await transaction.$queryRaw<Array<{ id: string }>>`
    SELECT "id"
    FROM "QueueWorkerIdentity"
    WHERE "id" = ${workerId}::uuid
      AND "revokedAt" IS NULL
    FOR UPDATE
  `;
  if (!identity) {
    throw new QueueWorkerCredentialRotationError("Worker identity was not found");
  }
  const activeCredentials = await transaction.queueWorkerCredential.count({
    where: {
      workerId,
      revokedAt: null,
      expiresAt: { gt: now },
    },
  });
  if (activeCredentials >= 2) {
    throw new QueueWorkerCredentialRotationError(
      "Revoke an older credential before rotating again",
    );
  }
  const credential = await transaction.queueWorkerCredential.create({
    data: {
      workerId,
      tokenHash: hashQueueWorkerToken(token),
      expiresAt: credentialExpiry(now),
    },
    select: { id: true },
  });
  await transaction.auditLog.create({
    data: auditRecord(
      "queue_worker.credential_rotated",
      workerId,
      randomUUID(),
      { credentialId: credential.id },
    ),
  });
  return { workerId, credentialId: credential.id, token };
}

export async function rotateQueueWorkerCredential(
  prisma: PrismaClient,
  workerId: string,
): Promise<IssuedQueueWorkerCredential> {
  return prisma.$transaction((transaction) =>
    rotateQueueWorkerCredentialInTransaction(transaction, workerId),
  );
}

export async function revokeQueueWorkerCredentialInTransaction(
  transaction: Prisma.TransactionClient,
  credentialId: string,
): Promise<boolean> {
  if (!workerIdPattern.test(credentialId)) return false;
  const now = new Date();
  const credential = await transaction.queueWorkerCredential.findFirst({
    where: { id: credentialId, revokedAt: null },
    select: { id: true, workerId: true },
  });
  if (!credential) return false;
  await transaction.queueWorkerCredential.update({
    where: { id: credential.id },
    data: { revokedAt: now },
  });
  await transaction.auditLog.create({
    data: auditRecord(
      "queue_worker.credential_revoked",
      credential.workerId,
      randomUUID(),
      { credentialId: credential.id },
    ),
  });
  return true;
}

export async function revokeQueueWorkerCredential(
  prisma: PrismaClient,
  credentialId: string,
): Promise<boolean> {
  return prisma.$transaction((transaction) =>
    revokeQueueWorkerCredentialInTransaction(transaction, credentialId),
  );
}

export async function revokeQueueWorkerIdentityInTransaction(
  transaction: Prisma.TransactionClient,
  workerId: string,
): Promise<boolean> {
  if (!workerIdPattern.test(workerId)) return false;
  const now = new Date();
  const identity = await transaction.queueWorkerIdentity.findFirst({
    where: { id: workerId, revokedAt: null },
    select: { id: true },
  });
  if (!identity) return false;
  await transaction.queueWorkerIdentity.update({
    where: { id: identity.id },
    data: { revokedAt: now },
  });
  await transaction.queueWorkerCredential.updateMany({
    where: { workerId, revokedAt: null },
    data: { revokedAt: now },
  });
  await transaction.auditLog.create({
    data: auditRecord(
      "queue_worker.identity_revoked",
      workerId,
      randomUUID(),
      {},
    ),
  });
  return true;
}

export async function revokeQueueWorkerIdentity(
  prisma: PrismaClient,
  workerId: string,
): Promise<boolean> {
  return prisma.$transaction((transaction) =>
    revokeQueueWorkerIdentityInTransaction(transaction, workerId),
  );
}

export async function assertQueueWorkerAuthenticated(
  transaction: Prisma.TransactionClient,
  credentials: QueueWorkerCredentials,
  now = new Date(),
): Promise<void> {
  assertWorkerCredentials(credentials);
  const [identity] = await transaction.$queryRaw<Array<{ id: string }>>`
    SELECT worker."id"
    FROM "QueueWorkerIdentity" AS worker
    INNER JOIN "QueueWorkerCredential" AS credential
      ON credential."workerId" = worker."id"
    WHERE worker."id" = ${credentials.workerId}::uuid
      AND worker."revokedAt" IS NULL
      AND credential."tokenHash" = ${hashQueueWorkerToken(credentials.token)}
      AND credential."revokedAt" IS NULL
      AND credential."expiresAt" > ${now}
    FOR SHARE OF worker, credential
  `;
  if (!identity) throw new QueueWorkerAuthenticationError();
}

export async function requireQueueWorkerAuthenticated(
  prisma: PrismaClient,
  credentials: QueueWorkerCredentials,
): Promise<void> {
  await prisma.$transaction((transaction) =>
    assertQueueWorkerAuthenticated(transaction, credentials),
  );
}
