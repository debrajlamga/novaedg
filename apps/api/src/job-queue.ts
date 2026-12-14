import { randomUUID } from "node:crypto";
import { Prisma, type PrismaClient } from "./generated/prisma/client.js";
import {
  assertQueueWorkerAuthenticated,
  requireQueueWorkerAuthenticated,
  QueueWorkerAuthenticationError,
  type QueueWorkerCredentials,
} from "./queue-worker-auth.js";
import { z } from "zod";

const domainMonitorPayload = z.object({
  monitoringJobId: z.uuid(),
}).strict();
const domainVerificationPayload = z.object({
  verificationId: z.uuid(),
}).strict();
const tlsRenewalPayload = z.object({
  certificateId: z.uuid(),
}).strict();
const mailDeliveryPayload = z.object({
  emailMessageId: z.uuid(),
}).strict();
const supportSlaPayload = z.object({
  ticketId: z.uuid(),
  slaType: z.enum(["FIRST_RESPONSE", "RESOLUTION"]),
  warning: z.boolean().default(false),
  dueAt: z.iso.datetime(),
}).strict();
const supportAttachmentScanPayload = z.object({
  attachmentId: z.uuid(),
}).strict();
const analyticsRollupPayload = z.object({
  granularity: z.enum(["HOUR", "DAY"]),
}).strict();
const billingMeterSyncPayload = z.object({
  granularity: z.enum(["HOUR", "DAY"]).default("HOUR"),
}).strict();
const billingReconciliationPayload = z.object({
  granularity: z.enum(["HOUR", "DAY"]).default("HOUR"),
  repair: z.boolean().default(true),
}).strict();
const alertEvaluationPayload = z.object({
  scope: z.enum(["PLATFORM", "ORGANIZATION"]).default("PLATFORM"),
}).strict();
const alertNotificationDeliveryPayload = z.object({
  notificationId: z.uuid(),
}).strict();
const hostMetricsCollectionPayload = z.object({
  trigger: z.string().trim().min(1).max(32).default("job"),
}).strict();
const storageHealthCollectionPayload = z.object({
  trigger: z.string().trim().min(1).max(32).default("job"),
}).strict();
const storageIntegrityScanPayload = z.object({
  scanId: z.uuid().optional(),
  batchSize: z.number().int().min(1).max(1000).default(100),
  maxBatches: z.number().int().min(1).max(100).default(10),
}).strict();
const storageReplicationPayload = z.object({
  taskId: z.uuid().optional(),
  limit: z.number().int().min(1).max(100).default(20),
}).strict();
const storageNodeHealthPayload = z.object({
  trigger: z.string().trim().min(1).max(32).default("job"),
}).strict();
const storageRecoveryPayload = z.object({
  taskId: z.uuid().optional(),
  limit: z.number().int().min(1).max(100).default(20),
}).strict();
const storageRebalancePayload = z.object({
  limit: z.number().int().min(1).max(100).default(20),
}).strict();
const storageReplicaVerificationPayload = z.object({
  limit: z.number().int().min(1).max(500).default(100),
  cursor: z.string().trim().max(128).optional(),
}).strict();
const nativeStorageReplicationPayload = z.object({
  version: z.literal(1),
  requestId: z.uuid(),
  sourceNodeId: z.uuid(),
  targetNodeId: z.uuid(),
  organizationId: z.uuid(),
  applicationId: z.uuid(),
  objectId: z.string().regex(/^[a-f0-9]{64}$/u),
  operation: z.enum(["PUT", "DELETE"]),
  generation: z.number().int().safe().nonnegative(),
  fencingToken: z.number().int().safe().nonnegative(),
  bodySha256: z.string().regex(/^[a-f0-9]{64}$/u),
  bodyLength: z.number().int().safe().nonnegative().max(64 * 1024 * 1024),
  configurationVersion: z.number().int().positive().optional(),
  eligiblePeerNodeIds: z.array(z.uuid()).max(32).optional(),
}).strict();

export const queueJobTypes = [
  "DOMAIN_MONITOR",
  "DOMAIN_VERIFICATION",
  "TLS_RENEWAL_DISPATCH",
  "MAIL_DELIVERY",
  "SUPPORT_SLA_CHECK",
  "SUPPORT_ATTACHMENT_SCAN",
  "NATIVE_STORAGE_REPLICATION",
  "ANALYTICS_ROLLUP",
  "BILLING_METER_SYNC",
  "BILLING_RECONCILIATION",
  "ALERT_EVALUATION",
  "ALERT_NOTIFICATION_DELIVERY",
  "HOST_METRICS_COLLECTION",
  "STORAGE_HEALTH_COLLECTION",
  "STORAGE_INTEGRITY_SCAN",
  "STORAGE_REPLICATION",
  "STORAGE_NODE_HEALTH",
  "STORAGE_RECOVERY",
  "STORAGE_REBALANCE",
  "STORAGE_REPLICA_VERIFICATION",
] as const;
export type QueueJobType = (typeof queueJobTypes)[number];
export const backgroundQueueJobTypes: readonly Exclude<
  QueueJobType,
  "NATIVE_STORAGE_REPLICATION"
>[] = [
  "DOMAIN_MONITOR",
  "DOMAIN_VERIFICATION",
  "TLS_RENEWAL_DISPATCH",
  "MAIL_DELIVERY",
  "SUPPORT_SLA_CHECK",
  "SUPPORT_ATTACHMENT_SCAN",
  "ANALYTICS_ROLLUP",
  "BILLING_METER_SYNC",
  "BILLING_RECONCILIATION",
  "ALERT_EVALUATION",
  "ALERT_NOTIFICATION_DELIVERY",
  "HOST_METRICS_COLLECTION",
  "STORAGE_HEALTH_COLLECTION",
  "STORAGE_INTEGRITY_SCAN",
  "STORAGE_REPLICATION",
  "STORAGE_NODE_HEALTH",
  "STORAGE_RECOVERY",
  "STORAGE_REBALANCE",
  "STORAGE_REPLICA_VERIFICATION",
];
export type QueueJobPayload =
  | z.infer<typeof domainMonitorPayload>
  | z.infer<typeof domainVerificationPayload>
  | z.infer<typeof tlsRenewalPayload>
  | z.infer<typeof mailDeliveryPayload>
  | z.infer<typeof supportSlaPayload>
  | z.infer<typeof supportAttachmentScanPayload>
  | z.infer<typeof nativeStorageReplicationPayload>
  | z.infer<typeof analyticsRollupPayload>
  | z.infer<typeof billingMeterSyncPayload>
  | z.infer<typeof billingReconciliationPayload>
  | z.infer<typeof alertEvaluationPayload>
  | z.infer<typeof alertNotificationDeliveryPayload>
  | z.infer<typeof hostMetricsCollectionPayload>
  | z.infer<typeof storageHealthCollectionPayload>
  | z.infer<typeof storageIntegrityScanPayload>
  | z.infer<typeof storageReplicationPayload>
  | z.infer<typeof storageNodeHealthPayload>
  | z.infer<typeof storageRecoveryPayload>
  | z.infer<typeof storageRebalancePayload>
  | z.infer<typeof storageReplicaVerificationPayload>;

export function parseQueueJobPayload(
  jobType: QueueJobType,
  payload: unknown,
): QueueJobPayload {
  switch (jobType) {
    case "DOMAIN_MONITOR":
      return domainMonitorPayload.parse(payload);
    case "DOMAIN_VERIFICATION":
      return domainVerificationPayload.parse(payload);
    case "TLS_RENEWAL_DISPATCH":
      return tlsRenewalPayload.parse(payload);
    case "MAIL_DELIVERY":
      return mailDeliveryPayload.parse(payload);
    case "SUPPORT_SLA_CHECK":
      return supportSlaPayload.parse(payload);
    case "SUPPORT_ATTACHMENT_SCAN":
      return supportAttachmentScanPayload.parse(payload);
    case "NATIVE_STORAGE_REPLICATION":
      return nativeStorageReplicationPayload.parse(payload);
    case "ANALYTICS_ROLLUP":
      return analyticsRollupPayload.parse(payload);
    case "BILLING_METER_SYNC":
      return billingMeterSyncPayload.parse(payload);
    case "BILLING_RECONCILIATION":
      return billingReconciliationPayload.parse(payload);
    case "ALERT_EVALUATION":
      return alertEvaluationPayload.parse(payload);
    case "ALERT_NOTIFICATION_DELIVERY":
      return alertNotificationDeliveryPayload.parse(payload);
    case "HOST_METRICS_COLLECTION":
      return hostMetricsCollectionPayload.parse(payload);
    case "STORAGE_HEALTH_COLLECTION":
      return storageHealthCollectionPayload.parse(payload);
    case "STORAGE_INTEGRITY_SCAN":
      return storageIntegrityScanPayload.parse(payload);
    case "STORAGE_REPLICATION":
      return storageReplicationPayload.parse(payload);
    case "STORAGE_NODE_HEALTH":
      return storageNodeHealthPayload.parse(payload);
    case "STORAGE_RECOVERY":
      return storageRecoveryPayload.parse(payload);
    case "STORAGE_REBALANCE":
      return storageRebalancePayload.parse(payload);
    case "STORAGE_REPLICA_VERIFICATION":
      return storageReplicaVerificationPayload.parse(payload);
  }
}

export class QueueExecutionError extends Error {
  readonly code: string;
  readonly retryable: boolean;

  constructor(code: string, retryable: boolean) {
    super(code);
    this.name = "QueueExecutionError";
    this.code = code;
    this.retryable = retryable;
  }
}

export class QueueIdempotencyConflictError extends Error {
  constructor() {
    super("An idempotency key is already associated with a different job payload");
    this.name = "QueueIdempotencyConflictError";
  }
}

export class QueueCapacityError extends Error {
  constructor() {
    super("Organization has reached the persistent job queue capacity");
    this.name = "QueueCapacityError";
  }
}

export interface EnqueueQueueJobInput {
  readonly organizationId: string;
  readonly createdById?: string | null;
  readonly jobType: QueueJobType;
  readonly payload: unknown;
  readonly idempotencyKey: string;
  readonly priority?: number;
  readonly availableAt?: Date;
  readonly maxAttempts?: number;
  readonly workerCredentials?: QueueWorkerCredentials;
}

export interface ClaimedQueueJob {
  readonly id: string;
  readonly organizationId: string;
  readonly jobType: QueueJobType;
  readonly schemaVersion: number;
  readonly payload: Prisma.JsonValue;
  readonly attemptCount: number;
  readonly maxAttempts: number;
  readonly startedAt: Date;
  readonly leaseOwner: string;
  readonly leaseToken: string;
  readonly attemptId: string;
}

export function calculateQueueRetryDelay(
  attemptNumber: number,
  random: () => number = Math.random,
): number {
  if (!Number.isSafeInteger(attemptNumber) || attemptNumber < 1) return 1_000;
  const exponential = Math.min(300_000, 1_000 * (2 ** Math.min(attemptNumber - 1, 16)));
  const jitter = Math.min(1, Math.max(0, random()));
  return Math.round(exponential * (0.8 + jitter * 0.4));
}

function canonicalizePayload(payload: unknown): unknown {
  if (Array.isArray(payload)) return payload.map(canonicalizePayload);
  if (payload !== null && typeof payload === "object") {
    return Object.fromEntries(
      Object.entries(payload)
        .sort(([left], [right]) => left.localeCompare(right))
        .map(([key, value]) => [key, canonicalizePayload(value)]),
    );
  }
  return payload;
}

function serializedPayload(payload: unknown): string {
  const encoded = JSON.stringify(canonicalizePayload(payload));
  if (encoded === undefined || Buffer.byteLength(encoded, "utf8") > 16_384) {
    throw new Error("Queue payload must not exceed 16 KiB");
  }
  return encoded;
}

export async function enqueuePersistentJob(
  prisma: PrismaClient,
  input: EnqueueQueueJobInput,
): Promise<{ readonly job: Prisma.PersistentJobGetPayload<object>; readonly created: boolean }> {
  const payload = parseQueueJobPayload(input.jobType, input.payload);
  serializedPayload(payload);
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/.test(input.idempotencyKey)) {
    throw new Error("Queue idempotency key must be 8-128 safe characters");
  }
  const priority = input.priority ?? 0;
  const maxAttempts = input.maxAttempts ?? 5;
  if (!Number.isInteger(priority) || priority < -10 || priority > 10) {
    throw new Error("Queue priority must be between -10 and 10");
  }
  if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 20) {
    throw new Error("Queue max attempts must be between 1 and 20");
  }
  const inputJson: Prisma.InputJsonObject = payload;
  try {
    return await prisma.$transaction(async (transaction) => {
      if (input.workerCredentials) {
        await assertQueueWorkerAuthenticated(transaction, input.workerCredentials);
      }
      await transaction.$queryRaw`
      SELECT pg_advisory_xact_lock(hashtextextended(${input.organizationId}, 0))::text
      `;
      const existing = await transaction.persistentJob.findUnique({
        where: {
          organizationId_jobType_idempotencyKey: {
            organizationId: input.organizationId,
            jobType: input.jobType,
            idempotencyKey: input.idempotencyKey,
          },
        },
      });
      if (existing) {
        if (
          existing.schemaVersion !== 1 ||
          serializedPayload(existing.payload) !== serializedPayload(payload)
        ) {
          throw new QueueIdempotencyConflictError();
        }
        return { job: existing, created: false };
      }
      const pendingCount = await transaction.persistentJob.count({
        where: {
          organizationId: input.organizationId,
          status: { in: ["QUEUED", "RUNNING", "RETRY_SCHEDULED"] },
        },
      });
      if (pendingCount >= 10_000) throw new QueueCapacityError();
      const job = await transaction.persistentJob.create({
        data: {
          organizationId: input.organizationId,
          createdById: input.createdById ?? null,
          jobType: input.jobType,
          schemaVersion: 1,
          payload: inputJson,
          idempotencyKey: input.idempotencyKey,
          priority,
          availableAt: input.availableAt ?? new Date(),
          maxAttempts,
        },
      });
      return { job, created: true };
    });
  } catch (error) {
    if (
      error instanceof QueueCapacityError ||
      error instanceof QueueIdempotencyConflictError
    ) {
      throw error;
    }
    if (
      !(error instanceof Prisma.PrismaClientKnownRequestError) ||
      error.code !== "P2002"
    ) {
      throw error;
    }
    if (input.workerCredentials) {
      await requireQueueWorkerAuthenticated(prisma, input.workerCredentials);
    }
    const existing = await prisma.persistentJob.findUnique({
      where: {
        organizationId_jobType_idempotencyKey: {
          organizationId: input.organizationId,
          jobType: input.jobType,
          idempotencyKey: input.idempotencyKey,
        },
      },
    });
    if (!existing) throw error;
    if (
      existing.schemaVersion !== 1 ||
      serializedPayload(existing.payload) !== serializedPayload(payload)
    ) {
      throw new QueueIdempotencyConflictError();
    }
    return { job: existing, created: false };
  }
}

interface ClaimableJob {
  readonly id: string;
  readonly organizationId: string;
  readonly jobType: QueueJobType;
  readonly schemaVersion: number;
  readonly payload: Prisma.JsonValue;
  readonly attemptCount: number;
  readonly maxAttempts: number;
}

export interface PersistentJobClaimFilter {
  readonly jobTypes?: readonly QueueJobType[];
  readonly payloadContains?: Readonly<Record<string, string>>;
}

function claimFilterSql(filter: PersistentJobClaimFilter = {}): Prisma.Sql {
  const clauses: Prisma.Sql[] = [];
  const jobTypes = filter.jobTypes ?? backgroundQueueJobTypes;
  if (jobTypes.length === 0) {
    clauses.push(Prisma.sql`AND FALSE`);
  } else {
    clauses.push(
      Prisma.sql`AND "jobType"::text IN (${Prisma.join(jobTypes)})`,
    );
  }
  if (filter.payloadContains) {
    const entries = Object.entries(filter.payloadContains);
    if (
      entries.length === 0 ||
      entries.length > 8 ||
      entries.some(([key, value]) =>
        !/^[A-Za-z][A-Za-z0-9]{0,63}$/u.test(key) ||
        typeof value !== "string" ||
        value.length > 256
      )
    ) {
      throw new Error("Persistent job payload claim filter is invalid");
    }
    clauses.push(
      Prisma.sql`AND "payload" @> ${JSON.stringify(filter.payloadContains)}::jsonb`,
    );
  }
  return clauses.length > 0 ? Prisma.join(clauses, " ") : Prisma.empty;
}

export async function claimNextPersistentJob(
  prisma: PrismaClient,
  credentials: QueueWorkerCredentials,
  leaseDurationMs: number,
  filter: PersistentJobClaimFilter = {},
): Promise<ClaimedQueueJob | null> {
  const now = new Date();
  const leaseToken = randomUUID();
  const filterSql = claimFilterSql(filter);
  return prisma.$transaction(async (transaction) => {
    await assertQueueWorkerAuthenticated(transaction, credentials, now);
    const [candidate] = await transaction.$queryRaw<ClaimableJob[]>(Prisma.sql`
      SELECT "id", "organizationId", "jobType", "schemaVersion", "payload",
             "attemptCount", "maxAttempts"
      FROM "PersistentJob"
      WHERE "status" IN ('QUEUED', 'RETRY_SCHEDULED')
        AND "availableAt" <= ${now}
        AND "attemptCount" < "maxAttempts"
        ${filterSql}
      ORDER BY "priority" DESC, "availableAt" ASC, "createdAt" ASC, "id" ASC
      LIMIT 1
      FOR UPDATE SKIP LOCKED
    `);
    if (!candidate) return null;
    const attemptCount = candidate.attemptCount + 1;
    const leaseUntil = new Date(now.getTime() + leaseDurationMs);
    await transaction.persistentJob.update({
      where: { id: candidate.id },
      data: {
        status: "RUNNING",
        attemptCount,
        startedAt: now,
        leaseOwner: credentials.workerId,
        leaseToken,
        leaseUntil,
        completedAt: null,
      },
    });
    const attempt = await transaction.persistentJobAttempt.create({
      data: {
        jobId: candidate.id,
        attemptNumber: attemptCount,
        workerId: credentials.workerId,
        status: "RUNNING",
        startedAt: now,
      },
      select: { id: true },
    });
    return {
      ...candidate,
      attemptCount,
      startedAt: now,
      leaseOwner: credentials.workerId,
      leaseToken,
      attemptId: attempt.id,
    };
  });
}

export async function recoverExpiredPersistentJobs(
  prisma: PrismaClient,
  credentials: QueueWorkerCredentials,
  batchSize = 100,
  filter: PersistentJobClaimFilter = {},
): Promise<number> {
  const now = new Date();
  const filterSql = claimFilterSql(filter);
  return prisma.$transaction(async (transaction) => {
    await assertQueueWorkerAuthenticated(transaction, credentials, now);
    const expired = await transaction.$queryRaw<Array<{
      id: string;
      attemptCount: number;
      maxAttempts: number;
    }>>(Prisma.sql`
      SELECT "id", "attemptCount", "maxAttempts"
      FROM "PersistentJob"
      WHERE "status" = 'RUNNING'
        AND ("leaseUntil" IS NULL OR "leaseUntil" <= ${now})
        ${filterSql}
      ORDER BY "leaseUntil" ASC NULLS FIRST, "id" ASC
      LIMIT ${batchSize}
      FOR UPDATE SKIP LOCKED
    `);
    for (const job of expired) {
      const exhausted = job.attemptCount >= job.maxAttempts;
      await transaction.persistentJobAttempt.updateMany({
        where: { jobId: job.id, status: "RUNNING" },
        data: {
          status: exhausted ? "DEAD_LETTER" : "LEASE_EXPIRED",
          completedAt: now,
          errorCode: "worker_lease_expired",
          errorClass: "WorkerLeaseExpired",
        },
      });
      await transaction.persistentJob.update({
        where: { id: job.id },
        data: {
          status: exhausted ? "DEAD_LETTER" : "RETRY_SCHEDULED",
          availableAt: exhausted
            ? now
            : new Date(now.getTime() + calculateQueueRetryDelay(job.attemptCount)),
          leaseOwner: null,
          leaseToken: null,
          leaseUntil: null,
          completedAt: exhausted ? now : null,
          lastErrorCode: "worker_lease_expired",
        },
      });
    }
    return expired.length;
  });
}

export async function renewPersistentJobLease(
  prisma: PrismaClient,
  credentials: QueueWorkerCredentials,
  job: ClaimedQueueJob,
  leaseDurationMs: number,
): Promise<boolean> {
  if (credentials.workerId !== job.leaseOwner) {
    throw new QueueWorkerAuthenticationError();
  }
  return prisma.$transaction(async (transaction) => {
    await assertQueueWorkerAuthenticated(transaction, credentials);
    const result = await transaction.persistentJob.updateMany({
      where: {
        id: job.id,
        status: "RUNNING",
        leaseOwner: job.leaseOwner,
        leaseToken: job.leaseToken,
        leaseUntil: { gt: new Date() },
      },
      data: { leaseUntil: new Date(Date.now() + leaseDurationMs) },
    });
    return result.count === 1;
  });
}

function boundedJsonResult(result: unknown): Prisma.InputJsonValue | undefined {
  if (result === undefined) return undefined;
  const encoded = JSON.stringify(result);
  if (encoded === undefined || Buffer.byteLength(encoded, "utf8") > 8_192) {
    throw new QueueExecutionError("result_too_large", false);
  }
  return JSON.parse(encoded) as Prisma.InputJsonValue;
}

export async function completePersistentJob(
  prisma: PrismaClient,
  credentials: QueueWorkerCredentials,
  job: ClaimedQueueJob,
  result: unknown,
): Promise<boolean> {
  if (credentials.workerId !== job.leaseOwner) {
    throw new QueueWorkerAuthenticationError();
  }
  const now = new Date();
  const safeResult = boundedJsonResult(result);
  return prisma.$transaction(async (transaction) => {
    await assertQueueWorkerAuthenticated(transaction, credentials, now);
    const updated = await transaction.persistentJob.updateMany({
      where: {
        id: job.id,
        status: "RUNNING",
        leaseOwner: job.leaseOwner,
        leaseToken: job.leaseToken,
        leaseUntil: { gt: now },
      },
      data: {
        status: "SUCCEEDED",
        ...(safeResult !== undefined ? { result: safeResult } : {}),
        completedAt: now,
        leaseOwner: null,
        leaseToken: null,
        leaseUntil: null,
        lastErrorCode: null,
      },
    });
    if (updated.count !== 1) return false;
    await transaction.persistentJobAttempt.updateMany({
      where: { id: job.attemptId, status: "RUNNING" },
      data: {
        status: "SUCCEEDED",
        completedAt: now,
        durationMs: Math.max(0, now.getTime() - job.startedAt.getTime()),
        ...(safeResult !== undefined ? { result: safeResult } : {}),
      },
    });
    return true;
  });
}

export async function failPersistentJob(
  prisma: PrismaClient,
  credentials: QueueWorkerCredentials,
  job: ClaimedQueueJob,
  error: QueueExecutionError,
): Promise<"RETRY_SCHEDULED" | "FAILED" | "DEAD_LETTER" | "LEASE_LOST"> {
  if (credentials.workerId !== job.leaseOwner) {
    throw new QueueWorkerAuthenticationError();
  }
  const now = new Date();
  const status = !error.retryable
    ? "FAILED"
    : job.attemptCount >= job.maxAttempts
      ? "DEAD_LETTER"
      : "RETRY_SCHEDULED";
  const availableAt = status === "RETRY_SCHEDULED"
    ? new Date(now.getTime() + calculateQueueRetryDelay(job.attemptCount))
    : null;
  return prisma.$transaction(async (transaction) => {
    await assertQueueWorkerAuthenticated(transaction, credentials, now);
    const updated = await transaction.persistentJob.updateMany({
      where: {
        id: job.id,
        status: "RUNNING",
        leaseOwner: job.leaseOwner,
        leaseToken: job.leaseToken,
        leaseUntil: { gt: now },
      },
      data: {
        status,
        ...(availableAt ? { availableAt } : {}),
        completedAt: status === "RETRY_SCHEDULED" ? null : now,
        leaseOwner: null,
        leaseToken: null,
        leaseUntil: null,
        lastErrorCode: error.code,
      },
    });
    if (updated.count !== 1) return "LEASE_LOST";
    await transaction.persistentJobAttempt.updateMany({
      where: { id: job.attemptId, status: "RUNNING" },
      data: {
        status:
          status === "RETRY_SCHEDULED"
            ? "RETRY_SCHEDULED"
            : status === "FAILED"
              ? "FAILED"
              : "DEAD_LETTER",
        completedAt: now,
        durationMs: Math.max(0, now.getTime() - job.startedAt.getTime()),
        errorCode: error.code,
        errorClass: error.name.slice(0, 80),
      },
    });
    return status;
  });
}

export async function cleanPersistentJobHistory(
  prisma: PrismaClient,
  credentials: QueueWorkerCredentials,
  retentionDays = 90,
): Promise<number> {
  const cutoff = new Date(Date.now() - retentionDays * 86_400_000);
  return prisma.$transaction(async (transaction) => {
    await assertQueueWorkerAuthenticated(transaction, credentials);
    const deleted = await transaction.persistentJob.deleteMany({
      where: {
        status: { in: ["SUCCEEDED", "FAILED", "DEAD_LETTER", "CANCELLED"] },
        completedAt: { lt: cutoff },
      },
    });
    return deleted.count;
  });
}
