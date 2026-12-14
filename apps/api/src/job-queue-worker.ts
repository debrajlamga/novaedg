import type { FastifyInstance } from "fastify";
import { SupportAgentRole } from "./generated/prisma/client.js";
import { isTransactionalEmailReady, queueTransactionalEmail } from "./email-outbox.js";
import {
  calculateVerificationRetryDelay,
} from "./domain-monitor.js";
import { lookupDns } from "./dns-lookup.js";
import {
  verifyDnsChallenge,
  verifyHttpChallenge,
} from "./domain-verification.js";
import {
  backgroundQueueJobTypes,
  calculateQueueRetryDelay,
  claimNextPersistentJob,
  cleanPersistentJobHistory,
  completePersistentJob,
  enqueuePersistentJob,
  failPersistentJob,
  parseQueueJobPayload,
  QueueCapacityError,
  QueueExecutionError,
  recoverExpiredPersistentJobs,
  renewPersistentJobLease,
  type ClaimedQueueJob,
} from "./job-queue.js";
import {
  cleanEmailHistory,
  deliverEmailMessage,
  markAcceptedMailAsUnknown,
} from "./email-delivery.js";
import { ClamAvError, scanWithClamAv } from "./support-attachment-scanner.js";
import {
  assertQueueWorkerAuthenticated,
  requireQueueWorkerAuthenticated,
  QueueWorkerAuthenticationError,
  type QueueWorkerCredentials,
} from "./queue-worker-auth.js";
import { withQueueDatabaseRetry } from "./queue-worker-retry.js";
import {
  captureStorageSnapshots,
  compactHourlyToDaily,
  runAnalyticsRollup,
} from "./analytics-rollup.js";
import {
  syncBillingMetersForOrganization,
  syncStorageConsumptionMeter,
} from "./billing-meter-sync.js";
import { reconcileOrganizationUsage } from "./billing-reconciliation.js";
import {
  defaultSignalContext,
  evaluateAlertRule,
  retryAlertNotification,
  runAlertEvaluation,
} from "./alerting.js";
import {
  collectHostMetrics,
  defaultHostCollectorContext,
  rollupHostMetricSamples,
} from "./host-metrics.js";
import {
  collectStorageHealth,
  pruneIntegrityFindings,
  runIntegrityScanBatch,
  startIntegrityScan,
} from "./storage-health.js";
import {
  executeReplicationTask,
  refreshStorageNodeHealth,
  runDueReplicationTasks,
} from "./storage-replication.js";
import {
  auditNodeReplicas,
  executeRecoveryTask,
  refreshNodeCapacity,
  runDueRecoveryTasks,
  verifyAllReplicas,
} from "./storage-reliability.js";
import { SYSTEM_MAIL_ORGANIZATION_ID } from "./email-content.js";

type WorkerOptions = {
  readonly credentials: QueueWorkerCredentials;
  readonly concurrency?: number;
  readonly pollIntervalMs?: number;
  readonly leaseDurationMs?: number;
  readonly onAuthenticationFailure?: () => void;
};

function queueErrorCode(error: unknown): string {
  if (
    error instanceof Error &&
    "code" in error &&
    typeof error.code === "string" &&
    /^[A-Za-z0-9_.-]{1,80}$/.test(error.code)
  ) {
    return error.code;
  }
  return error instanceof Error
    ? error.name.slice(0, 80)
    : "UnknownError";
}

async function runDomainMonitor(
  server: FastifyInstance,
  job: ClaimedQueueJob,
  payload: { monitoringJobId: string },
): Promise<unknown> {
  const record = await server.prisma.domainMonitoringJob.findFirst({
    where: {
      id: payload.monitoringJobId,
      domain: { organizationId: job.organizationId },
    },
    include: {
      domain: { select: { id: true, domain: true, organizationId: true } },
    },
  });
  if (!record) return { skipped: "no_longer_exists" };
  if (record.status !== "ENABLED") return { skipped: "disabled" };
  const now = new Date();
  if (record.nextCheckAt > now) return { skipped: "not_due" };
  const leaseUntil = new Date(
    now.getTime() + Math.max(30_000, server.appConfig.domainVerificationTimeoutMs * 15),
  );
  const claimed = await server.prisma.domainMonitoringJob.updateMany({
    where: {
      id: record.id,
      status: "ENABLED",
      nextCheckAt: { lte: now },
      OR: [{ leaseUntil: null }, { leaseUntil: { lte: now } }],
    },
    data: { runningAt: now, leaseUntil },
  });
  if (claimed.count !== 1) {
    const current = await server.prisma.domainMonitoringJob.findUnique({
      where: { id: record.id },
      select: { status: true, nextCheckAt: true },
    });
    if (!current || current.status !== "ENABLED" || current.nextCheckAt > now) {
      return { skipped: "no_longer_due" };
    }
    throw new QueueExecutionError("domain_monitor_lease_busy", true);
  }

  const startedAt = Date.now();
  let status: "SUCCEEDED" | "FAILED" | "TIMEOUT" = "FAILED";
  let responseStatus = "SERVFAIL";
  let errorCode: string | null = null;
  try {
    const result = await lookupDns(
      record.domain.domain,
      "NS",
      server.appConfig.dnsResolvers,
      server.appConfig.domainVerificationTimeoutMs,
    );
    responseStatus = result.responseStatus;
    status =
      result.responseStatus === "NOERROR"
        ? "SUCCEEDED"
        : result.responseStatus === "TIMEOUT"
          ? "TIMEOUT"
          : "FAILED";
  } catch (error) {
    errorCode = queueErrorCode(error);
  }

  const checkedAt = new Date();
  const durationMs = Math.max(0, Date.now() - startedAt);
  const consecutiveFailures =
    status === "SUCCEEDED" ? 0 : record.consecutiveFailures + 1;
  const exhausted = consecutiveFailures > server.appConfig.workerMaxRetries;
  const retryDelay = Math.min(
    86_400_000,
    record.intervalMs * (2 ** Math.min(consecutiveFailures - 1, 8)),
  );
  const nextCheckAt = exhausted
    ? new Date(checkedAt.getTime() + 86_400_000)
    : new Date(checkedAt.getTime() + (
      status === "SUCCEEDED" ? record.intervalMs : retryDelay
    ));

  await server.prisma.$transaction(async (transaction) => {
    await transaction.domainMonitorAttempt.create({
      data: {
        domainId: record.domainId,
        status,
        durationMs,
        responseStatus,
        ...(errorCode ? { errorCode } : {}),
      },
    });
    const updated = await transaction.domainMonitoringJob.updateMany({
      where: { id: record.id, leaseUntil },
      data: {
        status: exhausted ? "ERROR" : "ENABLED",
        nextCheckAt,
        lastCheckedAt: checkedAt,
        leaseUntil: null,
        runningAt: null,
        ...(status === "SUCCEEDED"
          ? {
              lastSuccessAt: checkedAt,
              consecutiveFailures: 0,
            }
          : {
              consecutiveFailures,
              failureCount: { increment: 1 },
              lastFailureAt: checkedAt,
            }),
      },
    });
    if (updated.count !== 1) {
      throw new QueueExecutionError("domain_monitor_lease_lost", true);
    }
    await transaction.managedDomain.update({
      where: { id: record.domainId },
      data: { lastCheckedAt: checkedAt },
    });
  });
  return { status, responseStatus, durationMs, retryScheduled: status !== "SUCCEEDED" && !exhausted };
}

async function runDomainVerification(
  server: FastifyInstance,
  job: ClaimedQueueJob,
  payload: { verificationId: string },
): Promise<unknown> {
  const verification = await server.prisma.domainVerification.findFirst({
    where: {
      id: payload.verificationId,
      domain: { organizationId: job.organizationId },
    },
    include: {
      domain: { select: { id: true, domain: true, organizationId: true } },
    },
  });
  if (!verification) return { skipped: "no_longer_exists" };
  if (
    verification.status !== "PENDING" &&
    verification.status !== "RETRY_SCHEDULED" &&
    verification.status !== "RUNNING"
  ) {
    return { skipped: "not_pending" };
  }
  const now = new Date();
  if (verification.expiresAt <= now) {
    await server.prisma.domainVerification.updateMany({
      where: { id: verification.id, status: verification.status },
      data: {
        status: "EXPIRED",
        completedAt: now,
        retryAt: null,
        leaseUntil: null,
        runningAt: null,
      },
    });
    return { expired: true };
  }
  if (verification.retryAt && verification.retryAt > now) {
    return { skipped: "not_due" };
  }
  if (
    verification.status === "RUNNING" &&
    verification.leaseUntil !== null &&
    verification.leaseUntil > now
  ) {
    throw new QueueExecutionError("domain_verification_lease_busy", true);
  }
  const leaseUntil = new Date(
    now.getTime() + Math.max(30_000, server.appConfig.domainVerificationTimeoutMs * 15),
  );
  const claimed = await server.prisma.domainVerification.updateMany({
    where: {
      id: verification.id,
      status: verification.status,
      expiresAt: { gt: now },
      OR: [{ leaseUntil: null }, { leaseUntil: { lte: now } }],
    },
    data: {
      status: "RUNNING",
      runningAt: now,
      leaseUntil,
      attemptNumber: { increment: 1 },
      lastCheckedAt: now,
    },
  });
  if (claimed.count !== 1) {
    const current = await server.prisma.domainVerification.findUnique({
      where: { id: verification.id },
      select: { status: true, leaseUntil: true },
    });
    if (!current || current.status === "VERIFIED" || current.status === "FAILED") {
      return { skipped: "already_completed" };
    }
    throw new QueueExecutionError("domain_verification_lease_busy", true);
  }

  let verified = false;
  let errorCode: string | null = null;
  try {
    verified =
      verification.method === "HTTP" || verification.method === "HTTPS"
        ? await verifyHttpChallenge(
          verification.domain.domain,
          verification.tokenHash,
          server.appConfig.domainVerificationResolvers,
          server.appConfig.domainVerificationTimeoutMs,
          undefined,
          undefined,
          verification.method,
        )
        : await verifyDnsChallenge(
          verification.method,
          verification.domain.domain,
          verification.tokenHash,
          server.appConfig.domainVerificationResolvers,
          server.appConfig.domainVerificationTimeoutMs,
        );
  } catch (error) {
    errorCode = queueErrorCode(error);
  }

  const completedAt = new Date();
  const attemptNumber = verification.attemptNumber + 1;
  if (verified) {
    await server.prisma.$transaction(async (transaction) => {
      const updated = await transaction.domainVerification.updateMany({
        where: {
          id: verification.id,
          status: "RUNNING",
          leaseUntil,
          expiresAt: { gt: completedAt },
        },
        data: {
          status: "VERIFIED",
          runningAt: null,
          leaseUntil: null,
          retryAt: null,
          completedAt,
          errorCode: null,
          verifiedAt: completedAt,
        },
      });
      if (updated.count !== 1) {
        throw new QueueExecutionError("domain_verification_lease_lost", true);
      }
      await transaction.managedDomain.update({
        where: { id: verification.domainId },
        data: { lastCheckedAt: completedAt },
      });
    });
    return { verified: true };
  }

  if (verification.expiresAt <= completedAt) {
    const updated = await server.prisma.domainVerification.updateMany({
      where: { id: verification.id, status: "RUNNING", leaseUntil },
      data: {
        status: "EXPIRED",
        runningAt: null,
        leaseUntil: null,
        retryAt: null,
        completedAt,
        errorCode: errorCode ?? "CHALLENGE_NOT_FOUND",
      },
    });
    if (updated.count !== 1) {
      throw new QueueExecutionError("domain_verification_lease_lost", true);
    }
    return { verified: false, expired: true };
  }
  if (attemptNumber >= server.appConfig.workerMaxRetries) {
    const updated = await server.prisma.domainVerification.updateMany({
      where: { id: verification.id, status: "RUNNING", leaseUntil },
      data: {
        status: "FAILED",
        runningAt: null,
        leaseUntil: null,
        retryAt: null,
        completedAt,
        errorCode: errorCode ?? "CHALLENGE_NOT_FOUND",
      },
    });
    if (updated.count !== 1) {
      throw new QueueExecutionError("domain_verification_lease_lost", true);
    }
    return { verified: false, failed: true };
  }
  const retryDelay = errorCode
    ? calculateQueueRetryDelay(attemptNumber)
    : calculateVerificationRetryDelay(attemptNumber);
  const updated = await server.prisma.domainVerification.updateMany({
    where: { id: verification.id, status: "RUNNING", leaseUntil },
    data: {
      status: "RETRY_SCHEDULED",
      runningAt: null,
      leaseUntil: null,
      retryAt: new Date(completedAt.getTime() + retryDelay),
      errorCode,
    },
  });
  if (updated.count !== 1) {
    throw new QueueExecutionError("domain_verification_lease_lost", true);
  }
  return { verified: false, retryScheduled: true };
}

async function runTlsRenewalDispatch(
  server: FastifyInstance,
  job: ClaimedQueueJob,
  payload: { certificateId: string },
): Promise<unknown> {
  return server.prisma.$transaction(async (transaction) => {
    const certificates = await transaction.$queryRaw<Array<{
      id: string;
      status: string;
      deletedAt: Date | null;
    }>>`
      SELECT "id", "status", "deletedAt"
      FROM "TlsCertificate"
      WHERE "id" = ${payload.certificateId}::uuid
        AND "organizationId" = ${job.organizationId}::uuid
      FOR UPDATE
    `;
    const certificate = certificates[0];
    if (!certificate || certificate.deletedAt) {
      throw new QueueExecutionError("certificate_not_found", false);
    }
    if (certificate.status === "REVOKED" || certificate.status === "DELETED") {
      throw new QueueExecutionError("certificate_not_renewable", false);
    }
    const existing = await transaction.tlsRenewalJob.findFirst({
      where: {
        organizationId: job.organizationId,
        certificateId: payload.certificateId,
      },
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    });
    if (existing?.status === "RUNNING") {
      return { renewalStatus: "already_running" };
    }
    const nextAttemptAt = new Date();
    if (existing) {
      await transaction.tlsRenewalJob.update({
        where: { id: existing.id },
        data: {
          status: "PENDING",
          runningAt: null,
          leaseUntil: null,
          nextAttemptAt,
          retryCount: 0,
          lastErrorCode: null,
          lastErrorRedacted: null,
        },
      });
    } else {
      await transaction.tlsRenewalJob.create({
        data: {
          organizationId: job.organizationId,
          certificateId: payload.certificateId,
          status: "PENDING",
          nextAttemptAt,
        },
      });
    }
    return {
      renewalStatus: "queued_for_existing_tls_worker",
      issued: false,
    };
  });
}

export async function executeQueueJob(
  server: FastifyInstance,
  job: ClaimedQueueJob,
): Promise<unknown> {
  if (job.schemaVersion !== 1) {
    throw new QueueExecutionError("unsupported_payload_schema_version", false);
  }
  switch (job.jobType) {
    case "DOMAIN_MONITOR": {
      const payload = parseQueueJobPayload(job.jobType, job.payload);
      if (!("monitoringJobId" in payload)) {
        throw new QueueExecutionError("invalid_job_payload", false);
      }
      return runDomainMonitor(server, job, payload);
    }
    case "DOMAIN_VERIFICATION": {
      const payload = parseQueueJobPayload(job.jobType, job.payload);
      if (!("verificationId" in payload)) {
        throw new QueueExecutionError("invalid_job_payload", false);
      }
      return runDomainVerification(server, job, payload);
    }
    case "TLS_RENEWAL_DISPATCH": {
      const payload = parseQueueJobPayload(job.jobType, job.payload);
      if (!("certificateId" in payload)) {
        throw new QueueExecutionError("invalid_job_payload", false);
      }
      return runTlsRenewalDispatch(server, job, payload);
    }
    case "MAIL_DELIVERY": {
      const payload = parseQueueJobPayload(job.jobType, job.payload);
      if (!("emailMessageId" in payload)) {
        throw new QueueExecutionError("invalid_job_payload", false);
      }
      return deliverEmailMessage(server, job, payload.emailMessageId);
    }
    case "SUPPORT_SLA_CHECK": {
      const payload = parseQueueJobPayload(job.jobType, job.payload);
      if (!("ticketId" in payload) || !("slaType" in payload)) {
        throw new QueueExecutionError("invalid_job_payload", false);
      }
      const ticket = await server.prisma.supportTicket.findFirst({
        where: {
          id: payload.ticketId,
          organizationId: job.organizationId,
        },
        select: {
          id: true,
          ticketNumber: true,
          status: true,
          firstResponseAt: true,
          firstResponseDueAt: true,
          resolutionDueAt: true,
          resolvedAt: true,
          escalatedAt: true,
        },
      });
      if (!ticket) return { skipped: "ticket_not_found" };
      const currentDueAt = payload.slaType === "FIRST_RESPONSE"
        ? ticket.firstResponseDueAt
        : ticket.resolutionDueAt;
      if (!currentDueAt || currentDueAt.toISOString() !== payload.dueAt) {
        return { skipped: "deadline_changed" };
      }
      if (ticket.status === "WAITING_FOR_CUSTOMER") return { skipped: "sla_paused" };
      const completedAt = payload.slaType === "FIRST_RESPONSE"
        ? ticket.firstResponseAt
        : ticket.resolvedAt;
      if (completedAt) {
        if (payload.warning) return { skipped: "sla_completed_before_warning" };
        const achievedOnTime = completedAt.getTime() <= currentDueAt.getTime();
        await server.prisma.supportSlaEvent.upsert({
          where: {
            ticketId_type_dueAt: {
              ticketId: ticket.id,
              type: achievedOnTime ? payload.slaType : "BREACH",
              dueAt: currentDueAt,
            },
          },
          create: {
            ticketId: ticket.id,
            type: achievedOnTime ? payload.slaType : "BREACH",
            dueAt: currentDueAt,
            details: achievedOnTime
              ? { slaType: payload.slaType, outcome: "met", completedAt: completedAt.toISOString() }
              : { slaType: payload.slaType, outcome: "missed", completedAt: completedAt.toISOString() },
          },
          update: {},
        });
        return { recorded: achievedOnTime ? "met" : "missed", slaType: payload.slaType };
      }
      if (ticket.status === "CLOSED" || ticket.status === "RESOLVED") {
        return { skipped: "ticket_closed_before_sla_check" };
      }
      const eventType = payload.warning ? "WARNING" : "BREACH";
      if (payload.warning) {
        await server.prisma.supportSlaEvent.upsert({
          where: {
            ticketId_type_dueAt: {
              ticketId: ticket.id,
              type: "WARNING",
              dueAt: new Date(payload.dueAt),
            },
          },
          create: {
            ticketId: ticket.id,
            type: "WARNING",
            dueAt: new Date(payload.dueAt),
            details: { slaType: payload.slaType, outcome: "warning" },
          },
          update: {},
        });
        return { recorded: "warning", slaType: payload.slaType };
      }
      await server.prisma.$transaction(async (transaction) => {
        await transaction.supportSlaEvent.upsert({
          where: {
            ticketId_type_dueAt: {
              ticketId: ticket.id,
              type: payload.warning ? "WARNING" : "BREACH",
              dueAt: new Date(payload.dueAt),
            },
          },
          create: {
            ticketId: ticket.id,
            type: eventType,
            dueAt: new Date(payload.dueAt),
            details: { slaType: payload.slaType, outcome: payload.warning ? "warning" : "breach" },
          },
          update: {},
        });
        if (!ticket.escalatedAt) {
          await transaction.supportTicket.updateMany({
            where: {
              id: ticket.id,
              organizationId: job.organizationId,
              firstResponseAt: null,
              escalatedAt: null,
            },
            data: { escalatedAt: new Date() },
          });
        }
      });
      let escalationNotificationsQueued = 0;
      if (!payload.warning && await isTransactionalEmailReady(server)) {
        const recipients = await server.prisma.user.findMany({
          where: {
            supportAgent: {
              active: true,
              role: { in: [SupportAgentRole.SENIOR, SupportAgentRole.ADMIN] },
            },
          },
          select: { id: true, email: true },
        });
        for (const recipient of recipients) {
          await server.prisma.$transaction(async (transaction) => {
            const queued = await queueTransactionalEmail(server, transaction, {
              recipient: recipient.email,
              templateId: "support_ticket_update",
              values: { details: `${ticket.ticketNumber}: ${payload.slaType.toLowerCase()} SLA breached` },
              idempotencyKey: `support:${ticket.id}:sla-escalation:${payload.slaType.toLowerCase()}:${payload.dueAt}:${recipient.id.replaceAll("-", "").slice(0, 16)}`,
            });
            if (queued.created) escalationNotificationsQueued += 1;
          });
        }
      }
      return {
        recorded: eventType === "BREACH" ? "breach" : "warning",
        slaType: payload.slaType,
        escalationNotificationsQueued,
      };
    }
    case "SUPPORT_ATTACHMENT_SCAN": {
      const payload = parseQueueJobPayload(job.jobType, job.payload);
      if (!("attachmentId" in payload)) {
        throw new QueueExecutionError("invalid_job_payload", false);
      }
      const attachment = await server.prisma.supportAttachment.findFirst({
        where: {
          id: payload.attachmentId,
          message: { ticket: { organizationId: job.organizationId } },
        },
        include: {
          message: {
            select: { ticket: { select: { organizationId: true } } },
          },
        },
      });
      if (!attachment) return { skipped: "attachment_not_found" };
      if (attachment.scanStatus === "CLEAN" || attachment.scanStatus === "INFECTED") {
        return { skipped: "already_scanned", scanStatus: attachment.scanStatus };
      }
      const claimed = await server.prisma.supportAttachment.updateMany({
        where: {
          id: attachment.id,
          scanStatus: { in: ["PENDING", "SCANNING", "ERROR"] },
        },
        data: {
          scanStatus: "SCANNING",
          scannedAt: null,
          scannerResult: null,
          scanAttempts: { increment: 1 },
        },
      });
      if (claimed.count !== 1) return { skipped: "already_claimed" };
      const encryption = server.appConfig.emailEncryptionKeyProvider;
      if (!encryption) {
        await server.prisma.supportAttachment.update({
          where: { id: attachment.id },
          data: { scanStatus: "ERROR", scannerResult: "encryption_unavailable" },
        });
        throw new QueueExecutionError("support_attachment_encryption_unavailable", true);
      }
      const plaintext = encryption.decrypt({
        ciphertext: Buffer.from(attachment.encryptedContent),
        iv: Buffer.from(attachment.contentIv),
        tag: Buffer.from(attachment.contentTag),
      }, attachment.encryptionKeyVersion);
      try {
        const scan = await scanWithClamAv(plaintext, {
          host: server.appConfig.clamAvHost,
          port: server.appConfig.clamAvPort,
          timeoutMs: server.appConfig.clamAvTimeoutMs,
        });
        const scanStatus = scan.clean ? "CLEAN" : "INFECTED";
        await server.prisma.supportAttachment.updateMany({
          where: { id: attachment.id, scanStatus: "SCANNING" },
          data: {
            scanStatus,
            scannedAt: new Date(),
            scannerResult: scan.result.slice(0, 255),
          },
        });
        return { scanStatus };
      } catch (error) {
        await server.prisma.supportAttachment.updateMany({
          where: { id: attachment.id, scanStatus: "SCANNING" },
          data: { scanStatus: "ERROR", scannerResult: error instanceof Error ? error.name.slice(0, 255) : "scanner_error" },
        });
        if (error instanceof QueueExecutionError) throw error;
        throw new QueueExecutionError(
          error instanceof Error && "code" in error && typeof error.code === "string"
            ? error.code
            : "support_attachment_scan_failed",
          error instanceof ClamAvError && error.retryable,
        );
      } finally {
        plaintext.fill(0);
      }
    }
    case "NATIVE_STORAGE_REPLICATION":
      throw new QueueExecutionError("storage_node_worker_required", false);
    case "ANALYTICS_ROLLUP": {
      const payload = parseQueueJobPayload(job.jobType, job.payload);
      if (!("granularity" in payload)) {
        throw new QueueExecutionError("invalid_job_payload", false);
      }
      const result = await runAnalyticsRollup(
        server.prisma,
        job.organizationId,
        payload.granularity,
      );
      // Prompt 09: after daily rollups from minutes, compact hourly
      // rows into persisted daily rows and apply guarded retention.
      let compaction = null;
      if (payload.granularity === "DAY") {
        compaction = await compactHourlyToDaily(server.prisma, job.organizationId, {
          hourlyRetentionDays: server.appConfig.analyticsHourlyRetentionDays,
          dailyRetentionDays: server.appConfig.analyticsDailyRetentionDays,
        });
      }
      let snapshotsCaptured = 0;
      if (payload.granularity === "HOUR") {
        const capturedAt = new Date();
        capturedAt.setUTCMinutes(0, 0, 0);
        snapshotsCaptured = await captureStorageSnapshots(
          server.prisma,
          job.organizationId,
          capturedAt,
        );
      }
      return { ...result, snapshotsCaptured, compaction };
    }
    case "BILLING_METER_SYNC": {
      const payload = parseQueueJobPayload(job.jobType, job.payload);
      if (!("granularity" in payload)) {
        throw new QueueExecutionError("invalid_job_payload", false);
      }
      const result = await syncBillingMetersForOrganization(
        server.prisma,
        job.organizationId,
        { granularity: payload.granularity, trigger: "job" },
      );
      const capturedAt = new Date();
      capturedAt.setUTCMinutes(0, 0, 0);
      const storage = await syncStorageConsumptionMeter(
        server.prisma,
        job.organizationId,
        capturedAt,
      );
      return { ...result, storageConsumptionCreated: storage.created };
    }
    case "BILLING_RECONCILIATION": {
      const payload = parseQueueJobPayload(job.jobType, job.payload);
      if (!("granularity" in payload) || !("repair" in payload)) {
        throw new QueueExecutionError("invalid_job_payload", false);
      }
      const result = await reconcileOrganizationUsage(
        server.prisma,
        job.organizationId,
        {
          granularity: payload.granularity,
          repair: payload.repair,
          trigger: "job",
        },
      );
      const { details, ...summary } = result;
      void details;
      return summary;
    }
    case "ALERT_EVALUATION": {
      const payload = parseQueueJobPayload(job.jobType, job.payload);
      if (!("scope" in payload)) {
        throw new QueueExecutionError("invalid_job_payload", false);
      }
      const context = defaultSignalContext(server);
      if (payload.scope === "ORGANIZATION") {
        const rules = await server.prisma.alertRule.findMany({
          where: { organizationId: job.organizationId, scope: "ORGANIZATION", enabled: true },
          select: { id: true },
          take: 200,
        });
        let fired = 0;
        for (const rule of rules) {
          const result = await evaluateAlertRule(server, rule.id, context);
          if (result.incidentStatus === "FIRING") fired += 1;
        }
        return { rulesEvaluated: rules.length, firing: fired };
      }
      return runAlertEvaluation(server, context);
    }
    case "ALERT_NOTIFICATION_DELIVERY": {
      const payload = parseQueueJobPayload(job.jobType, job.payload);
      if (!("notificationId" in payload)) {
        throw new QueueExecutionError("invalid_job_payload", false);
      }
      return retryAlertNotification(server, payload.notificationId);
    }
    case "HOST_METRICS_COLLECTION": {
      const payload = parseQueueJobPayload(job.jobType, job.payload);
      if (!("trigger" in payload)) {
        throw new QueueExecutionError("invalid_job_payload", false);
      }
      const result = await collectHostMetrics(server.prisma, hostContextFor(server), {
        trigger: payload.trigger,
      });
      return {
        runId: result.runId,
        status: result.status,
        samplesWritten: result.samplesWritten,
        failures: result.failures,
      };
    }
    case "STORAGE_HEALTH_COLLECTION": {
      const payload = parseQueueJobPayload(job.jobType, job.payload);
      if (!("trigger" in payload)) {
        throw new QueueExecutionError("invalid_job_payload", false);
      }
      const result = await collectStorageHealth(storageHealthContextFor(server), {
        trigger: payload.trigger,
      });
      return { ...result };
    }
    case "STORAGE_INTEGRITY_SCAN": {
      const payload = parseQueueJobPayload(job.jobType, job.payload);
      if (!("batchSize" in payload)) {
        throw new QueueExecutionError("invalid_job_payload", false);
      }
      // L5-07 global scan semaphore: at most 2 scans run concurrently
      // across all workers; excess jobs retry later instead of
      // multiplying disk I/O.
      if (payload.scanId) {
        const runningOthers = await server.prisma.storageIntegrityScan.count({
          where: { status: "RUNNING", id: { not: payload.scanId } },
        });
        if (runningOthers >= 2) {
          throw new QueueExecutionError("scan_concurrency_limit", true);
        }
      }
      const context = storageHealthContextFor(server);
      const scanId = payload.scanId ?? (await startIntegrityScan(server.prisma, { trigger: "job", batchSize: payload.batchSize }));
      const result = await runIntegrityScanBatch(context, scanId, { maxBatches: payload.maxBatches });
      if (!result.completed) {
        await enqueuePersistentJob(server.prisma, {
          organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
          jobType: "STORAGE_INTEGRITY_SCAN",
          payload: { scanId, batchSize: payload.batchSize, maxBatches: payload.maxBatches },
          idempotencyKey: `storage-scan:${scanId}:${result.scannedCount}`,
        }).catch(() => undefined);
      }
      return { ...result };
    }
    case "STORAGE_REPLICATION": {
      const payload = parseQueueJobPayload(job.jobType, job.payload);
      if (!("limit" in payload)) {
        throw new QueueExecutionError("invalid_job_payload", false);
      }
      if (!server.customerStorage) {
        throw new QueueExecutionError("storage_not_configured", false);
      }
      const config = replicationConfigFor(server);
      if (!config) {
        throw new QueueExecutionError("replication_not_configured", false);
      }
      const taskId = "taskId" in payload ? payload.taskId : undefined;
      if (taskId) {
        return executeReplicationTask(server.prisma, server.customerStorage, config, taskId);
      }
      return runDueReplicationTasks(server.prisma, server.customerStorage, config, {
        limit: payload.limit,
      });
    }
    case "STORAGE_NODE_HEALTH": {
      const config = replicationConfigFor(server);
      if (!config) {
        throw new QueueExecutionError("replication_not_configured", false);
      }
      const health = await refreshStorageNodeHealth(server.prisma, config);
      // L7-07: refresh measured capacity for healthy nodes during the
      // same sweep so placement decisions never rely on stale data.
      // Capacity is fetched from each node's real /v1/metrics; nodes
      // without a probe tenant scope are skipped (stay null).
      const healthyNodes = await server.prisma.storageNode.findMany({
        where: { enabled: true, status: "HEALTHY" },
        select: { id: true, endpoint: true, credentialRef: true },
        take: 100,
      });
      let capacityRefreshed = 0;
      for (const node of healthyNodes) {
        const task = await server.prisma.storageReplicationTask.findFirst({
          where: { targetNodeId: node.id },
          orderBy: { createdAt: "asc" },
          select: { organizationId: true, bucketId: true },
        });
        if (!task) continue;
        const capacity = await refreshNodeCapacity(
          server.prisma,
          config,
          node,
          task.organizationId,
          task.bucketId,
        );
        if (capacity.capacityBytes !== null) capacityRefreshed += 1;
      }
      return { ...health, capacityRefreshed };
    }
    case "STORAGE_RECOVERY": {
      const payload = parseQueueJobPayload(job.jobType, job.payload);
      if (!("limit" in payload)) {
        throw new QueueExecutionError("invalid_job_payload", false);
      }
      if (!server.customerStorage) {
        throw new QueueExecutionError("storage_not_configured", false);
      }
      const config = replicationConfigFor(server);
      if (!config) {
        throw new QueueExecutionError("replication_not_configured", false);
      }
      const taskId = "taskId" in payload ? payload.taskId : undefined;
      if (taskId) {
        return executeRecoveryTask(server.prisma, server.customerStorage, config, taskId);
      }
      return runDueRecoveryTasks(server.prisma, server.customerStorage, config, {
        limit: payload.limit,
      });
    }
    case "STORAGE_REBALANCE": {
      const payload = parseQueueJobPayload(job.jobType, job.payload);
      if (!("limit" in payload)) {
        throw new QueueExecutionError("invalid_job_payload", false);
      }
      const config = replicationConfigFor(server);
      if (!config) {
        throw new QueueExecutionError("replication_not_configured", false);
      }
      // Bounded replica audit per healthy node; findings enqueue RESYNC
      // recovery tasks (executed by STORAGE_RECOVERY). No deletions.
      const nodes = await server.prisma.storageNode.findMany({
        where: { enabled: true, status: "HEALTHY" },
        select: { id: true },
        take: 10,
      });
      const audits = [];
      for (const node of nodes) {
        audits.push(await auditNodeReplicas(server.prisma, config, node.id, { limit: payload.limit }));
      }
      return { nodesAudited: audits.length, audits };
    }
    case "STORAGE_REPLICA_VERIFICATION": {
      const payload = parseQueueJobPayload(job.jobType, job.payload);
      if (!("limit" in payload)) {
        throw new QueueExecutionError("invalid_job_payload", false);
      }
      const config = replicationConfigFor(server);
      if (!config) {
        throw new QueueExecutionError("replication_not_configured", false);
      }
      // Respect the global scan discipline: at most 2 heavy storage
      // sweeps run concurrently; excess verification retries later.
      const runningScans = await server.prisma.storageIntegrityScan.count({
        where: { status: "RUNNING" },
      });
      if (runningScans >= 2) {
        throw new QueueExecutionError("scan_concurrency_limit", true);
      }
      const result = await verifyAllReplicas(server.prisma, config, {
        limit: payload.limit,
        ...("cursor" in payload && payload.cursor ? { cursor: payload.cursor } : {}),
      });
      if (!result.complete && result.nextCursor) {
        await enqueuePersistentJob(server.prisma, {
          organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
          jobType: "STORAGE_REPLICA_VERIFICATION",
          payload: { limit: payload.limit, cursor: result.nextCursor },
          idempotencyKey: `storage-replica-verification:cursor:${result.nextCursor}`,
        }).catch(() => undefined);
      }
      return { ...result };
    }
  }
}

function replicationConfigFor(server: FastifyInstance) {
  const sourceNodeId = server.appConfig.storageReplicationSourceNodeId;
  if (!sourceNodeId) return null;
  const credentials = server.appConfig.storageReplicationCredentials;
  return {
    sourceNodeId,
    requestTimeoutMs: server.appConfig.storageReplicationTimeoutMs,
    resolveCredential: (credentialRef: string | null): string | null => {
      if (!credentialRef) return null;
      return credentials[credentialRef] ?? null;
    },
  };
}

function storageHealthContextFor(server: FastifyInstance) {
  return {
    prisma: server.prisma,
    storage: server.customerStorage,
    storageDirectory: server.appConfig.storageDirectory,
    storageMaximumBytes: server.appConfig.storageMaximumBytes,
  };
}

function hostContextFor(server: FastifyInstance) {
  return defaultHostCollectorContext({
    storageDirectory: server.appConfig.storageDirectory,
    processLabel: "worker",
    instanceId: server.appConfig.instanceId,
  });
}

async function scheduleDueHostMetricsCollection(
  server: FastifyInstance,
  credentials: QueueWorkerCredentials,
): Promise<void> {
  const now = new Date();
  const minuteBucket = new Date(now);
  minuteBucket.setUTCSeconds(0, 0);
  try {
    await enqueuePersistentJob(server.prisma, {
      organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
      jobType: "HOST_METRICS_COLLECTION",
      payload: { trigger: "sweep" },
      idempotencyKey: `host-metrics:${minuteBucket.toISOString()}`,
      workerCredentials: credentials,
    });
  } catch (error) {
    if (!(error instanceof QueueCapacityError)) throw error;
    server.log.warn("Host metrics collection was held because the queue is at capacity");
  }
  // Daily retention: hourly rollup compaction (L4-08) replaces the
  // old flat 30-day prune; raw samples now live 7d, hourly rows 90d.
  if (minuteBucket.getUTCHours() === 3 && minuteBucket.getUTCMinutes() === 0) {
    await rollupHostMetricSamples(server.prisma, now).catch(() => undefined);
  }
  // Storage health snapshot every 5 minutes; integrity scan daily at 04:00.
  if (minuteBucket.getUTCMinutes() % 5 === 0) {
    try {
      await enqueuePersistentJob(server.prisma, {
        organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
        jobType: "STORAGE_HEALTH_COLLECTION",
        payload: { trigger: "sweep" },
        idempotencyKey: `storage-health:${minuteBucket.toISOString()}`,
        workerCredentials: credentials,
      });
    } catch (error) {
      if (!(error instanceof QueueCapacityError)) throw error;
      server.log.warn("Storage health collection was held because the queue is at capacity");
    }
  }
  if (
    minuteBucket.getUTCHours() === server.appConfig.storageIntegrityScanHourUtc &&
    minuteBucket.getUTCMinutes() === 0
  ) {
    try {
      await enqueuePersistentJob(server.prisma, {
        organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
        jobType: "STORAGE_INTEGRITY_SCAN",
        payload: { batchSize: 100, maxBatches: 10 },
        idempotencyKey: `storage-scan:daily:${minuteBucket.toISOString()}`,
        workerCredentials: credentials,
      });
    } catch (error) {
      if (!(error instanceof QueueCapacityError)) throw error;
      server.log.warn("Storage integrity scan was held because the queue is at capacity");
    }
    // L5-08: prune findings of scans completed >90d ago (bounded).
    await pruneIntegrityFindings(server.prisma, 90, now).catch(() => undefined);
  }
  // Replication execution + node health (only when nodes are registered).
  const hasNodes = await server.prisma.storageNode.count({ where: { enabled: true } });
  if (hasNodes > 0) {
    try {
      await enqueuePersistentJob(server.prisma, {
        organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
        jobType: "STORAGE_REPLICATION",
        payload: { limit: 20 },
        idempotencyKey: `storage-replication:${minuteBucket.toISOString()}`,
        workerCredentials: credentials,
      });
    } catch (error) {
      if (!(error instanceof QueueCapacityError)) throw error;
      server.log.warn("Storage replication was held because the queue is at capacity");
    }
    if (minuteBucket.getUTCMinutes() % server.appConfig.storageNodeHealthIntervalMinutes === 0) {
      try {
        await enqueuePersistentJob(server.prisma, {
          organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
          jobType: "STORAGE_NODE_HEALTH",
          payload: { trigger: "sweep" },
          idempotencyKey: `storage-node-health:${minuteBucket.toISOString()}`,
          workerCredentials: credentials,
        });
      } catch (error) {
        if (!(error instanceof QueueCapacityError)) throw error;
        server.log.warn("Storage node health was held because the queue is at capacity");
      }
    }
    // Step 7: recovery execution every minute; replica audit hourly.
    try {
      await enqueuePersistentJob(server.prisma, {
        organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
        jobType: "STORAGE_RECOVERY",
        payload: { limit: 20 },
        idempotencyKey: `storage-recovery:${minuteBucket.toISOString()}`,
        workerCredentials: credentials,
      });
    } catch (error) {
      if (!(error instanceof QueueCapacityError)) throw error;
      server.log.warn("Storage recovery was held because the queue is at capacity");
    }
    if (minuteBucket.getUTCMinutes() === 0) {
      try {
        await enqueuePersistentJob(server.prisma, {
          organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
          jobType: "STORAGE_REBALANCE",
          payload: { limit: 100 },
          idempotencyKey: `storage-rebalance:${minuteBucket.toISOString()}`,
          workerCredentials: credentials,
        });
      } catch (error) {
        if (!(error instanceof QueueCapacityError)) throw error;
        server.log.warn("Storage rebalance audit was held because the queue is at capacity");
      }
    }
    // Prompt 06: daily full replica verification sweep, one hour after
    // the integrity scan so the two heavy sweeps never overlap.
    if (
      minuteBucket.getUTCHours() === (server.appConfig.storageIntegrityScanHourUtc + 1) % 24 &&
      minuteBucket.getUTCMinutes() === 0
    ) {
      try {
        await enqueuePersistentJob(server.prisma, {
          organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
          jobType: "STORAGE_REPLICA_VERIFICATION",
          payload: { limit: 100 },
          idempotencyKey: `storage-replica-verification:${minuteBucket.toISOString()}`,
          workerCredentials: credentials,
        });
      } catch (error) {
        if (!(error instanceof QueueCapacityError)) throw error;
        server.log.warn("Replica verification sweep was held because the queue is at capacity");
      }
    }
  }
}

async function scheduleDueDomainJobs(
  server: FastifyInstance,
  credentials: QueueWorkerCredentials,
): Promise<void> {
  await requireQueueWorkerAuthenticated(server.prisma, credentials);
  const now = new Date();
  const [monitoringJobs, verifications] = await Promise.all([
    server.prisma.domainMonitoringJob.findMany({
      where: {
        status: "ENABLED",
        nextCheckAt: { lte: now },
        OR: [{ leaseUntil: null }, { leaseUntil: { lte: now } }],
      },
      select: {
        id: true,
        nextCheckAt: true,
        domain: { select: { organizationId: true } },
      },
      orderBy: [{ nextCheckAt: "asc" }, { id: "asc" }],
      take: 100,
    }),
    server.prisma.domainVerification.findMany({
      where: {
        expiresAt: { gt: now },
        OR: [
          { status: "PENDING" },
          { status: "RETRY_SCHEDULED", retryAt: { lte: now } },
          { status: "RUNNING", leaseUntil: { lte: now } },
        ],
        AND: [{ OR: [{ leaseUntil: null }, { leaseUntil: { lte: now } }] }],
      },
      select: {
        id: true,
        createdAt: true,
        retryAt: true,
        leaseUntil: true,
        domain: { select: { organizationId: true } },
      },
      orderBy: [{ createdAt: "asc" }, { id: "asc" }],
      take: 100,
    }),
  ]);
  const capacityWarnings = new Set<string>();
  const schedule = async (
    organizationId: string,
    jobType: "DOMAIN_MONITOR" | "DOMAIN_VERIFICATION",
    payload: { monitoringJobId: string } | { verificationId: string },
    idempotencyKey: string,
  ) => {
    try {
      await enqueuePersistentJob(server.prisma, {
        organizationId,
        jobType,
        payload,
        idempotencyKey,
        workerCredentials: credentials,
      });
    } catch (error) {
      if (!(error instanceof QueueCapacityError)) throw error;
      if (!capacityWarnings.has(organizationId)) {
        capacityWarnings.add(organizationId);
        server.log.warn({
          organizationId,
          jobType,
        }, "Domain schedule was held because the organization queue is at capacity");
      }
    }
  };
  for (const scheduled of monitoringJobs) {
    await schedule(
      scheduled.domain.organizationId,
      "DOMAIN_MONITOR",
      { monitoringJobId: scheduled.id },
      `domain-monitor:${scheduled.id}:${scheduled.nextCheckAt.toISOString()}`,
    );
  }
  for (const scheduled of verifications) {
    const dueAt = scheduled.retryAt ?? scheduled.leaseUntil ?? scheduled.createdAt;
    await schedule(
      scheduled.domain.organizationId,
      "DOMAIN_VERIFICATION",
      { verificationId: scheduled.id },
      `domain-verification:${scheduled.id}:${dueAt.toISOString()}`,
    );
  }
  const pendingAttachments = await server.prisma.supportAttachment.findMany({
    where: { scanStatus: { in: ["PENDING", "SCANNING"] } },
    select: {
      id: true,
      createdAt: true,
      message: {
        select: {
          ticket: { select: { organizationId: true, createdById: true } },
        },
      },
    },
    orderBy: [{ createdAt: "asc" }, { id: "asc" }],
    take: 100,
  });
  for (const attachment of pendingAttachments) {
    try {
      await enqueuePersistentJob(server.prisma, {
        organizationId: attachment.message.ticket.organizationId,
        createdById: attachment.message.ticket.createdById,
        jobType: "SUPPORT_ATTACHMENT_SCAN",
        payload: { attachmentId: attachment.id },
        idempotencyKey: `support-attachment-scan:${attachment.id}:${attachment.createdAt.toISOString()}`,
        priority: 2,
        workerCredentials: credentials,
      });
    } catch (error) {
      if (!(error instanceof QueueCapacityError)) throw error;
      if (!capacityWarnings.has(attachment.message.ticket.organizationId)) {
        capacityWarnings.add(attachment.message.ticket.organizationId);
        server.log.warn({
          organizationId: attachment.message.ticket.organizationId,
          jobType: "SUPPORT_ATTACHMENT_SCAN",
        }, "Support attachment scan was held because the organization queue is at capacity");
      }
    }
  }
}

async function scheduleDueAnalyticsRollups(
  server: FastifyInstance,
  credentials: QueueWorkerCredentials,
): Promise<void> {
  const now = new Date();
  const currentHour = new Date(now);
  currentHour.setUTCMinutes(0, 0, 0);
  // Organizations with minute data in a closed hour that has no rollup yet.
  const due = await server.prisma.$queryRaw<Array<{ organizationId: string }>>`
    SELECT DISTINCT m."organizationId" AS "organizationId"
    FROM "ProxyTrafficMinute" m
    WHERE m."bucketAt" < ${currentHour}
      AND NOT EXISTS (
        SELECT 1 FROM "ProxyTrafficRollup" r
        WHERE r."organizationId" = m."organizationId"
          AND r."granularity" = 'HOUR'
          AND r."periodStart" = date_trunc('hour', m."bucketAt")
      )
    LIMIT 100
  `;
  const capacityWarnings = new Set<string>();
  for (const row of due) {
    try {
      await enqueuePersistentJob(server.prisma, {
        organizationId: row.organizationId,
        jobType: "ANALYTICS_ROLLUP",
        payload: { granularity: "HOUR" },
        idempotencyKey: `analytics-rollup:hour:${currentHour.toISOString()}`,
        workerCredentials: credentials,
      });
    } catch (error) {
      if (!(error instanceof QueueCapacityError)) throw error;
      if (!capacityWarnings.has(row.organizationId)) {
        capacityWarnings.add(row.organizationId);
        server.log.warn(
          { organizationId: row.organizationId },
          "Analytics rollup was held because the organization queue is at capacity",
        );
      }
    }
  }
  // Prompt 09: daily compaction + guarded retention once a day at
  // 01:00 UTC for organizations with hourly rollups.
  if (currentHour.getUTCHours() === 1) {
    const orgs = await server.prisma.$queryRaw<Array<{ organizationId: string }>>`
      SELECT DISTINCT "organizationId" AS "organizationId"
      FROM "ProxyTrafficRollup"
      WHERE "granularity" = 'HOUR'
      LIMIT 100
    `;
    for (const row of orgs) {
      try {
        await enqueuePersistentJob(server.prisma, {
          organizationId: row.organizationId,
          jobType: "ANALYTICS_ROLLUP",
          payload: { granularity: "DAY" },
          idempotencyKey: `analytics-rollup:day:${currentHour.toISOString()}`,
          workerCredentials: credentials,
        });
      } catch (error) {
        if (!(error instanceof QueueCapacityError)) throw error;
        server.log.warn(
          { organizationId: row.organizationId },
          "Daily analytics compaction was held because the organization queue is at capacity",
        );
      }
    }
  }
}

async function scheduleDueBillingMeterSyncs(
  server: FastifyInstance,
  credentials: QueueWorkerCredentials,
): Promise<void> {
  const now = new Date();
  const currentHour = new Date(now);
  currentHour.setUTCMinutes(0, 0, 0);
  const previousHour = new Date(currentHour.getTime() - 3_600_000);
  // Organizations with closed-hour telemetry (any source) whose managed
  // meter events for the previous hour are missing or stale. The sync
  // itself is idempotent, so re-enqueueing is safe; the deterministic
  // idempotency key bounds duplicates per hour.
  const due = await server.prisma.$queryRaw<Array<{ organizationId: string }>>`
    SELECT DISTINCT src."organizationId" AS "organizationId"
    FROM (
      SELECT "organizationId" FROM "ProxyTrafficRollup"
        WHERE "granularity" = 'HOUR' AND "periodStart" = ${previousHour}
      UNION
      SELECT "organizationId" FROM "DnsQueryMinute"
        WHERE "bucketAt" >= ${previousHour} AND "bucketAt" < ${currentHour}
      UNION
      SELECT "organizationId" FROM "ApiUsageMinute"
        WHERE "bucketAt" >= ${previousHour} AND "bucketAt" < ${currentHour}
      UNION
      SELECT "organizationId" FROM "StorageTransferMinute"
        WHERE "bucketAt" >= ${previousHour} AND "bucketAt" < ${currentHour}
    ) src
    LIMIT 100
  `;
  const capacityWarnings = new Set<string>();
  for (const row of due) {
    try {
      await enqueuePersistentJob(server.prisma, {
        organizationId: row.organizationId,
        jobType: "BILLING_METER_SYNC",
        payload: { granularity: "HOUR" },
        idempotencyKey: `billing-meter-sync:hour:${currentHour.toISOString()}`,
        workerCredentials: credentials,
      });
    } catch (error) {
      if (!(error instanceof QueueCapacityError)) throw error;
      if (!capacityWarnings.has(row.organizationId)) {
        capacityWarnings.add(row.organizationId);
        server.log.warn(
          { organizationId: row.organizationId },
          "Billing meter sync was held because the organization queue is at capacity",
        );
      }
    }
  }
  // Daily reconciliation sweep (L2-09): repair managed meter events for
  // the same due organizations at 03:00 UTC. Idempotent per day.
  if (now.getUTCHours() === 3 && now.getUTCMinutes() === 0) {
    const dayKey = currentHour.toISOString().slice(0, 10);
    for (const row of due) {
      try {
        await enqueuePersistentJob(server.prisma, {
          organizationId: row.organizationId,
          jobType: "BILLING_RECONCILIATION",
          payload: { granularity: "HOUR", repair: true },
          idempotencyKey: `billing-reconciliation:day:${dayKey}`,
          workerCredentials: credentials,
        });
      } catch (error) {
        if (!(error instanceof QueueCapacityError)) throw error;
        server.log.warn(
          { organizationId: row.organizationId },
          "Billing reconciliation was held because the organization queue is at capacity",
        );
      }
    }
  }
}

async function scheduleDueAlertEvaluations(
  server: FastifyInstance,
  credentials: QueueWorkerCredentials,
): Promise<void> {
  const now = new Date();
  const minuteBucket = new Date(now);
  minuteBucket.setUTCSeconds(0, 0);
  const hasPlatformRules = await server.prisma.alertRule.count({
    where: { scope: "PLATFORM", enabled: true },
  });
  if (hasPlatformRules > 0) {
    try {
      await enqueuePersistentJob(server.prisma, {
        organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
        jobType: "ALERT_EVALUATION",
        payload: { scope: "PLATFORM" },
        idempotencyKey: `alert-eval:platform:${minuteBucket.toISOString()}`,
        workerCredentials: credentials,
      });
    } catch (error) {
      if (!(error instanceof QueueCapacityError)) throw error;
      server.log.warn("Platform alert evaluation was held because the queue is at capacity");
    }
  }
  const orgs = await server.prisma.alertRule.findMany({
    where: { scope: "ORGANIZATION", enabled: true, organizationId: { not: null } },
    select: { organizationId: true },
    distinct: ["organizationId"],
    take: 100,
  });
  for (const row of orgs) {
    if (!row.organizationId) continue;
    try {
      await enqueuePersistentJob(server.prisma, {
        organizationId: row.organizationId,
        jobType: "ALERT_EVALUATION",
        payload: { scope: "ORGANIZATION" },
        idempotencyKey: `alert-eval:org:${minuteBucket.toISOString()}`,
        workerCredentials: credentials,
      });
    } catch (error) {
      if (!(error instanceof QueueCapacityError)) throw error;
      server.log.warn(
        { organizationId: row.organizationId },
        "Organization alert evaluation was held because the queue is at capacity",
      );
    }
  }
}

export function startPersistentQueueWorker(
  server: FastifyInstance,
  options: WorkerOptions,
): {
  stop(): Promise<void>;
  getStatus(): {
    readonly state: "STARTING" | "RUNNING" | "DRAINING" | "FAILED";
    readonly activeJobs: number;
    readonly lastHeartbeatAt: number | null;
  };
} {
  const credentials = options.credentials;
  const workerId = credentials.workerId;
  const concurrency = options.concurrency ?? server.appConfig.queueWorkerConcurrency;
  const pollIntervalMs = options.pollIntervalMs ?? server.appConfig.queuePollIntervalMs;
  const leaseDurationMs = options.leaseDurationMs ?? server.appConfig.queueJobLeaseMs;
  const active = new Set<Promise<void>>();
  let stopped = false;
  let pumping: Promise<void> | null = null;
  let maintenanceRunning = false;
  let lastCleanupAt = 0;
  let authenticationFailed = false;
  let authenticationFailureReported = false;
  let lastHeartbeatAt: number | null = null;

  const disableForAuthenticationFailure = () => {
    if (authenticationFailureReported) return;
    authenticationFailureReported = true;
    authenticationFailed = true;
    stopped = true;
    clearInterval(timer);
    server.log.error(
      { workerId },
      "Persistent queue worker credentials were rejected; worker disabled",
    );
    options.onAuthenticationFailure?.();
  };

  const heartbeat = async (status: "RUNNING" | "DRAINING" | "STOPPED") => {
    await withQueueDatabaseRetry(() =>
      server.prisma.$transaction(async (transaction) => {
        await assertQueueWorkerAuthenticated(transaction, credentials);
        await transaction.queueWorkerHeartbeat.upsert({
          where: { id: workerId },
          create: {
            id: workerId,
            status,
            concurrency,
            activeJobs: active.size,
            processId: process.pid,
          },
          update: {
            status,
            concurrency,
            activeJobs: active.size,
            lastHeartbeatAt: new Date(),
          },
        });
      }),
    );
    lastHeartbeatAt = Date.now();
  };

  const maintainQueue = async () => {
    if (maintenanceRunning) return;
    maintenanceRunning = true;
    try {
      await withQueueDatabaseRetry(async () => {
        await recoverExpiredPersistentJobs(server.prisma, credentials, 100, {
          jobTypes: backgroundQueueJobTypes,
        });
        await scheduleDueDomainJobs(server, credentials);
        await scheduleDueAnalyticsRollups(server, credentials);
        await scheduleDueBillingMeterSyncs(server, credentials);
        await scheduleDueAlertEvaluations(server, credentials);
        await scheduleDueHostMetricsCollection(server, credentials);
        const staleAt = new Date(Date.now() - 90_000);
        await server.prisma.$transaction(async (transaction) => {
          await assertQueueWorkerAuthenticated(transaction, credentials);
          await transaction.queueWorkerHeartbeat.updateMany({
            where: {
              status: { in: ["RUNNING", "DRAINING"] },
              lastHeartbeatAt: { lt: staleAt },
            },
            data: { status: "STOPPED" },
          });
          await transaction.queueWorkerHeartbeat.deleteMany({
            where: {
              status: "STOPPED",
              updatedAt: { lt: new Date(Date.now() - 30 * 86_400_000) },
            },
          });
        });
        await markAcceptedMailAsUnknown(server);
        if (Date.now() - lastCleanupAt >= 3_600_000) {
          await cleanPersistentJobHistory(server.prisma, credentials);
          await cleanEmailHistory(server);
          lastCleanupAt = Date.now();
        }
      });
    } finally {
      maintenanceRunning = false;
    }
  };

  const processJob = async (job: ClaimedQueueJob): Promise<void> => {
    let leaseLost = false;
    let renewalPending = false;
    const renewal = setInterval(() => {
      if (renewalPending) return;
      renewalPending = true;
      void withQueueDatabaseRetry(() =>
        renewPersistentJobLease(server.prisma, credentials, job, leaseDurationMs),
      )
        .then((renewed) => {
          if (!renewed) leaseLost = true;
        })
        .catch((error: unknown) => {
          leaseLost = true;
          if (error instanceof QueueWorkerAuthenticationError) {
            disableForAuthenticationFailure();
          }
          server.log.error({
            jobId: job.id,
            errorType: error instanceof Error ? error.name : "UnknownError",
          }, "Persistent job lease renewal failed");
        })
        .finally(() => {
          renewalPending = false;
        });
    }, Math.max(1_000, Math.floor(leaseDurationMs / 3)));
    renewal.unref();
    try {
      const result = await executeQueueJob(server, job);
      if (!leaseLost) {
        const completed = await withQueueDatabaseRetry(() =>
          completePersistentJob(server.prisma, credentials, job, result),
        );
        if (!completed) leaseLost = true;
      }
    } catch (error) {
      if (error instanceof QueueWorkerAuthenticationError) {
        disableForAuthenticationFailure();
      }
      const queueError = error instanceof QueueExecutionError
        ? error
        : new QueueExecutionError(queueErrorCode(error), true);
      try {
        const status = leaseLost
          ? "LEASE_LOST"
          : await withQueueDatabaseRetry(() =>
            failPersistentJob(server.prisma, credentials, job, queueError),
          );
        if (error instanceof QueueWorkerAuthenticationError) {
          disableForAuthenticationFailure();
        }
        server.log[status === "FAILED" || status === "DEAD_LETTER" ? "error" : "warn"]({
          jobId: job.id,
          jobType: job.jobType,
          status,
          errorCode: queueError.code,
        }, "Persistent job execution did not succeed");
      } catch (recordingError) {
        if (recordingError instanceof QueueWorkerAuthenticationError) {
          disableForAuthenticationFailure();
        }
        server.log.error({
          jobId: job.id,
          jobType: job.jobType,
          errorType:
            recordingError instanceof Error ? recordingError.name : "UnknownError",
        }, "Persistent job failure could not be recorded; its lease will be recovered");
      }
    } finally {
      clearInterval(renewal);
    }
  };

  const pump = async () => {
    if (stopped || pumping) return pumping;
    pumping = (async () => {
      try {
        await maintainQueue();
        while (!stopped && active.size < concurrency) {
          const job = await withQueueDatabaseRetry(() =>
            claimNextPersistentJob(
              server.prisma,
              credentials,
              leaseDurationMs,
              { jobTypes: backgroundQueueJobTypes },
            ),
          );
          if (!job) break;
          const task = processJob(job).finally(() => {
            active.delete(task);
            void heartbeat(stopped ? "DRAINING" : "RUNNING").catch((error: unknown) => {
              server.log.error({
                errorType: error instanceof Error ? error.name : "UnknownError",
              }, "Persistent queue worker heartbeat failed");
            });
          });
          active.add(task);
        }
      } catch (error) {
        if (error instanceof QueueWorkerAuthenticationError) {
          disableForAuthenticationFailure();
          return;
        }
        server.log.error({
          errorType: error instanceof Error ? error.name : "UnknownError",
          errorCode: (error as { code?: string }).code ?? null,
          errorMessage: error instanceof Error ? error.message.slice(0, 300) : null,
        }, "Persistent queue worker poll failed");
      } finally {
        pumping = null;
      }
    })();
    return pumping;
  };

  const timer = setInterval(() => {
    void heartbeat(stopped ? "DRAINING" : "RUNNING")
      .then(pump)
      .catch((error: unknown) => {
        if (error instanceof QueueWorkerAuthenticationError) {
          disableForAuthenticationFailure();
          return;
        }
        server.log.error({
          errorType: error instanceof Error ? error.name : "UnknownError",
        }, "Persistent queue worker heartbeat failed");
      });
  }, pollIntervalMs);
  timer.unref();
  void heartbeat("RUNNING")
    .then(pump)
    .catch((error: unknown) => {
      if (error instanceof QueueWorkerAuthenticationError) {
        disableForAuthenticationFailure();
        return;
      }
      server.log.error({
        errorType: error instanceof Error ? error.name : "UnknownError",
      }, "Persistent queue worker startup failed");
    });

  return {
    getStatus() {
      const state = authenticationFailed
        ? "FAILED"
        : stopped
          ? "DRAINING"
          : lastHeartbeatAt !== null &&
              Date.now() - lastHeartbeatAt <= pollIntervalMs * 3
            ? "RUNNING"
            : "STARTING";
      return {
        state,
        activeJobs: active.size,
        lastHeartbeatAt,
      };
    },
    async stop() {
      stopped = true;
      if (timer) clearInterval(timer);
      if (!authenticationFailed) await heartbeat("DRAINING");
      if (pumping) await pumping;
      await Promise.all(active);
      if (!authenticationFailed) await heartbeat("STOPPED");
    },
  };
}
