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
        await recoverExpiredPersistentJobs(server.prisma, credentials);
        await scheduleDueDomainJobs(server, credentials);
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
