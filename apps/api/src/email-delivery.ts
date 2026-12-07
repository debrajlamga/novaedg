import nodemailer, { type Transporter } from "nodemailer";
import type { FastifyInstance } from "fastify";
import { decryptEmailPayload } from "./email-content.js";
import { decryptEmailDkimPrivateKey } from "./email-dkim.js";
import { EmailDnsError, resolveSafeMxTargets, type EmailDnsResolver, type SmtpTarget } from "./email-dns.js";
import { QueueExecutionError, type ClaimedQueueJob } from "./job-queue.js";

const EMAIL_PROCESSING_LEASE_MS = 60_000;
const MAX_MX_ATTEMPTS = 3;

export interface DirectMxOptions {
  readonly ca?: Buffer;
  readonly port?: number;
}

function smtpCode(error: unknown): number | null {
  if (error === null || typeof error !== "object") return null;
  if ("responseCode" in error && typeof error.responseCode === "number") {
    return error.responseCode;
  }
  if ("response" in error && typeof error.response === "string") {
    const match = error.response.match(/^\s*(\d{3})\b/);
    if (match) return Number(match[1]);
  }
  return null;
}

function errorCode(error: unknown): string {
  if (error !== null && typeof error === "object" && "code" in error &&
      typeof error.code === "string" && /^[A-Z0-9_]{2,64}$/.test(error.code)) {
    return error.code.slice(0, 80);
  }
  return "smtp_delivery_failed";
}

function isCertificateFailure(error: unknown): boolean {
  if (error === null || typeof error !== "object") return false;
  const code = errorCode(error);
  return [
    "ERR_TLS_CERT_ALTNAME_INVALID",
    "DEPTH_ZERO_SELF_SIGNED_CERT",
    "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
    "CERT_HAS_EXPIRED",
    "ERR_TLS_CERT_AUTHORITY_INVALID",
  ].includes(code);
}

function isTransientNetworkFailure(error: unknown): boolean {
  const code = errorCode(error);
  return [
    "ECONNECTION",
    "ECONNRESET",
    "ECONNREFUSED",
    "ETIMEDOUT",
    "ESOCKET",
    "EAI_AGAIN",
    "EDNS",
  ].includes(code);
}

export async function sendEmailToMxTarget(
  target: SmtpTarget,
  payload: ReturnType<typeof decryptEmailPayload>,
  messageId: string,
  dkim: { readonly domainName: string; readonly keySelector: string; readonly privateKey: string },
  options: DirectMxOptions = {},
): Promise<{ readonly smtpCode: number | null }> {
  const transport: Transporter = nodemailer.createTransport({
    host: target.address,
    port: options.port ?? 25,
    secure: false,
    requireTLS: true,
    name: dkim.domainName,
    connectionTimeout: 8_000,
    greetingTimeout: 8_000,
    socketTimeout: 18_000,
    pool: false,
    logger: false,
    debug: false,
    disableFileAccess: true,
    disableUrlAccess: true,
    tls: {
      rejectUnauthorized: true,
      minVersion: "TLSv1.2",
      servername: target.exchange,
      ...(options.ca ? { ca: options.ca } : {}),
    },
  });
  try {
    const info = await transport.sendMail({
      envelope: {
        from: payload.from,
        to: [...payload.recipients],
      },
      from: payload.from,
      to: [...payload.recipients],
      subject: payload.subject,
      text: payload.text ?? undefined,
      html: payload.html ?? undefined,
      messageId,
      dkim: {
        domainName: dkim.domainName,
        keySelector: dkim.keySelector,
        privateKey: dkim.privateKey,
      },
    });
    if (
      (info.accepted?.length ?? 0) !== payload.recipients.length ||
      (info.rejected?.length ?? 0) > 0
    ) {
      throw Object.assign(new Error("smtp_recipient_rejected"), {
        code: "SMTP_RECIPIENT_REJECTED",
        response: info.response,
      });
    }
    return {
      smtpCode: Number(info.response?.match(/^\s*(\d{3})\b/)?.[1] ?? 250),
    };
  } finally {
    transport.close();
  }
}

function mapDnsFailure(error: EmailDnsError): QueueExecutionError {
  if (error.code === "recipient_domain_has_no_mail" ||
      error.code === "recipient_domain_unresolvable") {
    return new QueueExecutionError("email_recipient_domain_unavailable", false);
  }
  if (error.code === "mx_address_not_public" || error.code === "mx_targets_unsafe") {
    return new QueueExecutionError("email_mx_target_rejected", false);
  }
  return new QueueExecutionError("email_mx_lookup_temporary_failure", error.retryable);
}

async function updateAttempt(
  server: FastifyInstance,
  attemptId: string,
  status: "ACCEPTED" | "DEFERRED" | "BOUNCED" | "FAILED",
  smtpStatus: number | null,
  code: string | null,
  durationMs: number,
  mxHost: string | null = null,
): Promise<void> {
  await server.prisma.emailDeliveryAttempt.update({
    where: { id: attemptId },
    data: {
      status,
      smtpCode: smtpStatus,
      errorCode: code,
      mxHost,
      durationMs: Math.max(0, Math.min(2_147_483_647, durationMs)),
      completedAt: new Date(),
    },
  });
}

export async function deliverEmailMessage(
  server: FastifyInstance,
  job: ClaimedQueueJob,
  emailMessageId: string,
  dnsResolver?: EmailDnsResolver,
): Promise<unknown> {
  const message = await server.prisma.emailMessage.findFirst({
    where: { id: emailMessageId, organizationId: job.organizationId },
    include: {
      senderDomain: {
        include: {
          dkimKeys: {
            where: { activatedAt: { not: null }, retiredAt: null },
            orderBy: [{ createdAt: "desc" }, { id: "desc" }],
            take: 1,
          },
        },
      },
    },
  });
  if (!message) throw new QueueExecutionError("email_message_not_found", false);
  if (message.status === "ACCEPTED_BY_REMOTE_MX" ||
      message.status === "DELIVERED_UNKNOWN" ||
      message.status === "BOUNCED" ||
      message.status === "FAILED") {
    return { status: message.status, duplicatePrevented: true };
  }

  const now = new Date();
  const leaseToken = job.leaseToken;
  const acquired = await server.prisma.emailMessage.updateMany({
    where: {
      id: message.id,
      organizationId: job.organizationId,
      OR: [
        { status: { in: ["QUEUED", "DEFERRED"] } },
        {
          status: "PROCESSING",
          deliveryLeaseUntil: { lte: now },
        },
      ],
    },
    data: {
      status: "PROCESSING",
      deliveryLeaseToken: leaseToken,
      deliveryLeaseOwner: job.leaseOwner,
      deliveryLeaseUntil: new Date(now.getTime() + EMAIL_PROCESSING_LEASE_MS),
      lastErrorCode: null,
    },
  });
  if (acquired.count !== 1) {
    throw new QueueExecutionError("email_delivery_lease_held", true);
  }

  await server.prisma.emailDeliveryAttempt.updateMany({
    where: {
      messageId: message.id,
      status: "PROCESSING",
      createdAt: { lt: new Date(now.getTime() - EMAIL_PROCESSING_LEASE_MS) },
    },
    data: {
      status: "DEFERRED",
      errorCode: "delivery_worker_interrupted",
      completedAt: now,
      durationMs: EMAIL_PROCESSING_LEASE_MS,
    },
  });
  const attempt = await server.prisma.emailDeliveryAttempt.create({
    data: {
      organizationId: message.organizationId,
      messageId: message.id,
      attemptNumber: job.attemptCount,
      status: "PROCESSING",
      durationMs: 0,
    },
    select: { id: true },
  });
  const startedAt = Date.now();
  let lastMxHost: string | null = null;

  const finishMessage = async (
    status: "ACCEPTED_BY_REMOTE_MX" | "DEFERRED" | "BOUNCED" | "FAILED",
    code: string | null,
    remoteAcceptedAt: Date | null = null,
  ): Promise<void> => {
    const updated = await server.prisma.emailMessage.updateMany({
      where: {
        id: message.id,
        organizationId: job.organizationId,
        status: "PROCESSING",
        deliveryLeaseToken: leaseToken,
      },
      data: {
        status,
        remoteAcceptedAt,
        lastErrorCode: code,
        deliveryLeaseToken: null,
        deliveryLeaseOwner: null,
        deliveryLeaseUntil: null,
      },
    });
    if (updated.count !== 1) {
      throw new QueueExecutionError("email_delivery_fence_lost", true);
    }
  };

  try {
    const key = message.senderDomain.dkimKeys[0];
    if (!key || !message.senderDomain.verifiedAt) {
      throw new QueueExecutionError("email_sender_domain_not_ready", false);
    }
    const payload = decryptEmailPayload(server.appConfig, message);
    const targets = await resolveSafeMxTargets(
      payload.recipients[0]!.split("@")[1]!,
      dnsResolver,
    ).catch((error: unknown) => {
      if (error instanceof EmailDnsError) throw mapDnsFailure(error);
      throw error;
    });
    const privateKey = decryptEmailDkimPrivateKey(server.appConfig, key);
    let lastFailure: unknown = new QueueExecutionError("email_mx_unavailable", true);
    let lastCode: number | null = null;
    for (const target of targets.slice(0, MAX_MX_ATTEMPTS)) {
      lastMxHost = target.exchange;
      try {
        const result = await sendEmailToMxTarget(
          target,
          payload,
          message.messageId,
          {
            domainName: message.senderDomain.domain,
            keySelector: key.selector,
            privateKey,
          },
        );
        lastCode = result.smtpCode;
        await finishMessage("ACCEPTED_BY_REMOTE_MX", null, new Date());
        await updateAttempt(
          server,
          attempt.id,
          "ACCEPTED",
          result.smtpCode,
          null,
          Date.now() - startedAt,
          target.exchange,
        );
        return { status: "ACCEPTED_BY_REMOTE_MX", mxHost: target.exchange };
      } catch (error) {
        lastFailure = error;
        lastCode = smtpCode(error);
        if (error instanceof QueueExecutionError && !error.retryable) throw error;
        if (lastCode !== null && lastCode >= 500) {
          const failure = new QueueExecutionError("email_remote_mx_bounced", false);
          await finishMessage("BOUNCED", failure.code);
          await updateAttempt(
            server,
            attempt.id,
            "BOUNCED",
            lastCode,
            failure.code,
            Date.now() - startedAt,
            target.exchange,
          );
          throw failure;
        }
        if (isCertificateFailure(error)) {
          const failure = new QueueExecutionError("email_mx_tls_validation_failed", false);
          await finishMessage("FAILED", failure.code);
          await updateAttempt(
            server,
            attempt.id,
            "FAILED",
            lastCode,
            failure.code,
            Date.now() - startedAt,
            target.exchange,
          );
          throw failure;
        }
        if (!isTransientNetworkFailure(error) && lastCode === null) {
          const failure = new QueueExecutionError("email_delivery_failed", false);
          await finishMessage("FAILED", failure.code);
          await updateAttempt(
            server,
            attempt.id,
            "FAILED",
            lastCode,
            failure.code,
            Date.now() - startedAt,
            lastMxHost,
          );
          throw failure;
        }
      }
    }

    const retryable = lastFailure instanceof QueueExecutionError
      ? lastFailure.retryable
      : true;
    const failure = new QueueExecutionError(
      retryable ? "email_delivery_temporarily_deferred" : "email_delivery_failed",
      retryable,
    );
    const status = retryable ? "DEFERRED" : "FAILED";
    await finishMessage(status, failure.code);
    await updateAttempt(
      server,
      attempt.id,
      retryable ? "DEFERRED" : "FAILED",
      lastCode,
      failure.code,
      Date.now() - startedAt,
      lastMxHost,
    );
    throw failure;
  } catch (error) {
    if (error instanceof QueueExecutionError) {
      const current = await server.prisma.emailMessage.findUnique({
        where: { id: message.id },
        select: { status: true, deliveryLeaseToken: true },
      });
      if (current?.status === "PROCESSING" && current.deliveryLeaseToken === leaseToken) {
        const status = error.code === "email_recipient_domain_unavailable"
          ? "BOUNCED"
          : error.retryable ? "DEFERRED" : "FAILED";
        await finishMessage(status, error.code);
        await updateAttempt(
          server,
          attempt.id,
          status === "BOUNCED" ? "BOUNCED" : error.retryable ? "DEFERRED" : "FAILED",
          lastSmtpCode(error),
          error.code,
          Date.now() - startedAt,
          lastMxHost,
        );
      }
      throw error;
    }
    const failure = new QueueExecutionError(
      "email_delivery_failed",
      isTransientNetworkFailure(error),
    );
    const current = await server.prisma.emailMessage.findUnique({
      where: { id: message.id },
      select: { status: true, deliveryLeaseToken: true },
    });
    if (current?.status === "PROCESSING" && current.deliveryLeaseToken === leaseToken) {
      const status = failure.retryable ? "DEFERRED" : "FAILED";
      await finishMessage(status, failure.code);
      await updateAttempt(
        server,
        attempt.id,
        failure.retryable ? "DEFERRED" : "FAILED",
        smtpCode(error),
        failure.code,
        Date.now() - startedAt,
        lastMxHost,
      );
    }
    throw failure;
  }
}

function lastSmtpCode(error: QueueExecutionError): number | null {
  const match = error.code.match(/(?:^|_)(\d{3})(?:_|$)/);
  return match ? Number(match[1]) : null;
}

export async function markAcceptedMailAsUnknown(
  server: FastifyInstance,
  now = new Date(),
): Promise<number> {
  const result = await server.prisma.emailMessage.updateMany({
    where: {
      status: "ACCEPTED_BY_REMOTE_MX",
      remoteAcceptedAt: { lt: new Date(now.getTime() - 72 * 60 * 60 * 1000) },
    },
    data: { status: "DELIVERED_UNKNOWN" },
  });
  return result.count;
}

export async function cleanEmailHistory(
  server: FastifyInstance,
  now = new Date(),
): Promise<{ readonly messages: number; readonly quotas: number; readonly tokens: number }> {
  const messageCutoff = new Date(now.getTime() - 90 * 86_400_000);
  const expiredCutoff = new Date(now.getTime() - 30 * 86_400_000);
  const [messages, quotas, tokens] = await Promise.all([
    server.prisma.emailMessage.deleteMany({
      where: {
        status: {
          in: ["ACCEPTED_BY_REMOTE_MX", "DELIVERED_UNKNOWN", "BOUNCED", "FAILED"],
        },
        updatedAt: { lt: messageCutoff },
      },
    }),
    server.prisma.emailDeliveryQuota.deleteMany({
      where: { windowStart: { lt: expiredCutoff } },
    }),
    server.prisma.emailToken.deleteMany({
      where: {
        OR: [
          { expiresAt: { lt: expiredCutoff } },
          { consumedAt: { lt: expiredCutoff } },
        ],
      },
    }),
  ]);
  return {
    messages: messages.count,
    quotas: quotas.count,
    tokens: tokens.count,
  };
}
