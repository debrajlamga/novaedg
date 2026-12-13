import { createHash } from "node:crypto";
import type { FastifyInstance } from "fastify";
import type { Prisma } from "./generated/prisma/client.js";
import { isTransactionalEmailReady, queueTransactionalEmail } from "./email-outbox.js";

export type TlsLifecycleNotificationEvent =
  | "certificate_issued"
  | "certificate_issuance_failed"
  | "certificate_renewal_approaching"
  | "certificate_renewed"
  | "certificate_renewal_failed"
  | "certificate_expired"
  | "certificate_activation_failed";

export interface TlsSupportContext {
  readonly supportModel: "internal_staff_only";
  readonly supportSystemImplemented: false;
  readonly ticketCompatible: true;
  readonly category: "tls_certificate";
  readonly organizationId: string;
  readonly certificateId: string;
  readonly primaryHostname: string;
  readonly status: string;
  readonly activationStatus: string;
  readonly failureCode: string | null;
  readonly failureMessageRedacted: string | null;
  readonly severity: "info" | "warning" | "high";
  readonly staffEscalationFields: readonly string[];
}

export function buildTlsSupportContext(input: {
  readonly organizationId: string;
  readonly certificateId: string;
  readonly primaryHostname: string;
  readonly status: string;
  readonly activationStatus: string;
  readonly failureCode: string | null;
  readonly failureMessageRedacted: string | null;
}): TlsSupportContext {
  const severity: "info" | "warning" | "high" =
    input.status === "EXPIRED" || input.status === "FAILED" ||
      input.activationStatus === "FAILED"
      ? "high"
      : input.status === "REPLACEMENT_PENDING" || input.status === "PENDING"
        ? "warning"
        : "info";

  return {
    supportModel: "internal_staff_only",
    supportSystemImplemented: false,
    ticketCompatible: true,
    category: "tls_certificate",
    organizationId: input.organizationId,
    certificateId: input.certificateId,
    primaryHostname: input.primaryHostname,
    status: input.status,
    activationStatus: input.activationStatus,
    failureCode: input.failureCode,
    failureMessageRedacted: input.failureMessageRedacted,
    severity,
    staffEscalationFields: [
      "organizationId",
      "certificateId",
      "primaryHostname",
      "status",
      "activationStatus",
      "failureCode",
    ],
  };
}

export interface SmtpDeliveryResult {
  readonly attempted: boolean;
  readonly queued: boolean;
  readonly reason: string;
}

export async function dispatchTlsLifecycleNotification(
  server: FastifyInstance,
  input: {
    readonly organizationId: string;
    readonly certificateId: string;
    readonly primaryHostname: string;
    readonly event: TlsLifecycleNotificationEvent;
    readonly status: string;
    readonly activationStatus: string;
    readonly failureCode?: string | null;
    readonly failureMessageRedacted?: string | null;
    readonly fingerprintSha256?: string | null;
    readonly notAfter?: Date | null;
    readonly requestId: string;
  },
): Promise<SmtpDeliveryResult> {
  const memberRows = await server.prisma.organizationMember.findMany({
    where: {
      organizationId: input.organizationId,
      role: { in: ["OWNER", "ADMIN"] },
    },
    select: {
      user: { select: { email: true, emailVerifiedAt: true } },
    },
    take: 20,
  });
  const recipients = memberRows
    .filter((member) => member.user.emailVerifiedAt !== null)
    .slice(0, 5);

  const primaryRecipient = recipients[0]?.user.email ?? null;
  let delivery: SmtpDeliveryResult;
  if (!primaryRecipient) {
    delivery = { attempted: false, queued: false, reason: "no_verified_admin_recipient" };
  } else if (!await isTransactionalEmailReady(server)) {
    delivery = { attempted: false, queued: false, reason: "email_delivery_not_configured" };
  } else {
    const details = [
      `Event: ${input.event}`,
      `Hostname: ${input.primaryHostname}`,
      `Certificate ID: ${input.certificateId}`,
      `Status: ${input.status}`,
      `Runtime Activation: ${input.activationStatus}`,
      input.notAfter ? `Expires At: ${input.notAfter.toISOString()}` : null,
      input.failureCode ? `Failure Code: ${input.failureCode}` : null,
      input.failureMessageRedacted ? `Details: ${input.failureMessageRedacted}` : null,
      "",
      "For assistance, contact NOVAEDGE internal staff support with the Certificate ID above.",
    ].filter(Boolean).join("\n");
    const idempotencyKey = `tls:${createHash("sha256")
      .update(input.certificateId)
      .update("\0")
      .update(input.event)
      .update("\0")
      .update(input.requestId)
      .digest("hex")}`;
    try {
      await server.prisma.$transaction(async (transaction) => {
        await queueTransactionalEmail(server, transaction, {
          recipient: primaryRecipient,
          templateId: "tls_lifecycle",
          values: { details },
          idempotencyKey,
        });
      });
      delivery = { attempted: true, queued: true, reason: "queued" };
    } catch (error) {
      server.log.warn({
        certificateId: input.certificateId,
        errorType: error instanceof Error ? error.name : "UnknownError",
      }, "TLS lifecycle notification could not be queued");
      delivery = {
        attempted: true,
        queued: false,
        reason: error instanceof Error ? error.name : "email_queue_failed",
      };
    }
  }

  const supportContext = buildTlsSupportContext({
    organizationId: input.organizationId,
    certificateId: input.certificateId,
    primaryHostname: input.primaryHostname,
    status: input.status,
    activationStatus: input.activationStatus,
    failureCode: input.failureCode ?? null,
    failureMessageRedacted: input.failureMessageRedacted ?? null,
  });

  await server.prisma.tlsCertificateHistory.create({
    data: {
      organizationId: input.organizationId,
      certificateId: input.certificateId,
      action: `notification.${input.event}`,
      status: delivery.queued ? "QUEUED" : delivery.attempted ? "QUEUE_FAILED" : "SKIPPED",
      requestId: input.requestId,
      fingerprintSha256: input.fingerprintSha256 ?? null,
      errorCode: delivery.queued ? null : delivery.reason.slice(0, 80),
      metadata: {
        channel: "email",
        attempted: delivery.attempted,
        queued: delivery.queued,
        reason: delivery.reason,
        supportContext: supportContext as unknown as Prisma.InputJsonObject,
      },
    },
  }).catch((error: unknown) => {
    server.log.error({
      certificateId: input.certificateId,
      errorType: error instanceof Error ? error.name : "UnknownError",
    }, "Failed to record TLS notification history");
  });

  return delivery;
}
