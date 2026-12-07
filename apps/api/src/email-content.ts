import { randomUUID } from "node:crypto";
import { z } from "zod";
import type { AppConfig } from "./config.js";
import type { Prisma, PrismaClient } from "./generated/prisma/client.js";
import { normalizeEmailAddress, emailDomain } from "./email-address.js";
import type { EmailTemplateId } from "./email-templates.js";

export const SYSTEM_MAIL_ORGANIZATION_ID = "00000000-0000-4000-8000-000000000018";

const emailPayloadSchema = z.object({
  from: z.string().max(320),
  recipients: z.array(z.string().max(320)).length(1),
  subject: z.string().max(998),
  text: z.string().max(10 * 1024 * 1024).nullable(),
  html: z.string().max(10 * 1024 * 1024).nullable(),
  templateId: z.string().max(64).nullable().default(null),
  templateVersion: z.number().int().positive().nullable().default(null),
}).strict().refine((value) => value.text !== null || value.html !== null, {
  message: "An email body is required",
});

export type EmailPayload = z.infer<typeof emailPayloadSchema>;

export interface QueueEmailInput {
  readonly organizationId: string;
  readonly senderDomainId: string;
  readonly createdById?: string | null;
  readonly idempotencyKey: string;
  readonly from: string;
  readonly recipients: readonly string[];
  readonly subject: string;
  readonly text: string | null;
  readonly html: string | null;
  readonly templateId?: EmailTemplateId | null;
  readonly templateVersion?: number | null;
}

export class EmailQueueCapacityError extends Error {
  constructor() {
    super("Email queue capacity has been reached");
    this.name = "EmailQueueCapacityError";
  }
}

export class EmailDeliveryQuotaError extends Error {
  constructor() {
    super("Email delivery quota has been reached");
    this.name = "EmailDeliveryQuotaError";
  }
}

const TENANT_DAILY_MESSAGE_LIMIT = 1_000;
const RECIPIENT_DOMAIN_DAILY_MESSAGE_LIMIT = 250;

async function consumeDailyQuota(
  transaction: Prisma.TransactionClient,
  organizationId: string,
  scopeKey: string,
  limit: number,
  windowStart: Date,
  now: Date,
): Promise<void> {
  const updated = await transaction.$queryRaw<Array<{ messageCount: number }>>`
    INSERT INTO "EmailDeliveryQuota"
      ("organizationId", "scopeKey", "windowStart", "messageCount", "updatedAt")
    VALUES (${organizationId}::uuid, ${scopeKey}, ${windowStart}, 1, ${now})
    ON CONFLICT ("organizationId", "scopeKey", "windowStart")
    DO UPDATE SET
      "messageCount" = "EmailDeliveryQuota"."messageCount" + 1,
      "updatedAt" = ${now}
    WHERE "EmailDeliveryQuota"."messageCount" < ${limit}
    RETURNING "messageCount"
  `;
  if (!updated[0]) throw new EmailDeliveryQuotaError();
}

export function parseEmailPayload(input: unknown): EmailPayload {
  const parsed = emailPayloadSchema.parse(input);
  const normalizedFrom = normalizeEmailAddress(parsed.from);
  const normalizedRecipients = parsed.recipients.map(normalizeEmailAddress);
  if (
    /[\r\n\0]/.test(parsed.subject) ||
    normalizedRecipients.length !== new Set(normalizedRecipients).size
  ) {
    throw new Error("email_payload_invalid");
  }
  return {
    ...parsed,
    from: normalizedFrom,
    recipients: normalizedRecipients,
  };
}

export function encryptEmailPayload(
  config: AppConfig,
  input: unknown,
): {
  readonly encryptedPayload: Buffer;
  readonly payloadIv: Buffer;
  readonly payloadTag: Buffer;
  readonly encryptionKeyVersion: number;
} {
  const provider = config.emailEncryptionKeyProvider;
  if (!provider) throw new Error("email_encryption_key_unavailable");
  const encoded = Buffer.from(JSON.stringify(parseEmailPayload(input)), "utf8");
  try {
    const encrypted = provider.encrypt(encoded);
    return {
      encryptedPayload: encrypted.ciphertext,
      payloadIv: encrypted.iv,
      payloadTag: encrypted.tag,
      encryptionKeyVersion: encrypted.keyVersion,
    };
  } finally {
    encoded.fill(0);
  }
}

export function decryptEmailPayload(
  config: AppConfig,
  encrypted: {
    readonly encryptedPayload: Uint8Array;
    readonly payloadIv: Uint8Array;
    readonly payloadTag: Uint8Array;
    readonly encryptionKeyVersion: number;
  },
): EmailPayload {
  const provider = config.emailEncryptionKeyProvider;
  if (!provider) throw new Error("email_encryption_key_unavailable");
  const cleartext = provider.decrypt({
    ciphertext: Buffer.from(encrypted.encryptedPayload),
    iv: Buffer.from(encrypted.payloadIv),
    tag: Buffer.from(encrypted.payloadTag),
  }, encrypted.encryptionKeyVersion);
  try {
    return parseEmailPayload(JSON.parse(cleartext.toString("utf8")) as unknown);
  } finally {
    cleartext.fill(0);
  }
}

export async function queueEmailMessageInTransaction(
  transaction: Prisma.TransactionClient,
  config: AppConfig,
  input: QueueEmailInput,
): Promise<{ readonly id: string; readonly messageId: string; readonly created: boolean }> {
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/.test(input.idempotencyKey)) {
    throw new Error("email_idempotency_key_invalid");
  }
  const payload = parseEmailPayload({
    from: input.from,
    recipients: input.recipients,
    subject: input.subject,
    text: input.text,
    html: input.html,
    templateId: input.templateId ?? null,
    templateVersion: input.templateVersion ?? null,
  });
  const senderDomain = emailDomain(payload.from);
  const recipientDomain = emailDomain(payload.recipients[0]!);
  await transaction.$queryRaw`
    SELECT pg_advisory_xact_lock(
      hashtextextended(${input.organizationId}, 0)
    )::text
  `;
  const [existing] = await transaction.$queryRaw<Array<{
    id: string;
    messageId: string;
  }>>`
    SELECT "id", "messageId"
    FROM "EmailMessage"
    WHERE "organizationId" = ${input.organizationId}::uuid
      AND "idempotencyKey" = ${input.idempotencyKey}
    LIMIT 1
    FOR UPDATE
  `;
  if (existing) {
    return { id: existing.id, messageId: existing.messageId, created: false };
  }

  const domain = await transaction.emailSenderDomain.findFirst({
    where: {
      id: input.senderDomainId,
      organizationId: input.organizationId,
      domain: senderDomain,
      verifiedAt: { not: null },
    },
    select: { id: true },
  });
  if (!domain) throw new Error("email_sender_domain_not_verified");
  const now = new Date();
  const windowStart = new Date(Date.UTC(
    now.getUTCFullYear(),
    now.getUTCMonth(),
    now.getUTCDate(),
  ));
  await consumeDailyQuota(
    transaction,
    input.organizationId,
    "tenant",
    TENANT_DAILY_MESSAGE_LIMIT,
    windowStart,
    now,
  );
  await consumeDailyQuota(
    transaction,
    input.organizationId,
    `domain:${recipientDomain}`,
    RECIPIENT_DOMAIN_DAILY_MESSAGE_LIMIT,
    windowStart,
    now,
  );
  const pendingCount = await transaction.persistentJob.count({
    where: {
      organizationId: input.organizationId,
      jobType: "MAIL_DELIVERY",
      status: { in: ["QUEUED", "RUNNING", "RETRY_SCHEDULED"] },
    },
  });
  if (pendingCount >= 10_000) throw new EmailQueueCapacityError();

  const encrypted = encryptEmailPayload(config, payload);
  const id = randomUUID();
  const messageId = `<${randomUUID()}@${senderDomain}>`;
  const message = await transaction.emailMessage.create({
    data: {
      id,
      organizationId: input.organizationId,
      senderDomainId: input.senderDomainId,
      createdById: input.createdById ?? null,
      idempotencyKey: input.idempotencyKey,
      messageId,
      encryptedPayload: Uint8Array.from(encrypted.encryptedPayload),
      payloadIv: Uint8Array.from(encrypted.payloadIv),
      payloadTag: Uint8Array.from(encrypted.payloadTag),
      encryptionKeyVersion: encrypted.encryptionKeyVersion,
      status: "QUEUED",
    },
    select: { id: true, messageId: true },
  });
  await transaction.persistentJob.create({
    data: {
      organizationId: input.organizationId,
      createdById: input.createdById ?? null,
      jobType: "MAIL_DELIVERY",
      schemaVersion: 1,
      payload: { emailMessageId: message.id },
      idempotencyKey: `mail:${message.id}`,
      priority: 0,
      maxAttempts: 8,
    },
  });
  return { ...message, created: true };
}

export async function queueEmailMessage(
  prisma: PrismaClient,
  config: AppConfig,
  input: QueueEmailInput,
): Promise<{ readonly id: string; readonly messageId: string; readonly created: boolean }> {
  return prisma.$transaction((transaction) =>
    queueEmailMessageInTransaction(transaction, config, input),
  );
}
