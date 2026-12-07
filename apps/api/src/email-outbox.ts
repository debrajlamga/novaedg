import type { FastifyInstance } from "fastify";
import type { Prisma } from "./generated/prisma/client.js";
import { emailDomain } from "./email-address.js";
import { queueEmailMessageInTransaction, SYSTEM_MAIL_ORGANIZATION_ID } from "./email-content.js";
import { renderEmailTemplate, type EmailTemplateId, type EmailTemplateValues } from "./email-templates.js";

export class TransactionalEmailUnavailableError extends Error {
  constructor() {
    super("A verified NOVAEDGE sender domain and email encryption key are required");
    this.name = "TransactionalEmailUnavailableError";
  }
}

export async function isTransactionalEmailReady(
  server: FastifyInstance,
): Promise<boolean> {
  const from = server.appConfig.emailFromAddress;
  if (!from || !server.appConfig.emailEncryptionKeyProvider) return false;
  const domain = await server.prisma.emailSenderDomain.findFirst({
    where: {
      organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
      domain: emailDomain(from),
      verifiedAt: { not: null },
      dkimKeys: {
        some: { activatedAt: { not: null }, retiredAt: null },
      },
    },
    select: { id: true },
  });
  return domain !== null;
}

export async function queueTransactionalEmail(
  server: FastifyInstance,
  transaction: Prisma.TransactionClient,
  input: {
    readonly recipient: string;
    readonly templateId: EmailTemplateId;
    readonly values?: EmailTemplateValues;
    readonly idempotencyKey: string;
    readonly organizationId?: string;
    readonly createdById?: string | null;
  },
): Promise<{ readonly id: string; readonly messageId: string; readonly created: boolean }> {
  const from = server.appConfig.emailFromAddress;
  if (!from || !server.appConfig.emailEncryptionKeyProvider) {
    throw new TransactionalEmailUnavailableError();
  }
  const organizationId = input.organizationId ?? SYSTEM_MAIL_ORGANIZATION_ID;
  const senderDomain = await transaction.emailSenderDomain.findFirst({
    where: {
      organizationId,
      domain: emailDomain(from),
      verifiedAt: { not: null },
    },
    select: { id: true },
  });
  if (!senderDomain) throw new TransactionalEmailUnavailableError();
  const rendered = renderEmailTemplate(input.templateId, input.values);
  return queueEmailMessageInTransaction(transaction, server.appConfig, {
    organizationId,
    senderDomainId: senderDomain.id,
    createdById: input.createdById ?? null,
    idempotencyKey: input.idempotencyKey,
    from,
    recipients: [input.recipient],
    subject: rendered.subject,
    text: rendered.text,
    html: rendered.html,
    templateId: rendered.templateId,
    templateVersion: rendered.templateVersion,
  });
}
