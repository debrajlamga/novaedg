import { randomUUID } from "node:crypto";
import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { Prisma } from "./generated/prisma/client.js";
import { requireAuthentication } from "./auth.js";
import { requireOrganizationMember, elevatedOrganizationRoles } from "./authorization.js";
import { recordAudit, sendApiError } from "./common.js";
import { generateEmailDkimKey } from "./email-dkim.js";
import { inspectEmailDns, isDmarcDomainAligned, resolveEmailTxt } from "./email-dns.js";
import { normalizeEmailDomain } from "./email-address.js";
import { createOpaqueToken, digestToken, hashPassword, safeDigestEquals } from "./security.js";
import { decryptEmailPayload } from "./email-content.js";
import { generateSmtpCredentialPassword } from "./email-submission.js";

const organizationParams = z.object({ organizationId: z.uuid() });
const domainParams = organizationParams.extend({ domainId: z.uuid() });
const messageParams = organizationParams.extend({ messageId: z.uuid() });
const credentialParams = organizationParams.extend({ credentialId: z.uuid() });
const createDomainSchema = z.object({ domain: z.string().trim().min(1).max(253) });
const messageQuerySchema = z.object({
  status: z.enum([
    "QUEUED",
    "PROCESSING",
    "ACCEPTED_BY_REMOTE_MX",
    "DELIVERED_UNKNOWN",
    "DEFERRED",
    "BOUNCED",
    "FAILED",
  ]).optional(),
  take: z.coerce.number().int().min(1).max(100).default(50),
  cursor: z.uuid().optional(),
});

function dnsRecordForDkim(domain: string, selector: string, publicKey: string) {
  return {
    type: "TXT" as const,
    name: `${selector}._domainkey.${domain}`,
    value: `v=DKIM1; k=rsa; p=${publicKey}`,
  };
}

async function authorize(
  server: FastifyInstance,
  request: Parameters<typeof requireOrganizationMember>[0],
  reply: Parameters<typeof requireOrganizationMember>[1],
  organizationId: string,
  write = false,
) {
  return requireOrganizationMember(
    request,
    reply,
    organizationId,
    write ? elevatedOrganizationRoles : undefined,
  );
}

async function createSmtpCredential(
  transaction: Prisma.TransactionClient,
  organizationId: string,
  userId: string,
): Promise<{ id: string; username: string; password: string; expiresAt: string }> {
  await transaction.$queryRaw`
    SELECT pg_advisory_xact_lock(hashtextextended(${organizationId}, 0))::text
  `;
  const activeCount = await transaction.emailSmtpCredential.count({
    where: { organizationId, revokedAt: null },
  });
  if (activeCount >= 10) throw new Error("email_smtp_credential_limit");
  const id = randomUUID();
  const password = generateSmtpCredentialPassword();
  const passwordHash = await hashPassword(password);
  const username = `ne_${randomUUID().replaceAll("-", "")}`;
  const expiresAt = new Date(Date.now() + 90 * 24 * 60 * 60_000);
  await transaction.emailSmtpCredential.create({
    data: { id, organizationId, createdById: userId, username, passwordHash, expiresAt },
  });
  return { id, username, password, expiresAt: expiresAt.toISOString() };
}

export async function registerEmailRoutes(server: FastifyInstance): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.get(
    "/organizations/:organizationId/email/overview",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Email"],
        summary: "Read persisted email queue and delivery counts",
        params: organizationParams,
      },
    },
    async (request, reply) => {
      const member = await authorize(server, request, reply, request.params.organizationId);
      if (!member) return;
      const [messages, queuedJobs, deadLetterJobs] = await Promise.all([
        server.prisma.emailMessage.groupBy({
          by: ["status"],
          where: { organizationId: request.params.organizationId },
          _count: { _all: true },
        }),
        server.prisma.persistentJob.count({
          where: {
            organizationId: request.params.organizationId,
            jobType: "MAIL_DELIVERY",
            status: { in: ["QUEUED", "RUNNING", "RETRY_SCHEDULED"] },
          },
        }),
        server.prisma.persistentJob.count({
          where: {
            organizationId: request.params.organizationId,
            jobType: "MAIL_DELIVERY",
            status: "DEAD_LETTER",
          },
        }),
      ]);
      return reply.send({
        messageCounts: Object.fromEntries(messages.map((entry) => [entry.status, entry._count._all])),
        queuedJobs,
        deadLetterJobs,
      });
    },
  );

  app.get(
    "/organizations/:organizationId/email/domains",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Email"],
        summary: "List verified and pending sender domains",
        params: organizationParams,
      },
    },
    async (request, reply) => {
      const member = await authorize(server, request, reply, request.params.organizationId);
      if (!member) return;
      const domains = await server.prisma.emailSenderDomain.findMany({
        where: { organizationId: request.params.organizationId },
        orderBy: [{ createdAt: "desc" }, { id: "asc" }],
        include: {
          dkimKeys: {
            where: { retiredAt: null },
            select: { selector: true, publicKey: true, createdAt: true, activatedAt: true },
            orderBy: [{ createdAt: "desc" }, { id: "desc" }],
          },
        },
      });
      return reply.send({
        domains: domains.map((domain) => ({
          id: domain.id,
          domain: domain.domain,
          verifiedAt: domain.verifiedAt?.toISOString() ?? null,
          spfStatus: domain.spfStatus,
          dmarcStatus: domain.dmarcStatus,
          dkim: domain.dkimKeys.map((key) => ({
            selector: key.selector,
            createdAt: key.createdAt.toISOString(),
            active: key.activatedAt !== null,
            record: dnsRecordForDkim(domain.domain, key.selector, key.publicKey),
          })),
        })),
      });
    },
  );

  app.post(
    "/organizations/:organizationId/email/domains",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Email"],
        summary: "Add a sender domain pending DNS ownership verification",
        params: organizationParams,
        body: createDomainSchema,
        response: {
          201: z.object({
            domain: z.object({ id: z.uuid(), domain: z.string() }),
            verificationRecord: z.object({ type: z.literal("TXT"), name: z.string(), value: z.string() }),
            dkimRecord: z.object({ type: z.literal("TXT"), name: z.string(), value: z.string() }),
            spfGuidance: z.object({ mechanisms: z.array(z.string()), note: z.string() }).nullable(),
            dmarcGuidance: z.object({ type: z.literal("TXT"), name: z.string(), value: z.string() }),
          }),
        },
      },
    },
    async (request, reply) => {
      const member = await authorize(server, request, reply, request.params.organizationId, true);
      if (!member) return;
      if (!request.auth || request.auth.kind !== "session") {
        return sendApiError(reply, request.id, 401, "session_required", "A user session is required");
      }
      if (!server.appConfig.emailEncryptionKeyProvider) {
        return sendApiError(reply, request.id, 503, "email_key_unavailable", "Email encryption is not configured");
      }
      let domainName: string;
      try {
        domainName = normalizeEmailDomain(request.body.domain);
      } catch {
        return sendApiError(reply, request.id, 400, "invalid_domain", "A valid fully qualified domain is required");
      }
      const token = createOpaqueToken();
      const dkim = generateEmailDkimKey(server.appConfig);
      try {
        const domain = await server.prisma.$transaction(async (transaction) => {
          const created = await transaction.emailSenderDomain.create({
            data: {
              organizationId: request.params.organizationId,
              domain: domainName,
              verificationTokenHash: digestToken(token),
            },
            select: { id: true, domain: true },
          });
          await transaction.emailDkimKey.create({
            data: {
              organizationId: request.params.organizationId,
              senderDomainId: created.id,
              selector: dkim.selector,
              publicKey: dkim.publicKey,
              privateKeyCiphertext: Uint8Array.from(dkim.encrypted.privateKeyCiphertext),
              privateKeyIv: Uint8Array.from(dkim.encrypted.privateKeyIv),
              privateKeyTag: Uint8Array.from(dkim.encrypted.privateKeyTag),
              encryptionKeyVersion: dkim.encrypted.encryptionKeyVersion,
            },
          });
          await recordAudit(transaction, {
            actorId: request.auth!.userId,
            organizationId: request.params.organizationId,
            action: "email.sender_domain.created",
            resourceType: "email_sender_domain",
            resourceId: created.id,
            requestId: request.id,
          });
          return created;
        });
        const spfMechanisms = [
          server.appConfig.serverPublicIpv4
            ? `ip4:${server.appConfig.serverPublicIpv4}`
            : null,
          server.appConfig.serverPublicIpv6
            ? `ip6:${server.appConfig.serverPublicIpv6}`
            : null,
        ].filter((value): value is string => value !== null);
        const spfGuidance = {
          mechanisms: spfMechanisms,
          note: "Merge verified sending IP mechanisms into the domain's existing single SPF record; do not publish a second SPF record.",
        };
        return reply.code(201).send({
          domain,
          verificationRecord: {
            type: "TXT",
            name: `_novaedge-verify.${domainName}`,
            value: `novaedge-domain-verification=${token}`,
          },
          dkimRecord: dnsRecordForDkim(domainName, dkim.selector, dkim.publicKey),
          spfGuidance: spfMechanisms.length > 0 ? spfGuidance : null,
          dmarcGuidance: {
            type: "TXT",
            name: `_dmarc.${domainName}`,
            value: "v=DMARC1; p=quarantine; adkim=s; aspf=s",
          },
        });
      } catch (error) {
        if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === "P2002") {
          return sendApiError(reply, request.id, 409, "domain_exists", "This sender domain already exists");
        }
        throw error;
      }
    },
  );

  app.post(
    "/organizations/:organizationId/email/domains/:domainId/verify",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Email"],
        summary: "Verify sender-domain ownership using the configured DNS resolver",
        params: domainParams,
      },
    },
    async (request, reply) => {
      const member = await authorize(server, request, reply, request.params.organizationId, true);
      if (!member) return;
      const domain = await server.prisma.emailSenderDomain.findFirst({
        where: { id: request.params.domainId, organizationId: request.params.organizationId },
      });
      if (!domain) return sendApiError(reply, request.id, 404, "not_found", "Sender domain not found");
      let records: string[][];
      try {
        records = await resolveEmailTxt(`_novaedge-verify.${domain.domain}`);
      } catch (error: unknown) {
        server.log.warn({
          errorType: error instanceof Error ? error.name : "UnknownError",
        }, "Sender-domain verification DNS lookup failed");
        return sendApiError(reply, request.id, 503, "dns_lookup_failed", "DNS verification is temporarily unavailable");
      }
      if (records.length === 0) {
        return sendApiError(reply, request.id, 409, "verification_record_missing", "The ownership verification TXT record was not found");
      }
      const tokenMatch = records.some((record) =>
        safeDigestEquals(
          domain.verificationTokenHash,
          digestToken(record.join("").replace(/^novaedge-domain-verification=/, "")),
        ),
      );
      if (!tokenMatch) {
        return sendApiError(reply, request.id, 409, "verification_record_invalid", "The ownership verification TXT record does not match");
      }
      const verifiedAt = domain.verifiedAt ?? new Date();
      await server.prisma.$transaction(async (transaction) => {
        await transaction.emailSenderDomain.update({
          where: { id: domain.id },
          data: { verifiedAt },
        });
        await recordAudit(transaction, {
          actorId: request.auth?.kind === "session" ? request.auth.userId : null,
          organizationId: domain.organizationId,
          action: "email.sender_domain.verified",
          resourceType: "email_sender_domain",
          resourceId: domain.id,
          requestId: request.id,
        });
      });
      return reply.send({ domainId: domain.id, verifiedAt: verifiedAt.toISOString() });
    },
  );

  app.post(
    "/organizations/:organizationId/email/domains/:domainId/dkim/rotate",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Email"],
        summary: "Create a DKIM key while retaining previous keys for rotation overlap",
        params: domainParams,
      },
    },
    async (request, reply) => {
      const member = await authorize(server, request, reply, request.params.organizationId, true);
      if (!member) return;
      if (!server.appConfig.emailEncryptionKeyProvider) {
        return sendApiError(reply, request.id, 503, "email_key_unavailable", "Email encryption is not configured");
      }
      const domain = await server.prisma.emailSenderDomain.findFirst({
        where: { id: request.params.domainId, organizationId: request.params.organizationId },
        select: { id: true, domain: true },
      });
      if (!domain) return sendApiError(reply, request.id, 404, "not_found", "Sender domain not found");
      const dkim = generateEmailDkimKey(server.appConfig);
      await server.prisma.$transaction(async (transaction) => {
        await transaction.emailDkimKey.create({
          data: {
            organizationId: request.params.organizationId,
            senderDomainId: domain.id,
            selector: dkim.selector,
            publicKey: dkim.publicKey,
            privateKeyCiphertext: Uint8Array.from(dkim.encrypted.privateKeyCiphertext),
            privateKeyIv: Uint8Array.from(dkim.encrypted.privateKeyIv),
            privateKeyTag: Uint8Array.from(dkim.encrypted.privateKeyTag),
            encryptionKeyVersion: dkim.encrypted.encryptionKeyVersion,
          },
        });
        await recordAudit(transaction, {
          actorId: request.auth?.kind === "session" ? request.auth.userId : null,
          organizationId: request.params.organizationId,
          action: "email.dkim.rotated",
          resourceType: "email_sender_domain",
          resourceId: domain.id,
          requestId: request.id,
        });
      });
      return reply.code(201).send({
        domain: domain.domain,
        record: dnsRecordForDkim(domain.domain, dkim.selector, dkim.publicKey),
        privateKeyReturned: false,
      });
    },
  );

  app.get(
    "/organizations/:organizationId/email/domains/:domainId/diagnostics",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Email"],
        summary: "Inspect SPF, DKIM and DMARC DNS records",
        params: domainParams,
      },
    },
    async (request, reply) => {
      const member = await authorize(server, request, reply, request.params.organizationId);
      if (!member) return;
      const domain = await server.prisma.emailSenderDomain.findFirst({
        where: { id: request.params.domainId, organizationId: request.params.organizationId },
        include: {
          dkimKeys: {
            where: { retiredAt: null },
            orderBy: [{ createdAt: "desc" }, { id: "desc" }],
            take: 1,
          },
        },
      });
      if (!domain) return sendApiError(reply, request.id, 404, "not_found", "Sender domain not found");
      const key = domain.dkimKeys[0];
      if (!key) return sendApiError(reply, request.id, 409, "dkim_key_missing", "A DKIM key is not configured");
      const senderIp = server.appConfig.serverPublicIpv4 ??
        server.appConfig.serverPublicIpv6 ??
        undefined;
      const dns = await inspectEmailDns(
        domain.domain,
        key.selector,
        key.publicKey,
        undefined,
        senderIp,
      );
      await server.prisma.$transaction(async (transaction) => {
        await transaction.emailSenderDomain.update({
          where: { id: domain.id },
          data: { spfStatus: dns.spf, dmarcStatus: dns.dmarc },
        });
        if (domain.verifiedAt && dns.dkim === "PASS") {
          const activatedAt = new Date();
          await transaction.emailDkimKey.updateMany({
            where: {
              senderDomainId: domain.id,
              retiredAt: null,
              activatedAt: { not: null },
              id: { not: key.id },
            },
            data: { retiredAt: activatedAt },
          });
          await transaction.emailDkimKey.updateMany({
            where: { id: key.id, senderDomainId: domain.id, retiredAt: null },
            data: { activatedAt: key.activatedAt ?? activatedAt },
          });
        }
      });
      return reply.send({
        domain: domain.domain,
        ownershipVerified: domain.verifiedAt !== null,
        dns,
        alignment: {
          dkim: Boolean(domain.verifiedAt) && dns.dkim === "PASS" &&
            isDmarcDomainAligned(domain.domain, domain.domain, true),
          spf: dns.spfEvaluation,
        },
        claims: {
          publicDns: "resolver_observation_only",
          deliverability: "not_verified",
        },
      });
    },
  );

  app.post(
    "/organizations/:organizationId/email/smtp-credentials",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Email"],
        summary: "Create a tenant-scoped SMTP credential shown only once",
        params: organizationParams,
      },
    },
    async (request, reply) => {
      const member = await authorize(server, request, reply, request.params.organizationId, true);
      if (!member) return;
      if (request.auth?.kind !== "session") {
        return sendApiError(reply, request.id, 401, "session_required", "A user session is required");
      }
      const user = await server.prisma.user.findUnique({
        where: { id: request.auth.userId },
        select: { emailVerifiedAt: true },
      });
      if (!user?.emailVerifiedAt) {
        return sendApiError(reply, request.id, 403, "email_verification_required", "Verify the account email before creating SMTP credentials");
      }
      try {
        const credential = await server.prisma.$transaction(async (transaction) => {
          const created = await createSmtpCredential(
            transaction,
            request.params.organizationId,
            request.auth!.userId,
          );
          await recordAudit(transaction, {
            actorId: request.auth!.userId,
            organizationId: request.params.organizationId,
            action: "email.smtp_credential.created",
            resourceType: "email_smtp_credential",
            resourceId: created.id,
            requestId: request.id,
          });
          return created;
        });
        return reply.code(201).send({ credential });
      } catch (error) {
        if (error instanceof Error && error.message === "email_smtp_credential_limit") {
          return sendApiError(reply, request.id, 409, "credential_limit", "The organization has reached its SMTP credential limit");
        }
        throw error;
      }
    },
  );

  app.post(
    "/organizations/:organizationId/email/smtp-credentials/:credentialId/rotate",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Email"],
        summary: "Rotate an SMTP credential and revoke the prior secret",
        params: credentialParams,
      },
    },
    async (request, reply) => {
      const member = await authorize(server, request, reply, request.params.organizationId, true);
      if (!member) return;
      if (request.auth?.kind !== "session") {
        return sendApiError(reply, request.id, 401, "session_required", "A user session is required");
      }
      const user = await server.prisma.user.findUnique({
        where: { id: request.auth.userId },
        select: { emailVerifiedAt: true },
      });
      if (!user?.emailVerifiedAt) {
        return sendApiError(reply, request.id, 403, "email_verification_required", "Verify the account email before rotating SMTP credentials");
      }
      const rotated = await server.prisma.$transaction(async (transaction) => {
        await transaction.$queryRaw`
          SELECT pg_advisory_xact_lock(
            hashtextextended(${request.params.organizationId}, 0)
          )::text
        `;
        const existing = await transaction.emailSmtpCredential.findFirst({
          where: {
            id: request.params.credentialId,
            organizationId: request.params.organizationId,
            revokedAt: null,
          },
          select: { id: true },
        });
        if (!existing) return null;
        await transaction.emailSmtpCredential.update({
          where: { id: existing.id },
          data: { revokedAt: new Date() },
        });
        const credential = await createSmtpCredential(
          transaction,
          request.params.organizationId,
          request.auth!.userId,
        );
        await recordAudit(transaction, {
          actorId: request.auth!.userId,
          organizationId: request.params.organizationId,
          action: "email.smtp_credential.rotated",
          resourceType: "email_smtp_credential",
          resourceId: existing.id,
          requestId: request.id,
        });
        return credential;
      });
      if (!rotated) return sendApiError(reply, request.id, 404, "not_found", "SMTP credential not found");
      return reply.code(201).send({ credential: rotated });
    },
  );

  app.delete(
    "/organizations/:organizationId/email/smtp-credentials/:credentialId",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Email"],
        summary: "Revoke an SMTP credential",
        params: credentialParams,
        response: { 204: z.null() },
      },
    },
    async (request, reply) => {
      const member = await authorize(server, request, reply, request.params.organizationId, true);
      if (!member) return;
      if (request.auth?.kind !== "session") {
        return sendApiError(reply, request.id, 401, "session_required", "A user session is required");
      }
      const revoked = await server.prisma.emailSmtpCredential.updateMany({
        where: {
          id: request.params.credentialId,
          organizationId: request.params.organizationId,
          revokedAt: null,
        },
        data: { revokedAt: new Date() },
      });
      if (revoked.count !== 1) return sendApiError(reply, request.id, 404, "not_found", "SMTP credential not found");
      await recordAudit(server.prisma, {
        actorId: request.auth.userId,
        organizationId: request.params.organizationId,
        action: "email.smtp_credential.revoked",
        resourceType: "email_smtp_credential",
        resourceId: request.params.credentialId,
        requestId: request.id,
      });
      return reply.code(204).send(null);
    },
  );

  app.get(
    "/organizations/:organizationId/email/messages",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Email"],
        summary: "List persisted tenant email messages",
        params: organizationParams,
        querystring: messageQuerySchema,
      },
    },
    async (request, reply) => {
      const member = await authorize(server, request, reply, request.params.organizationId);
      if (!member) return;
      const rows = await server.prisma.emailMessage.findMany({
        where: {
          organizationId: request.params.organizationId,
          ...(request.query.status ? { status: request.query.status } : {}),
        },
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        take: request.query.take + 1,
        ...(request.query.cursor ? { cursor: { id: request.query.cursor }, skip: 1 } : {}),
        select: {
          id: true,
          messageId: true,
          status: true,
          lastErrorCode: true,
          remoteAcceptedAt: true,
          createdAt: true,
          updatedAt: true,
          encryptedPayload: true,
          payloadIv: true,
          payloadTag: true,
          encryptionKeyVersion: true,
        },
      });
      const hasMore = rows.length > request.query.take;
      const page = hasMore ? rows.slice(0, request.query.take) : rows;
      return reply.send({
        messages: page.map((row) => {
          const payload = decryptEmailPayload(server.appConfig, row);
          return {
            id: row.id,
            messageId: row.messageId,
            from: payload.from,
            recipient: payload.recipients[0],
            subject: payload.subject,
            templateId: payload.templateId,
            status: row.status,
            lastErrorCode: row.lastErrorCode,
            remoteAcceptedAt: row.remoteAcceptedAt?.toISOString() ?? null,
            createdAt: row.createdAt.toISOString(),
            updatedAt: row.updatedAt.toISOString(),
          };
        }),
        nextCursor: hasMore ? page.at(-1)?.id ?? null : null,
      });
    },
  );

  app.get(
    "/organizations/:organizationId/email/messages/:messageId",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Email"],
        summary: "Read persisted message metadata and delivery attempts",
        params: messageParams,
      },
    },
    async (request, reply) => {
      const member = await authorize(server, request, reply, request.params.organizationId);
      if (!member) return;
      const message = await server.prisma.emailMessage.findFirst({
        where: { id: request.params.messageId, organizationId: request.params.organizationId },
        include: {
          attempts: {
            orderBy: [{ attemptNumber: "desc" }],
            take: 20,
            select: {
              attemptNumber: true,
              status: true,
              mxHost: true,
              smtpCode: true,
              errorCode: true,
              durationMs: true,
              createdAt: true,
              completedAt: true,
            },
          },
        },
      });
      if (!message) return sendApiError(reply, request.id, 404, "not_found", "Email message not found");
      const payload = decryptEmailPayload(server.appConfig, message);
      return reply.send({
        message: {
          id: message.id,
          messageId: message.messageId,
          from: payload.from,
          recipient: payload.recipients[0],
          subject: payload.subject,
          templateId: payload.templateId,
          status: message.status,
          lastErrorCode: message.lastErrorCode,
          remoteAcceptedAt: message.remoteAcceptedAt?.toISOString() ?? null,
          createdAt: message.createdAt.toISOString(),
          attempts: message.attempts.map((attempt) => ({
            ...attempt,
            createdAt: attempt.createdAt.toISOString(),
            completedAt: attempt.completedAt?.toISOString() ?? null,
          })),
        },
      });
    },
  );

  app.post(
    "/organizations/:organizationId/email/messages/:messageId/retry",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Email"],
        summary: "Requeue an eligible permanently failed email message",
        params: messageParams,
      },
    },
    async (request, reply) => {
      const member = await authorize(server, request, reply, request.params.organizationId, true);
      if (!member) return;
      const result = await server.prisma.$transaction(async (transaction) => {
        const messages = await transaction.$queryRaw<Array<{ id: string; status: string }>>`
          SELECT "id", "status"
          FROM "EmailMessage"
          WHERE "id" = ${request.params.messageId}::uuid
            AND "organizationId" = ${request.params.organizationId}::uuid
          FOR UPDATE
        `;
        const message = messages[0];
        if (!message) return "NOT_FOUND" as const;
        if (message.status !== "FAILED") return "NOT_ELIGIBLE" as const;
        const jobs = await transaction.$queryRaw<Array<{ id: string; status: string }>>`
          SELECT "id", "status"
          FROM "PersistentJob"
          WHERE "organizationId" = ${request.params.organizationId}::uuid
            AND "jobType" = 'MAIL_DELIVERY'
            AND "payload"->>'emailMessageId' = ${request.params.messageId}
          FOR UPDATE
        `;
        const job = jobs[0];
        if (!job || !["FAILED", "DEAD_LETTER"].includes(job.status)) {
          return "NOT_ELIGIBLE" as const;
        }
        await transaction.persistentJob.update({
          where: { id: job.id },
          data: {
            status: "QUEUED",
            attemptCount: 0,
            availableAt: new Date(),
            leaseOwner: null,
            leaseToken: null,
            leaseUntil: null,
            startedAt: null,
            completedAt: null,
            lastErrorCode: null,
          },
        });
        await transaction.emailMessage.update({
          where: { id: message.id },
          data: {
            status: "QUEUED",
            lastErrorCode: null,
            remoteAcceptedAt: null,
            deliveryLeaseToken: null,
            deliveryLeaseOwner: null,
            deliveryLeaseUntil: null,
          },
        });
        await recordAudit(transaction, {
          actorId: request.auth?.kind === "session" ? request.auth.userId : null,
          organizationId: request.params.organizationId,
          action: "email.message.retried",
          resourceType: "email_message",
          resourceId: message.id,
          requestId: request.id,
        });
        return "QUEUED" as const;
      });
      if (result === "NOT_FOUND") return sendApiError(reply, request.id, 404, "not_found", "Email message not found");
      if (result !== "QUEUED") return sendApiError(reply, request.id, 409, "not_eligible", "Only failed messages with a failed queue job can be retried");
      return reply.code(202).send({ status: "QUEUED" });
    },
  );
}
