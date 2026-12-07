import { createHash, randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import type { FastifyInstance } from "fastify";
import { simpleParser } from "mailparser";
import { SMTPServer, type SMTPServerAuthentication, type SMTPServerError, type SMTPServerSession } from "smtp-server";
import { verifyPassword, hashPassword, createOpaqueToken } from "./security.js";
import { emailDomain, normalizeEmailAddress } from "./email-address.js";
import { queueEmailMessage } from "./email-content.js";
import type { AppConfig } from "./config.js";
import { OrganizationRole } from "./generated/prisma/client.js";

interface SmtpUser {
  readonly credentialId: string;
  readonly organizationId: string;
  readonly userId: string;
  senderDomainId?: string;
  senderAddress?: string;
}

function isSmtpUser(value: unknown): value is SmtpUser {
  if (!value || typeof value !== "object") return false;
  return "credentialId" in value && typeof value.credentialId === "string" &&
    "organizationId" in value && typeof value.organizationId === "string" &&
    "userId" in value && typeof value.userId === "string";
}

function smtpError(message: string, responseCode: number): SMTPServerError {
  return Object.assign(new Error(message), { responseCode });
}

function bucketHash(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

async function consumeAuthBucket(
  server: FastifyInstance,
  key: string,
  now: Date,
): Promise<number> {
  const resetAt = new Date(now.getTime() + 15 * 60_000);
  const [bucket] = await server.prisma.$queryRaw<Array<{ count: number }>>`
    INSERT INTO "RateLimitBucket" ("key", "count", "resetAt", "updatedAt")
    VALUES (${key}, 1, ${resetAt}, ${now})
    ON CONFLICT ("key") DO UPDATE SET
      "count" = CASE
        WHEN "RateLimitBucket"."resetAt" <= ${now} THEN 1
        ELSE "RateLimitBucket"."count" + 1
      END,
      "resetAt" = CASE
        WHEN "RateLimitBucket"."resetAt" <= ${now} THEN ${resetAt}
        ELSE "RateLimitBucket"."resetAt"
      END,
      "updatedAt" = ${now}
    RETURNING "count"
  `;
  if (!bucket) throw new Error("SMTP authentication rate-limit bucket missing");
  return bucket.count;
}

export async function cleanupExpiredSmtpAuthBuckets(
  server: FastifyInstance,
  now = new Date(),
): Promise<void> {
  await server.prisma.rateLimitBucket.deleteMany({
    where: { resetAt: { lte: now } },
  });
}

let missingCredentialHash: Promise<string> | undefined;

async function authenticate(
  server: FastifyInstance,
  auth: SMTPServerAuthentication,
  session: SMTPServerSession,
): Promise<SmtpUser> {
  if (!session.secure || !auth.username || !auth.password) {
    throw smtpError("Authentication requires STARTTLS and valid credentials", 538);
  }
  const username = auth.username;
  const remoteAddress = session.remoteAddress;
  const now = new Date();
  const rateKeys = [
    bucketHash(`smtp-auth-ip:${remoteAddress}`),
    bucketHash(`smtp-auth-user:${username.toLowerCase()}`),
  ];
  const counts = await Promise.all(rateKeys.map((key) =>
    consumeAuthBucket(server, key, now),
  ));
  if (counts.some((count) => count > 10)) {
    throw smtpError("Authentication temporarily unavailable", 454);
  }

  const credential = await server.prisma.emailSmtpCredential.findUnique({
    where: { username },
    select: {
      id: true,
      organizationId: true,
      createdById: true,
      passwordHash: true,
      expiresAt: true,
      revokedAt: true,
      createdBy: { select: { emailVerifiedAt: true } },
    },
  });
  const hash = credential?.passwordHash ??
    (missingCredentialHash ??= hashPassword(`invalid-smtp-account-${randomBytes(24).toString("hex")}`));
  const valid = await verifyPassword(await hash, auth.password);
  if (
    !credential ||
    !valid ||
    credential.revokedAt ||
    !credential.expiresAt ||
    credential.expiresAt <= now ||
    !credential.createdBy.emailVerifiedAt
  ) {
    throw smtpError("Invalid credentials", 535);
  }
  const member = await server.prisma.organizationMember.findUnique({
    where: {
      organizationId_userId: {
        organizationId: credential.organizationId,
        userId: credential.createdById,
      },
    },
    select: { role: true },
  });
  if (
    !member ||
    (member.role !== OrganizationRole.OWNER && member.role !== OrganizationRole.ADMIN)
  ) {
    throw smtpError("Invalid credentials", 535);
  }
  await server.prisma.emailSmtpCredential.update({
    where: { id: credential.id },
    data: { lastUsedAt: now },
  });
  return {
    credentialId: credential.id,
    organizationId: credential.organizationId,
    userId: credential.createdById,
  };
}

export async function createSmtpSubmissionServer(
  server: FastifyInstance,
  config: AppConfig,
  suppliedTls?: { readonly key: Buffer; readonly cert: Buffer },
): Promise<SMTPServer> {
  if (!config.smtpSubmissionEnabled && !suppliedTls) {
    throw new Error("SMTP submission is disabled");
  }
  const tls = suppliedTls ?? {
    key: await readFile(config.smtpTlsKeyPath!),
    cert: await readFile(config.smtpTlsCertPath!),
  };
  return new SMTPServer({
    ...tls,
    secure: false,
    authOptional: false,
    allowInsecureAuth: false,
    authMethods: ["PLAIN", "LOGIN"],
    name: config.platformDomain ?? "smtp.novaedge.invalid",
    banner: "NOVAEDGE SMTP submission",
    size: config.smtpMaxMessageBytes,
    rejectOversized: true,
    maxClients: config.smtpMaxClients,
    maxRecipients: 20,
    maxCommandLength: 4_096,
    maxAllowedUnauthenticatedCommands: 10,
    socketTimeout: config.smtpConnectionTimeoutMs,
    closeTimeout: 10_000,
    minVersion: "TLSv1.2",
    logger: false,
    disableReverseLookup: true,
    onAuth(auth, session, callback) {
      void authenticate(server, auth, session).then(
        (user) => callback(null, { user }),
        (error: unknown) => {
          if (error instanceof Error && "responseCode" in error) {
            callback(error as SMTPServerError);
            return;
          }
          server.log.error({
            errorType: error instanceof Error ? error.name : "UnknownError",
          }, "SMTP authentication could not be completed");
          callback(smtpError("Temporary authentication failure", 454));
        },
      );
    },
    onMailFrom(address, session, callback) {
      const user = isSmtpUser(session.user) ? session.user : null;
      if (!user || !session.secure || !address.address) {
        callback(smtpError("Authenticated STARTTLS submission is required", 530));
        return;
      }
      let normalizedAddress: string;
      try {
        normalizedAddress = normalizeEmailAddress(address.address);
      } catch {
        callback(smtpError("Invalid sender address", 553));
        return;
      }
      void server.prisma.emailSenderDomain.findFirst({
        where: {
          organizationId: user.organizationId,
          domain: emailDomain(normalizedAddress),
          verifiedAt: { not: null },
        },
        select: { id: true },
      }).then((domain) => {
        if (!domain) {
          callback(smtpError("Sender domain is not authorized", 553));
          return;
        }
        user.senderDomainId = domain.id;
        user.senderAddress = normalizedAddress;
        callback();
      }).catch((error: unknown) => {
        server.log.error({
          errorType: error instanceof Error ? error.name : "UnknownError",
        }, "SMTP sender authorization failed");
        callback(smtpError("Temporary sender authorization failure", 451));
      });
    },
    onRcptTo(address, session, callback) {
      if (!isSmtpUser(session.user) || !session.secure || !session.user.senderDomainId) {
        callback(smtpError("Authenticated STARTTLS submission is required", 530));
        return;
      }
      try {
        normalizeEmailAddress(address.address);
      } catch {
        callback(smtpError("Invalid recipient address", 553));
        return;
      }
      void server.prisma.emailMessage.count({
        where: {
          organizationId: session.user.organizationId,
          createdAt: { gte: new Date(Date.now() - 24 * 60 * 60_000) },
        },
      }).then((count) => {
        if (count >= 1_000) {
          callback(smtpError("Organization daily email quota reached", 452));
          return;
        }
        callback();
      }).catch((error: unknown) => {
        server.log.error({
          errorType: error instanceof Error ? error.name : "UnknownError",
        }, "SMTP recipient quota could not be checked");
        callback(smtpError("Temporary recipient authorization failure", 451));
      });
    },
    onData(stream, session, callback) {
      void (async () => {
        const user = isSmtpUser(session.user) ? session.user : null;
        if (!user || !user.senderDomainId || !user.senderAddress || !session.secure) {
          throw smtpError("Authenticated STARTTLS submission is required", 530);
        }
        const chunks: Buffer[] = [];
        let totalBytes = 0;
        for await (const chunk of stream) {
          const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          totalBytes += bytes.length;
          if (totalBytes <= config.smtpMaxMessageBytes) chunks.push(bytes);
        }
        if (stream.sizeExceeded || totalBytes > config.smtpMaxMessageBytes) {
          throw smtpError("Message exceeds the configured size limit", 552);
        }
        const raw = Buffer.concat(chunks, totalBytes);
        try {
          const parsed = await simpleParser(raw);
          if (parsed.attachments.length > 0) {
            throw smtpError("Attachments are not supported by this submission service", 554);
          }
          const senderValues = (Array.isArray(parsed.from)
            ? parsed.from
            : parsed.from ? [parsed.from] : [])
            .flatMap((group) => group.value);
          const bccValues = (Array.isArray(parsed.bcc)
            ? parsed.bcc
            : parsed.bcc ? [parsed.bcc] : [])
            .flatMap((group) => group.value);
          if (bccValues.length > 0 || senderValues.length !== 1) {
            throw smtpError("Unsafe message headers are not accepted", 554);
          }
          const parsedFrom = senderValues[0]?.address;
          if (!parsedFrom || normalizeEmailAddress(parsedFrom) !== user.senderAddress) {
            throw smtpError("Message From header must match the authorized envelope sender", 553);
          }
          const recipients = session.envelope.rcptTo.map(({ address }) =>
            normalizeEmailAddress(address),
          );
          const sourceMessageId = parsed.messageId?.slice(0, 255) ?? "";
          const rawDigest = createHash("sha256").update(raw).digest("hex");
          for (const recipient of recipients) {
            const idempotencyHash = createHash("sha256")
              .update(sourceMessageId)
              .update("\0")
              .update(rawDigest)
              .update("\0")
              .update(recipient)
              .digest("hex");
            await queueEmailMessage(server.prisma, config, {
              organizationId: user.organizationId,
              senderDomainId: user.senderDomainId,
              createdById: user.userId,
              idempotencyKey: `smtp:${idempotencyHash}`,
              from: user.senderAddress,
              recipients: [recipient],
              subject: parsed.subject ?? "",
              text: parsed.text || null,
              html: typeof parsed.html === "string" ? parsed.html : null,
            });
          }
          callback(null, "Message accepted into the NOVAEDGE delivery queue");
        } finally {
          raw.fill(0);
          for (const chunk of chunks) chunk.fill(0);
        }
      })().catch((error: unknown) => {
        if (error instanceof Error && "responseCode" in error) {
          callback(error as SMTPServerError);
          return;
        }
        server.log.error({
          errorType: error instanceof Error ? error.name : "UnknownError",
        }, "SMTP message could not be queued");
        callback(smtpError("Message could not be queued", 451));
      });
    },
  });
}

export function generateSmtpCredentialPassword(): string {
  return createOpaqueToken();
}

export function smtpCredentialHash(password: string): Promise<string> {
  return hashPassword(password);
}
