import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import net from "node:net";
import tls from "node:tls";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type { Duplex } from "node:stream";
import type { OutgoingHttpHeader } from "node:http";
import { createAppServer } from "./app.js";
import { readConfig } from "./config.js";
import { createPrismaClient } from "./database.js";
import {
  decryptEmailPayload,
  EmailDeliveryQuotaError,
  queueEmailMessage,
  SYSTEM_MAIL_ORGANIZATION_ID,
} from "./email-content.js";
import { generateEmailDkimKey } from "./email-dkim.js";
import {
  cleanupExpiredSmtpAuthBuckets,
  createSmtpSubmissionServer,
} from "./email-submission.js";
import { getTestDatabaseUrl, verifyTestDatabaseIdentity } from "./test-database-safety.js";

interface SmtpReply {
  readonly code: number;
  readonly lines: readonly string[];
}

function createSmtpReader(socket: Duplex) {
  let buffer = "";
  const pending: string[] = [];
  let wake: (() => void) | null = null;
  socket.on("data", (chunk: Buffer) => {
    buffer += chunk.toString("utf8");
    for (;;) {
      const end = buffer.indexOf("\r\n");
      if (end < 0) break;
      pending.push(buffer.slice(0, end));
      buffer = buffer.slice(end + 2);
      wake?.();
      wake = null;
    }
  });
  return {
    async readReply(): Promise<SmtpReply> {
      const lines: string[] = [];
      for (;;) {
        while (pending.length === 0) {
          await new Promise<void>((resolve) => { wake = resolve; });
        }
        const line = pending.shift()!;
        lines.push(line);
        const match = /^(\d{3})([ -])/.exec(line);
        assert.ok(match, `Expected SMTP response line, received: ${line}`);
        if (match[2] === " ") return { code: Number(match[1]), lines };
      }
    },
  };
}

async function smtpCommand(
  socket: Duplex,
  reader: ReturnType<typeof createSmtpReader>,
  command: string,
): Promise<SmtpReply> {
  socket.write(`${command}\r\n`);
  return reader.readReply();
}

function sessionCookie(value: OutgoingHttpHeader | undefined): string {
  const cookies = Array.isArray(value)
    ? value.filter((cookie): cookie is string => typeof cookie === "string")
    : typeof value === "string"
      ? [value]
      : [];
  return cookies.map((cookie) => cookie.split(";", 1)[0]).join("; ");
}

async function latestTemplatePayload(
  prisma: ReturnType<typeof createPrismaClient>,
  config: ReturnType<typeof readConfig>,
  templateId: string,
  recipient: string,
  createdAfter?: Date,
) {
  const rows = await prisma.emailMessage.findMany({
    where: {
      organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
      ...(createdAfter ? { createdAt: { gte: createdAfter } } : {}),
    },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: 100,
  });
  for (const row of rows) {
    const payload = decryptEmailPayload(config, row);
    if (payload.templateId === templateId && payload.recipients[0] === recipient) {
      return payload;
    }
  }
  throw new Error(`Persisted email template was not found: ${templateId}`);
}

function extractToken(payloadText: string, expectedPath: string): string {
  const link = payloadText.split("\n").find((line) => line.includes(expectedPath));
  assert.ok(link);
  const url = new URL(link.slice(link.indexOf("https://")));
  const token = url.searchParams.get("token");
  assert.ok(token);
  return token;
}

test("M18 persists authenticated email flows, enforces tenant quotas, and queues SMTP submissions", async () => {
  const databaseUrl = getTestDatabaseUrl();
  const prisma = createPrismaClient(databaseUrl);
  const runId = randomUUID();
  const email = `m18-${runId.slice(0, 8)}@example.test`;
  const expiredEmail = `m18-expired-${runId.slice(0, 8)}@example.test`;
  const newEmail = `m18-changed-${runId.slice(0, 8)}@example.test`;
  const password = "M18-integration-password-123";
  const systemDomainName = `m18-${runId.slice(0, 8)}.system.example.test`;
  const tenantDomainName = `m18-${runId.slice(0, 8)}.tenant.example.test`;
  const organizationId = randomUUID();
  const otherOrganizationId = randomUUID();
  const organizationSlug = `m18-${runId.slice(0, 8)}`;
  const config = readConfig({
    NODE_ENV: "test",
    DEPLOYMENT_ENVIRONMENT: "test",
    DATABASE_URL: databaseUrl,
    JWT_SECRET: "m18-test-jwt-secret-that-is-at-least-32-bytes",
    CORS_ORIGINS: "http://localhost:3000",
    WEB_URL: "https://console.example.test",
    CERTIFICATE_MASTER_KEY: "42".repeat(32),
    CERTIFICATE_KEYRING_JSON: "",
    EMAIL_ENCRYPTION_KEYRING_JSON: JSON.stringify({ 1: "31".repeat(32) }),
    EMAIL_ACTIVE_KEY_VERSION: "1",
    EMAIL_FROM_ADDRESS: `noreply@${systemDomainName}`,
    EMAIL_VERIFICATION_REQUIRED: "true",
    SMTP_SUBMISSION_ENABLED: "false",
  });
  const app = createAppServer(config, prisma);
  const expiredRateLimitKey = randomUUID().replaceAll("-", "").padEnd(64, "0");
  let smtp: Awaited<ReturnType<typeof createSmtpSubmissionServer>> | undefined;
  let certificateDirectory: string | undefined;
  let userId: string | undefined;
  let expiredUserId: string | undefined;
  let organizationCreated = false;
  let otherOrganizationCreated = false;
  let systemDomainId: string | undefined;
  let tenantDomainId: string | undefined;

  try {
    await prisma.$connect();
    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    const expiredRateLimitAt = new Date(Date.now() - 60_000);
    await prisma.rateLimitBucket.create({
      data: {
        key: expiredRateLimitKey,
        count: 10,
        resetAt: expiredRateLimitAt,
      },
    });
    await cleanupExpiredSmtpAuthBuckets(app);
    assert.equal(
      await prisma.rateLimitBucket.findUnique({
        where: { key: expiredRateLimitKey },
      }),
      null,
    );
    await app.ready();

    const systemDkim = generateEmailDkimKey(config);
    const systemDomain = await prisma.emailSenderDomain.create({
      data: {
        organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
        domain: systemDomainName,
        verificationTokenHash: randomUUID().replaceAll("-", "").padEnd(64, "0"),
        verifiedAt: new Date(),
      },
    });
    systemDomainId = systemDomain.id;
    await prisma.emailDkimKey.create({
      data: {
        organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
        senderDomainId: systemDomain.id,
        selector: systemDkim.selector,
        publicKey: systemDkim.publicKey,
        privateKeyCiphertext: Uint8Array.from(systemDkim.encrypted.privateKeyCiphertext),
        privateKeyIv: Uint8Array.from(systemDkim.encrypted.privateKeyIv),
        privateKeyTag: Uint8Array.from(systemDkim.encrypted.privateKeyTag),
        encryptionKeyVersion: systemDkim.encrypted.encryptionKeyVersion,
        activatedAt: new Date(),
      },
    });

    const register = await app.inject({
      method: "POST",
      url: "/api/v1/auth/register",
      payload: { email, password },
    });
    assert.equal(register.statusCode, 201, register.body);
    assert.equal(register.json<{ verificationRequired: boolean }>().verificationRequired, true);
    assert.equal(register.headers["set-cookie"], undefined);
    userId = register.json<{ user: { id: string } }>().user.id;
    const expiredRegister = await app.inject({
      method: "POST",
      url: "/api/v1/auth/register",
      payload: { email: expiredEmail, password },
    });
    assert.equal(expiredRegister.statusCode, 201, expiredRegister.body);
    expiredUserId = expiredRegister.json<{ user: { id: string } }>().user.id;
    const expiredVerificationMail = await latestTemplatePayload(
      prisma,
      config,
      "account_verification",
      expiredEmail,
    );
    const expiredVerificationToken = extractToken(
      expiredVerificationMail.text!,
      "/verify-email?",
    );
    const expiredVerificationRecord = await prisma.emailToken.findFirst({
      where: {
        userId: expiredUserId,
        purpose: "EMAIL_VERIFICATION",
        consumedAt: null,
      },
      select: { id: true },
    });
    assert.ok(expiredVerificationRecord);
    await prisma.emailToken.update({
      where: { id: expiredVerificationRecord.id },
      data: { expiresAt: new Date(Date.now() - 1_000) },
    });
    const expiredVerification = await app.inject({
      method: "POST",
      url: "/api/v1/auth/verify-email",
      payload: { token: expiredVerificationToken },
    });
    assert.equal(expiredVerification.statusCode, 400);
    assert.equal((await prisma.user.findUniqueOrThrow({
      where: { id: expiredUserId },
      select: { emailVerifiedAt: true },
    })).emailVerifiedAt, null);

    const beforeVerification = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      payload: { email, password },
    });
    assert.equal(beforeVerification.statusCode, 403);
    const verificationMail = await latestTemplatePayload(
      prisma,
      config,
      "account_verification",
      email,
    );
    const verificationToken = extractToken(verificationMail.text!, "/verify-email?");
    const verified = await app.inject({
      method: "POST",
      url: "/api/v1/auth/verify-email",
      payload: { token: verificationToken },
    });
    assert.equal(verified.statusCode, 200, verified.body);
    assert.equal(verified.json<{ welcomeEmailQueued: boolean }>().welcomeEmailQueued, true);
    const replayedVerification = await app.inject({
      method: "POST",
      url: "/api/v1/auth/verify-email",
      payload: { token: verificationToken },
    });
    assert.equal(replayedVerification.statusCode, 400);
    assert.ok((await prisma.user.findUniqueOrThrow({
      where: { id: userId },
      select: { emailVerifiedAt: true },
    })).emailVerifiedAt);

    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    await prisma.organization.create({
      data: {
        id: organizationId,
        name: "M18 email integration",
        slug: organizationSlug,
      },
    });
    organizationCreated = true;
    await prisma.organization.create({
      data: {
        id: otherOrganizationId,
        name: "M18 email isolation",
        slug: `${organizationSlug}-other`,
      },
    });
    otherOrganizationCreated = true;
    await prisma.organizationMember.create({
      data: { organizationId, userId, role: "OWNER" },
    });

    const tenantDkim = generateEmailDkimKey(config);
    const tenantDomain = await prisma.emailSenderDomain.create({
      data: {
        organizationId,
        domain: tenantDomainName,
        verificationTokenHash: randomUUID().replaceAll("-", "").padEnd(64, "0"),
        verifiedAt: new Date(),
      },
    });
    tenantDomainId = tenantDomain.id;
    await prisma.emailDkimKey.create({
      data: {
        organizationId,
        senderDomainId: tenantDomain.id,
        selector: tenantDkim.selector,
        publicKey: tenantDkim.publicKey,
        privateKeyCiphertext: Uint8Array.from(tenantDkim.encrypted.privateKeyCiphertext),
        privateKeyIv: Uint8Array.from(tenantDkim.encrypted.privateKeyIv),
        privateKeyTag: Uint8Array.from(tenantDkim.encrypted.privateKeyTag),
        encryptionKeyVersion: tenantDkim.encrypted.encryptionKeyVersion,
        activatedAt: new Date(),
      },
    });

    const login = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      payload: { email, password },
    });
    assert.equal(login.statusCode, 200, login.body);
    let cookie = sessionCookie(login.headers["set-cookie"]);
    assert.ok(cookie.includes("novaedge_access="));

    const credentialCreate = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/email/smtp-credentials`,
      headers: { cookie, origin: "http://localhost:3000" },
    });
    assert.equal(credentialCreate.statusCode, 201, credentialCreate.body);
    const credential = credentialCreate.json<{
      credential: {
        id: string;
        username: string;
        password: string;
        expiresAt: string;
      };
    }>().credential;
    const credentialPassword = credential.password;
    const credentialUsername = credential.username;
    assert.ok(Date.parse(credential.expiresAt) > Date.now());
    assert.equal(
      (await prisma.emailSmtpCredential.findUniqueOrThrow({
        where: { id: credential.id },
        select: { expiresAt: true },
      })).expiresAt?.toISOString(),
      credential.expiresAt,
    );
    certificateDirectory = await mkdtemp(join(tmpdir(), "novaedge-smtp-integration-"));
    const keyPath = join(certificateDirectory, "key.pem");
    const certPath = join(certificateDirectory, "cert.pem");
    execFileSync("openssl", [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-subj",
      "/CN=localhost",
      "-days",
      "1",
    ], { stdio: "ignore" });
    const smtpConfig = readConfig({
      NODE_ENV: "test",
      DEPLOYMENT_ENVIRONMENT: "test",
      DATABASE_URL: databaseUrl,
      JWT_SECRET: config.jwtSecret,
      CORS_ORIGINS: "http://localhost:3000",
      CERTIFICATE_MASTER_KEY: "42".repeat(32),
      CERTIFICATE_KEYRING_JSON: "",
      EMAIL_ENCRYPTION_KEYRING_JSON: JSON.stringify({ 1: "31".repeat(32) }),
      EMAIL_ACTIVE_KEY_VERSION: "1",
      EMAIL_FROM_ADDRESS: config.emailFromAddress!,
      SMTP_SUBMISSION_ENABLED: "true",
      SMTP_TLS_KEY_PATH: keyPath,
      SMTP_TLS_CERT_PATH: certPath,
    });
    const smtpServer = await createSmtpSubmissionServer(app, smtpConfig, {
      key: await readFile(keyPath),
      cert: await readFile(certPath),
    });
    smtp = smtpServer;
    await new Promise<void>((resolve) => smtpServer.listen(0, "127.0.0.1", resolve));
    const smtpAddress = smtpServer.server.address();
    assert.ok(smtpAddress && typeof smtpAddress !== "string");

    const unauthenticated = net.createConnection(smtpAddress.port, "127.0.0.1");
    const unauthenticatedReader = createSmtpReader(unauthenticated);
    assert.equal((await unauthenticatedReader.readReply()).code, 220);
    assert.equal((await smtpCommand(unauthenticated, unauthenticatedReader, "EHLO test.local")).code, 250);
    assert.equal((await smtpCommand(
      unauthenticated,
      unauthenticatedReader,
      `MAIL FROM:<sender@${tenantDomainName}>`,
    )).code, 530);
    unauthenticated.destroy();

    const plainSocket = net.createConnection(smtpAddress.port, "127.0.0.1");
    const plainReader = createSmtpReader(plainSocket);
    assert.equal((await plainReader.readReply()).code, 220);
    assert.equal((await smtpCommand(plainSocket, plainReader, "EHLO test.local")).code, 250);
    assert.equal((await smtpCommand(plainSocket, plainReader, "STARTTLS")).code, 220);
    const secureSocket = tls.connect({
      socket: plainSocket,
      servername: "localhost",
      rejectUnauthorized: false,
    });
    await new Promise<void>((resolve, reject) => {
      secureSocket.once("secureConnect", resolve);
      secureSocket.once("error", reject);
    });
    const secureReader = createSmtpReader(secureSocket);
    assert.equal((await smtpCommand(secureSocket, secureReader, "EHLO test.local")).code, 250);
    const auth = Buffer.from(`\0${credentialUsername}\0${credentialPassword}`).toString("base64");
    assert.equal((await smtpCommand(secureSocket, secureReader, `AUTH PLAIN ${auth}`)).code, 235);
    assert.equal((await smtpCommand(
      secureSocket,
      secureReader,
      `MAIL FROM:<sender@${tenantDomainName}>`,
    )).code, 250);
    assert.equal((await smtpCommand(
      secureSocket,
      secureReader,
      "RCPT TO:<recipient@example.net>",
    )).code, 250);
    assert.equal((await smtpCommand(secureSocket, secureReader, "DATA")).code, 354);
    const message = [
      `From: <sender@${tenantDomainName}>`,
      "To: <recipient@example.net>",
      "Subject: M18 controlled submission",
      `Message-ID: <${runId}@${tenantDomainName}>`,
      "",
      "Queued only; no public delivery is claimed.",
      ".",
      "",
    ].join("\r\n");
    secureSocket.write(message);
    assert.equal((await secureReader.readReply()).code, 250);
    const submitted = await prisma.emailMessage.findMany({
      where: { organizationId, createdById: userId },
    });
    assert.equal(submitted.length, 1);
    const submittedPayload = decryptEmailPayload(config, submitted[0]!);
    assert.equal(
      submittedPayload.text?.trimEnd(),
      "Queued only; no public delivery is claimed.",
    );
    assert.equal(
      Buffer.from(submitted[0]!.encryptedPayload).includes(Buffer.from(submittedPayload.text)),
      false,
    );

    assert.equal((await smtpCommand(
      secureSocket,
      secureReader,
      `MAIL FROM:<sender@${tenantDomainName}>`,
    )).code, 250);
    assert.equal((await smtpCommand(secureSocket, secureReader, "RCPT TO:<recipient@example.net>")).code, 250);
    assert.equal((await smtpCommand(secureSocket, secureReader, "DATA")).code, 354);
    secureSocket.write(message);
    assert.equal((await secureReader.readReply()).code, 250);
    assert.equal(await prisma.emailMessage.count({ where: { organizationId, createdById: userId } }), 1);
    secureSocket.destroy();

    await prisma.organizationMember.update({
      where: {
        organizationId_userId: { organizationId, userId: userId! },
      },
      data: { role: "VIEWER" },
    });
    const downgradedPlain = net.createConnection(smtpAddress.port, "127.0.0.1");
    const downgradedPlainReader = createSmtpReader(downgradedPlain);
    assert.equal((await downgradedPlainReader.readReply()).code, 220);
    assert.equal((await smtpCommand(downgradedPlain, downgradedPlainReader, "EHLO test.local")).code, 250);
    assert.equal((await smtpCommand(downgradedPlain, downgradedPlainReader, "STARTTLS")).code, 220);
    const downgradedSecure = tls.connect({
      socket: downgradedPlain,
      servername: "localhost",
      rejectUnauthorized: false,
    });
    await new Promise<void>((resolve, reject) => {
      downgradedSecure.once("secureConnect", resolve);
      downgradedSecure.once("error", reject);
    });
    const downgradedReader = createSmtpReader(downgradedSecure);
    assert.equal((await smtpCommand(downgradedSecure, downgradedReader, "EHLO test.local")).code, 250);
    assert.equal((await smtpCommand(
      downgradedSecure,
      downgradedReader,
      `AUTH PLAIN ${auth}`,
    )).code, 535);
    downgradedSecure.destroy();

    await prisma.organizationMember.update({
      where: {
        organizationId_userId: { organizationId, userId: userId! },
      },
      data: { role: "OWNER" },
    });
    await prisma.emailSmtpCredential.update({
      where: { username: credentialUsername },
      data: { expiresAt: new Date(Date.now() - 1_000) },
    });
    const expiredPlain = net.createConnection(smtpAddress.port, "127.0.0.1");
    const expiredPlainReader = createSmtpReader(expiredPlain);
    assert.equal((await expiredPlainReader.readReply()).code, 220);
    assert.equal((await smtpCommand(expiredPlain, expiredPlainReader, "EHLO test.local")).code, 250);
    assert.equal((await smtpCommand(expiredPlain, expiredPlainReader, "STARTTLS")).code, 220);
    const expiredSecure = tls.connect({
      socket: expiredPlain,
      servername: "localhost",
      rejectUnauthorized: false,
    });
    await new Promise<void>((resolve, reject) => {
      expiredSecure.once("secureConnect", resolve);
      expiredSecure.once("error", reject);
    });
    const expiredReader = createSmtpReader(expiredSecure);
    assert.equal((await smtpCommand(expiredSecure, expiredReader, "EHLO test.local")).code, 250);
    assert.equal((await smtpCommand(
      expiredSecure,
      expiredReader,
      `AUTH PLAIN ${auth}`,
    )).code, 535);
    expiredSecure.destroy();
    await prisma.emailSmtpCredential.update({
      where: { username: credentialUsername },
      data: { expiresAt: new Date(Date.now() + 24 * 60 * 60_000) },
    });
    await prisma.emailSmtpCredential.update({
      where: { username: credentialUsername },
      data: { expiresAt: null },
    });
    const noExpiryPlain = net.createConnection(smtpAddress.port, "127.0.0.1");
    const noExpiryPlainReader = createSmtpReader(noExpiryPlain);
    assert.equal((await noExpiryPlainReader.readReply()).code, 220);
    assert.equal((await smtpCommand(noExpiryPlain, noExpiryPlainReader, "EHLO test.local")).code, 250);
    assert.equal((await smtpCommand(noExpiryPlain, noExpiryPlainReader, "STARTTLS")).code, 220);
    const noExpirySecure = tls.connect({
      socket: noExpiryPlain,
      servername: "localhost",
      rejectUnauthorized: false,
    });
    await new Promise<void>((resolve, reject) => {
      noExpirySecure.once("secureConnect", resolve);
      noExpirySecure.once("error", reject);
    });
    const noExpiryReader = createSmtpReader(noExpirySecure);
    assert.equal((await smtpCommand(noExpirySecure, noExpiryReader, "EHLO test.local")).code, 250);
    assert.equal((await smtpCommand(
      noExpirySecure,
      noExpiryReader,
      `AUTH PLAIN ${auth}`,
    )).code, 535);
    noExpirySecure.destroy();

    const listResponse = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${organizationId}/email/messages`,
      headers: { cookie },
    });
    assert.equal(listResponse.statusCode, 200, listResponse.body);
    assert.equal(listResponse.json<{ messages: unknown[] }>().messages.length, 1);
    const overviewResponse = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${organizationId}/email/overview`,
      headers: { cookie },
    });
    assert.equal(overviewResponse.statusCode, 200);
    assert.equal(
      (await app.inject({
        method: "GET",
        url: `/api/v1/organizations/${otherOrganizationId}/email/overview`,
        headers: { cookie },
      })).statusCode,
      404,
    );

    const detailJob = await prisma.persistentJob.findFirstOrThrow({
      where: {
        organizationId,
        jobType: "MAIL_DELIVERY",
        payload: { path: ["emailMessageId"], equals: submitted[0]!.id },
      },
    });
    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    await prisma.$transaction([
      prisma.emailMessage.update({
        where: { id: submitted[0]!.id },
        data: { status: "FAILED", lastErrorCode: "controlled_test_failure" },
      }),
      prisma.persistentJob.update({
        where: { id: detailJob.id },
        data: { status: "FAILED", completedAt: new Date(), lastErrorCode: "controlled_test_failure" },
      }),
    ]);
    const retry = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/email/messages/${submitted[0]!.id}/retry`,
      headers: { cookie, origin: "http://localhost:3000" },
    });
    assert.equal(retry.statusCode, 202, retry.body);
    assert.equal(
      (await prisma.emailMessage.findUniqueOrThrow({
        where: { id: submitted[0]!.id },
        select: { status: true },
      })).status,
      "QUEUED",
    );

    const sameDomainQuota = await prisma.emailDeliveryQuota.findUniqueOrThrow({
      where: {
        organizationId_scopeKey_windowStart: {
          organizationId,
          scopeKey: "domain:example.net",
          windowStart: new Date(Date.UTC(
            new Date().getUTCFullYear(),
            new Date().getUTCMonth(),
            new Date().getUTCDate(),
          )),
        },
      },
    });
    await prisma.emailDeliveryQuota.update({
      where: {
        organizationId_scopeKey_windowStart: {
          organizationId,
          scopeKey: "domain:example.net",
          windowStart: sameDomainQuota.windowStart,
        },
      },
      data: { messageCount: 250 },
    });
    await assert.rejects(
      queueEmailMessage(prisma, config, {
        organizationId,
        senderDomainId: tenantDomain.id,
        createdById: userId,
        idempotencyKey: `m18-quota-domain-${runId}`,
        from: `sender@${tenantDomainName}`,
        recipients: ["another@example.net"],
        subject: "Quota rejection",
        text: "The tenant domain quota blocks this message.",
        html: null,
      }),
      EmailDeliveryQuotaError,
    );
    assert.equal(await prisma.emailMessage.count({ where: { organizationId, createdById: userId } }), 1);

    const domainCreate = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/email/domains`,
      headers: { cookie, origin: "http://localhost:3000" },
      payload: { domain: `new-${runId.slice(0, 8)}.example.test` },
    });
    assert.equal(domainCreate.statusCode, 201, domainCreate.body);
    assert.equal(domainCreate.body.includes("privateKey"), false);
    const createdDomain = domainCreate.json<{
      domain: { id: string };
      dkimRecord: { value: string };
      verificationRecord: { value: string };
    }>();
    assert.match(createdDomain.dkimRecord.value, /^v=DKIM1; k=rsa; p=/);
    assert.match(createdDomain.verificationRecord.value, /^novaedge-domain-verification=/);
    const rotate = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/email/domains/${createdDomain.domain.id}/dkim/rotate`,
      headers: { cookie, origin: "http://localhost:3000" },
    });
    assert.equal(rotate.statusCode, 201, rotate.body);
    assert.equal(rotate.json<{ privateKeyReturned: boolean }>().privateKeyReturned, false);

    const otpRequest = await app.inject({
      method: "POST",
      url: "/api/v1/auth/otp/request",
      payload: { email },
    });
    assert.equal(otpRequest.statusCode, 202, otpRequest.body);
    const otpMail = await latestTemplatePayload(prisma, config, "email_otp", email);
    const code = otpMail.text!.match(/one-time code is (\d{6})/)?.[1];
    assert.ok(code);
    const otpVerify = await app.inject({
      method: "POST",
      url: "/api/v1/auth/otp/verify",
      payload: { email, code },
    });
    assert.equal(otpVerify.statusCode, 200, otpVerify.body);
    cookie = sessionCookie(otpVerify.headers["set-cookie"]);
    const otpReplay = await app.inject({
      method: "POST",
      url: "/api/v1/auth/otp/verify",
      payload: { email, code },
    });
    assert.equal(otpReplay.statusCode, 401);

    const resetRequest = await app.inject({
      method: "POST",
      url: "/api/v1/auth/password-reset/request",
      payload: { email },
    });
    assert.equal(resetRequest.statusCode, 202);
    const resetMail = await latestTemplatePayload(prisma, config, "password_reset", email);
    const resetToken = extractToken(resetMail.text!, "/password-reset?");
    const resetTokenRecord = await prisma.emailToken.findFirst({
      where: { userId, purpose: "PASSWORD_RESET", consumedAt: null },
      select: { id: true },
    });
    assert.ok(resetTokenRecord);
    await prisma.emailToken.update({
      where: { id: resetTokenRecord.id },
      data: { expiresAt: new Date(Date.now() - 1_000) },
    });
    const expiredReset = await app.inject({
      method: "POST",
      url: "/api/v1/auth/password-reset/confirm",
      payload: { token: resetToken, newPassword: "M18-expired-password-456" },
    });
    assert.equal(expiredReset.statusCode, 400);

    const replacementResetIssuedAt = new Date();
    const replacementResetRequest = await app.inject({
      method: "POST",
      url: "/api/v1/auth/password-reset/request",
      payload: { email },
    });
    assert.equal(replacementResetRequest.statusCode, 202);
    const replacementResetMail = await latestTemplatePayload(
      prisma,
      config,
      "password_reset",
      email,
      replacementResetIssuedAt,
    );
    const replacementResetToken = extractToken(replacementResetMail.text!, "/password-reset?");
    const nextPassword = "M18-integration-password-456";
    const reset = await app.inject({
      method: "POST",
      url: "/api/v1/auth/password-reset/confirm",
      payload: { token: replacementResetToken, newPassword: nextPassword },
    });
    assert.equal(reset.statusCode, 200, reset.body);
    assert.equal(reset.json<{ notificationQueued: boolean }>().notificationQueued, true);
    const resetReplay = await app.inject({
      method: "POST",
      url: "/api/v1/auth/password-reset/confirm",
      payload: { token: replacementResetToken, newPassword: password },
    });
    assert.equal(resetReplay.statusCode, 400);
    const relogin = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      payload: { email, password: nextPassword },
    });
    assert.equal(relogin.statusCode, 200, relogin.body);
    cookie = sessionCookie(relogin.headers["set-cookie"]);

    const changeRequest = await app.inject({
      method: "POST",
      url: "/api/v1/auth/email-change/request",
      headers: { cookie, origin: "http://localhost:3000" },
      payload: { newEmail, password: nextPassword },
    });
    assert.equal(changeRequest.statusCode, 202, changeRequest.body);
    const changeMail = await latestTemplatePayload(
      prisma,
      config,
      "email_change_verification",
      newEmail,
    );
    const changeToken = extractToken(changeMail.text!, "/verify-email-change?");
    const changeTokenRecord = await prisma.emailToken.findFirst({
      where: {
        userId,
        purpose: "EMAIL_CHANGE",
        targetEmail: newEmail,
        consumedAt: null,
      },
      select: { id: true },
    });
    assert.ok(changeTokenRecord);
    await prisma.emailToken.update({
      where: { id: changeTokenRecord.id },
      data: { expiresAt: new Date(Date.now() - 1_000) },
    });
    const expiredChange = await app.inject({
      method: "POST",
      url: "/api/v1/auth/email-change/confirm",
      payload: { token: changeToken },
    });
    assert.equal(expiredChange.statusCode, 400);

    const replacementChangeIssuedAt = new Date();
    const replacementChangeRequest = await app.inject({
      method: "POST",
      url: "/api/v1/auth/email-change/request",
      headers: { cookie, origin: "http://localhost:3000" },
      payload: { newEmail, password: nextPassword },
    });
    assert.equal(replacementChangeRequest.statusCode, 202, replacementChangeRequest.body);
    const replacementChangeMail = await latestTemplatePayload(
      prisma,
      config,
      "email_change_verification",
      newEmail,
      replacementChangeIssuedAt,
    );
    const replacementChangeToken = extractToken(
      replacementChangeMail.text!,
      "/verify-email-change?",
    );
    const changeConfirm = await app.inject({
      method: "POST",
      url: "/api/v1/auth/email-change/confirm",
      payload: { token: replacementChangeToken },
    });
    assert.equal(changeConfirm.statusCode, 200, changeConfirm.body);
    const changeReplay = await app.inject({
      method: "POST",
      url: "/api/v1/auth/email-change/confirm",
      payload: { token: replacementChangeToken },
    });
    assert.equal(changeReplay.statusCode, 400);
    assert.ok(changeConfirm.headers["set-cookie"]);
    assert.equal((await prisma.user.findUniqueOrThrow({
      where: { id: userId },
      select: { email: true, emailVerifiedAt: true },
    })).email, newEmail);
    assert.equal(await prisma.refreshToken.count({ where: { userId, revokedAt: null } }), 0);

    const newAddressLogin = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      payload: { email: newEmail, password: nextPassword },
    });
    assert.equal(newAddressLogin.statusCode, 200, newAddressLogin.body);
    assert.equal(await prisma.emailSmtpCredential.count({
      where: { organizationId, revokedAt: null },
    }), 1);
  } finally {
    if (smtp) {
      const smtpToClose = smtp;
      await new Promise<void>((resolve, reject) => {
        smtpToClose.close((error?: Error) => error ? reject(error) : resolve());
      });
    }
    if (certificateDirectory) {
      await rm(certificateDirectory, { recursive: true, force: true });
    }
    await app.close();
    if (prisma) {
      try {
        await verifyTestDatabaseIdentity(prisma, databaseUrl);
        for (const cleanupUserId of [userId, expiredUserId]) {
          if (cleanupUserId) {
            const messages = await prisma.emailMessage.findMany({
              where: { createdById: cleanupUserId },
              select: { id: true },
            });
            if (messages.length > 0) {
              await prisma.emailDeliveryAttempt.deleteMany({
                where: { messageId: { in: messages.map(({ id }) => id) } },
              });
              await prisma.emailMessage.deleteMany({
                where: { id: { in: messages.map(({ id }) => id) } },
              });
            }
            await prisma.persistentJob.deleteMany({
              where: { createdById: cleanupUserId, jobType: "MAIL_DELIVERY" },
            });
            await prisma.user.deleteMany({ where: { id: cleanupUserId } });
          }
        }
        if (organizationCreated) await prisma.organization.deleteMany({ where: { id: organizationId } });
        if (otherOrganizationCreated) await prisma.organization.deleteMany({ where: { id: otherOrganizationId } });
        if (tenantDomainId) await prisma.emailSenderDomain.deleteMany({ where: { id: tenantDomainId } });
        if (systemDomainId) await prisma.emailSenderDomain.deleteMany({ where: { id: systemDomainId } });
      } finally {
        await prisma.$disconnect();
      }
    }
  }
});
