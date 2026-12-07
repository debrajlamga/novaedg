-- CreateEnum
CREATE TYPE "EmailTokenPurpose" AS ENUM ('EMAIL_VERIFICATION', 'EMAIL_OTP', 'PASSWORD_RESET', 'EMAIL_CHANGE');

-- CreateEnum
CREATE TYPE "EmailMessageStatus" AS ENUM ('QUEUED', 'PROCESSING', 'ACCEPTED_BY_REMOTE_MX', 'DELIVERED_UNKNOWN', 'DEFERRED', 'BOUNCED', 'FAILED');

-- CreateEnum
CREATE TYPE "EmailDeliveryAttemptStatus" AS ENUM ('PROCESSING', 'ACCEPTED', 'DEFERRED', 'BOUNCED', 'FAILED');

-- AlterEnum
ALTER TYPE "PersistentJobType" ADD VALUE 'MAIL_DELIVERY';

-- AlterTable
ALTER TABLE "User" ADD COLUMN "emailVerifiedAt" TIMESTAMPTZ(6);

-- CreateTable
CREATE TABLE "EmailToken" (
    "id" UUID NOT NULL,
    "userId" UUID NOT NULL,
    "purpose" "EmailTokenPurpose" NOT NULL,
    "tokenHash" VARCHAR(255) NOT NULL,
    "targetEmail" VARCHAR(320),
    "expiresAt" TIMESTAMPTZ(6) NOT NULL,
    "consumedAt" TIMESTAMPTZ(6),
    "failedAttempts" INTEGER NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "EmailToken_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "EmailSenderDomain" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "domain" VARCHAR(253) NOT NULL,
    "verificationTokenHash" CHAR(64) NOT NULL,
    "verifiedAt" TIMESTAMPTZ(6),
    "spfStatus" VARCHAR(32) NOT NULL DEFAULT 'UNKNOWN',
    "dmarcStatus" VARCHAR(32) NOT NULL DEFAULT 'UNKNOWN',
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,
    CONSTRAINT "EmailSenderDomain_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "EmailDkimKey" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "senderDomainId" UUID NOT NULL,
    "selector" VARCHAR(63) NOT NULL,
    "publicKey" TEXT NOT NULL,
    "privateKeyCiphertext" BYTEA NOT NULL,
    "privateKeyIv" BYTEA NOT NULL,
    "privateKeyTag" BYTEA NOT NULL,
    "encryptionKeyVersion" INTEGER NOT NULL,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "activatedAt" TIMESTAMPTZ(6),
    "retiredAt" TIMESTAMPTZ(6),
    CONSTRAINT "EmailDkimKey_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "EmailSmtpCredential" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "createdById" UUID NOT NULL,
    "username" VARCHAR(128) NOT NULL,
    "passwordHash" VARCHAR(255) NOT NULL,
    "expiresAt" TIMESTAMPTZ(6),
    "revokedAt" TIMESTAMPTZ(6),
    "lastUsedAt" TIMESTAMPTZ(6),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "EmailSmtpCredential_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "EmailMessage" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "senderDomainId" UUID NOT NULL,
    "createdById" UUID,
    "idempotencyKey" VARCHAR(128) NOT NULL,
    "messageId" VARCHAR(255) NOT NULL,
    "encryptedPayload" BYTEA NOT NULL,
    "payloadIv" BYTEA NOT NULL,
    "payloadTag" BYTEA NOT NULL,
    "encryptionKeyVersion" INTEGER NOT NULL,
    "status" "EmailMessageStatus" NOT NULL DEFAULT 'QUEUED',
    "remoteAcceptedAt" TIMESTAMPTZ(6),
    "deliveryLeaseToken" UUID,
    "deliveryLeaseOwner" VARCHAR(128),
    "deliveryLeaseUntil" TIMESTAMPTZ(6),
    "lastErrorCode" VARCHAR(80),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,
    CONSTRAINT "EmailMessage_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "EmailDeliveryAttempt" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "messageId" UUID NOT NULL,
    "attemptNumber" INTEGER NOT NULL,
    "status" "EmailDeliveryAttemptStatus" NOT NULL,
    "mxHost" VARCHAR(253),
    "smtpCode" INTEGER,
    "errorCode" VARCHAR(80),
    "durationMs" INTEGER NOT NULL,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "completedAt" TIMESTAMPTZ(6),
    CONSTRAINT "EmailDeliveryAttempt_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "EmailDeliveryQuota" (
    "organizationId" UUID NOT NULL,
    "scopeKey" VARCHAR(300) NOT NULL,
    "windowStart" TIMESTAMPTZ(6) NOT NULL,
    "messageCount" INTEGER NOT NULL DEFAULT 0,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,
    CONSTRAINT "EmailDeliveryQuota_pkey" PRIMARY KEY ("organizationId", "scopeKey", "windowStart")
);

-- CreateIndex
CREATE UNIQUE INDEX "EmailToken_tokenHash_key" ON "EmailToken"("tokenHash");
CREATE INDEX "EmailToken_userId_purpose_expiresAt_idx" ON "EmailToken"("userId", "purpose", "expiresAt");
CREATE INDEX "EmailToken_expiresAt_consumedAt_idx" ON "EmailToken"("expiresAt", "consumedAt");
CREATE INDEX "EmailSenderDomain_organizationId_verifiedAt_idx" ON "EmailSenderDomain"("organizationId", "verifiedAt");
CREATE UNIQUE INDEX "EmailSenderDomain_organizationId_domain_key" ON "EmailSenderDomain"("organizationId", "domain");
CREATE UNIQUE INDEX "EmailSenderDomain_organizationId_id_key" ON "EmailSenderDomain"("organizationId", "id");
CREATE INDEX "EmailDkimKey_organizationId_senderDomainId_retiredAt_idx" ON "EmailDkimKey"("organizationId", "senderDomainId", "retiredAt");
CREATE UNIQUE INDEX "EmailDkimKey_senderDomainId_selector_key" ON "EmailDkimKey"("senderDomainId", "selector");
CREATE UNIQUE INDEX "EmailSmtpCredential_username_key" ON "EmailSmtpCredential"("username");
CREATE INDEX "EmailSmtpCredential_organizationId_revokedAt_expiresAt_idx" ON "EmailSmtpCredential"("organizationId", "revokedAt", "expiresAt");
CREATE UNIQUE INDEX "EmailMessage_messageId_key" ON "EmailMessage"("messageId");
CREATE INDEX "EmailMessage_organizationId_status_createdAt_idx" ON "EmailMessage"("organizationId", "status", "createdAt");
CREATE INDEX "EmailMessage_status_updatedAt_idx" ON "EmailMessage"("status", "updatedAt");
CREATE INDEX "EmailMessage_status_deliveryLeaseUntil_idx" ON "EmailMessage"("status", "deliveryLeaseUntil");
CREATE UNIQUE INDEX "EmailMessage_organizationId_idempotencyKey_key" ON "EmailMessage"("organizationId", "idempotencyKey");
CREATE UNIQUE INDEX "EmailMessage_organizationId_id_key" ON "EmailMessage"("organizationId", "id");
CREATE INDEX "EmailDeliveryAttempt_organizationId_status_createdAt_idx" ON "EmailDeliveryAttempt"("organizationId", "status", "createdAt");
CREATE UNIQUE INDEX "EmailDeliveryAttempt_messageId_attemptNumber_key" ON "EmailDeliveryAttempt"("messageId", "attemptNumber");
CREATE INDEX "EmailDeliveryQuota_windowStart_idx" ON "EmailDeliveryQuota"("windowStart");

-- AddForeignKey
ALTER TABLE "EmailToken" ADD CONSTRAINT "EmailToken_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "EmailSenderDomain" ADD CONSTRAINT "EmailSenderDomain_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "EmailDkimKey" ADD CONSTRAINT "EmailDkimKey_organizationId_senderDomainId_fkey" FOREIGN KEY ("organizationId", "senderDomainId") REFERENCES "EmailSenderDomain"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "EmailSmtpCredential" ADD CONSTRAINT "EmailSmtpCredential_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "EmailSmtpCredential" ADD CONSTRAINT "EmailSmtpCredential_createdById_fkey" FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "EmailMessage" ADD CONSTRAINT "EmailMessage_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "EmailMessage" ADD CONSTRAINT "EmailMessage_organizationId_senderDomainId_fkey" FOREIGN KEY ("organizationId", "senderDomainId") REFERENCES "EmailSenderDomain"("organizationId", "id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "EmailMessage" ADD CONSTRAINT "EmailMessage_createdById_fkey" FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "EmailDeliveryAttempt" ADD CONSTRAINT "EmailDeliveryAttempt_organizationId_messageId_fkey" FOREIGN KEY ("organizationId", "messageId") REFERENCES "EmailMessage"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "EmailDeliveryQuota" ADD CONSTRAINT "EmailDeliveryQuota_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- Provision the reserved ownerless organization for platform transactional mail.
INSERT INTO "Organization" ("id", "name", "slug", "createdAt", "updatedAt")
VALUES (
    '00000000-0000-4000-8000-000000000018',
    'NOVAEDGE System Mail',
    'novaedge-system-mail',
    CURRENT_TIMESTAMP,
    CURRENT_TIMESTAMP
)
ON CONFLICT ("id") DO NOTHING;
