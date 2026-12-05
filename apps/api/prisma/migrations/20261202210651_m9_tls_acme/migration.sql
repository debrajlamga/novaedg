-- CreateEnum
CREATE TYPE "AcmeChallengeType" AS ENUM ('HTTP_01', 'DNS_01');

-- CreateEnum
CREATE TYPE "AcmeChallengeStatus" AS ENUM ('PENDING', 'VALIDATING', 'VALID', 'INVALID', 'EXPIRED');

-- CreateEnum
CREATE TYPE "TlsCertificateStatus" AS ENUM ('PENDING', 'ISSUING', 'ISSUED', 'ACTIVE', 'REPLACEMENT_PENDING', 'EXPIRED', 'REVOKED', 'FAILED', 'DELETED');

-- CreateEnum
CREATE TYPE "TlsRenewalJobStatus" AS ENUM ('PENDING', 'RUNNING', 'RETRY_SCHEDULED', 'SUCCEEDED', 'FAILED');

-- CreateEnum
CREATE TYPE "TlsActivationStatus" AS ENUM ('PENDING', 'SYNCHRONIZING', 'ACTIVE', 'FAILED', 'ROLLED_BACK');

-- CreateTable
CREATE TABLE "AcmeAccount" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "createdById" UUID,
    "directoryUrl" VARCHAR(2048) NOT NULL,
    "email" VARCHAR(320) NOT NULL,
    "tosAccepted" BOOLEAN NOT NULL DEFAULT false,
    "externalAccountId" VARCHAR(255),
    "accountUrl" VARCHAR(2048),
    "accountKeyEncrypted" BYTEA NOT NULL,
    "accountKeyIv" BYTEA NOT NULL,
    "accountKeyTag" BYTEA NOT NULL,
    "keyVersion" INTEGER NOT NULL DEFAULT 1,
    "status" VARCHAR(32) NOT NULL,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "AcmeAccount_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "TlsCertificate" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "projectId" UUID,
    "proxyApplicationId" UUID,
    "acmeAccountId" UUID,
    "createdById" UUID,
    "primaryHostname" VARCHAR(253) NOT NULL,
    "status" "TlsCertificateStatus" NOT NULL DEFAULT 'PENDING',
    "challengeType" "AcmeChallengeType" NOT NULL DEFAULT 'HTTP_01',
    "certificatePemCiphertext" BYTEA,
    "certificatePemIv" BYTEA,
    "certificatePemTag" BYTEA,
    "privateKeyCiphertext" BYTEA,
    "privateKeyIv" BYTEA,
    "privateKeyTag" BYTEA,
    "certificateChainPem" BYTEA,
    "keyVersion" INTEGER NOT NULL DEFAULT 1,
    "notBefore" TIMESTAMPTZ(6),
    "notAfter" TIMESTAMPTZ(6),
    "serialNumber" VARCHAR(255),
    "fingerprintSha256" CHAR(64),
    "renewalDaysBefore" INTEGER NOT NULL DEFAULT 30,
    "renewAt" TIMESTAMPTZ(6),
    "activeConfigurationVersion" INTEGER,
    "activeRuntimeHash" CHAR(64),
    "activationStatus" "TlsActivationStatus" NOT NULL DEFAULT 'PENDING',
    "revokedAt" TIMESTAMPTZ(6),
    "deletedAt" TIMESTAMPTZ(6),
    "failureCode" VARCHAR(80),
    "failureMessageRedacted" VARCHAR(300),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "TlsCertificate_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "TlsCertificateHostname" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "certificateId" UUID NOT NULL,
    "hostname" VARCHAR(253) NOT NULL,
    "verificationStatus" VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "TlsCertificateHostname_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "TlsCertificateOrder" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "certificateId" UUID NOT NULL,
    "acmeOrderUrl" VARCHAR(2048) NOT NULL,
    "status" VARCHAR(32) NOT NULL,
    "expiresAt" TIMESTAMPTZ(6),
    "attemptCount" INTEGER NOT NULL DEFAULT 0,
    "runningAt" TIMESTAMPTZ(6),
    "leaseUntil" TIMESTAMPTZ(6),
    "retryAt" TIMESTAMPTZ(6),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "TlsCertificateOrder_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "TlsCertificateChallenge" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "certificateId" UUID NOT NULL,
    "orderId" UUID NOT NULL,
    "hostname" VARCHAR(253) NOT NULL,
    "challengeType" "AcmeChallengeType" NOT NULL,
    "status" "AcmeChallengeStatus" NOT NULL DEFAULT 'PENDING',
    "acmeUrl" VARCHAR(2048) NOT NULL,
    "tokenHash" CHAR(64) NOT NULL,
    "keyAuthorizationHash" CHAR(64) NOT NULL,
    "dnsRecordName" VARCHAR(253),
    "dnsRecordValueHash" CHAR(64),
    "httpPath" VARCHAR(512),
    "httpContentHash" CHAR(64),
    "validatedAt" TIMESTAMPTZ(6),
    "expiresAt" TIMESTAMPTZ(6),
    "errorCode" VARCHAR(80),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "TlsCertificateChallenge_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "TlsCertificateHistory" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "certificateId" UUID NOT NULL,
    "createdById" UUID,
    "action" VARCHAR(64) NOT NULL,
    "status" VARCHAR(32) NOT NULL,
    "requestId" VARCHAR(100) NOT NULL,
    "fingerprintSha256" CHAR(64),
    "errorCode" VARCHAR(80),
    "metadata" JSONB,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "TlsCertificateHistory_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "TlsRenewalJob" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "certificateId" UUID NOT NULL,
    "createdById" UUID,
    "status" "TlsRenewalJobStatus" NOT NULL DEFAULT 'PENDING',
    "retryCount" INTEGER NOT NULL DEFAULT 0,
    "attemptCount" INTEGER NOT NULL DEFAULT 0,
    "runningAt" TIMESTAMPTZ(6),
    "leaseUntil" TIMESTAMPTZ(6),
    "nextAttemptAt" TIMESTAMPTZ(6),
    "lastErrorCode" VARCHAR(80),
    "lastErrorRedacted" VARCHAR(300),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "TlsRenewalJob_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "AcmeAccount_organizationId_status_idx" ON "AcmeAccount"("organizationId", "status");

-- CreateIndex
CREATE UNIQUE INDEX "AcmeAccount_organizationId_id_key" ON "AcmeAccount"("organizationId", "id");

-- CreateIndex
CREATE UNIQUE INDEX "AcmeAccount_organizationId_directoryUrl_email_key" ON "AcmeAccount"("organizationId", "directoryUrl", "email");

-- CreateIndex
CREATE INDEX "TlsCertificate_organizationId_status_notAfter_idx" ON "TlsCertificate"("organizationId", "status", "notAfter");

-- CreateIndex
CREATE INDEX "TlsCertificate_organizationId_proxyApplicationId_status_idx" ON "TlsCertificate"("organizationId", "proxyApplicationId", "status");

-- CreateIndex
CREATE INDEX "TlsCertificate_status_renewAt_idx" ON "TlsCertificate"("status", "renewAt");

-- CreateIndex
CREATE UNIQUE INDEX "TlsCertificate_organizationId_id_key" ON "TlsCertificate"("organizationId", "id");

-- CreateIndex
CREATE INDEX "TlsCertificateHostname_organizationId_hostname_idx" ON "TlsCertificateHostname"("organizationId", "hostname");

-- CreateIndex
CREATE UNIQUE INDEX "TlsCertificateHostname_certificateId_hostname_key" ON "TlsCertificateHostname"("certificateId", "hostname");

-- CreateIndex
CREATE INDEX "TlsCertificateOrder_organizationId_certificateId_status_idx" ON "TlsCertificateOrder"("organizationId", "certificateId", "status");

-- CreateIndex
CREATE INDEX "TlsCertificateOrder_status_retryAt_leaseUntil_idx" ON "TlsCertificateOrder"("status", "retryAt", "leaseUntil");

-- CreateIndex
CREATE UNIQUE INDEX "TlsCertificateOrder_organizationId_id_key" ON "TlsCertificateOrder"("organizationId", "id");

-- CreateIndex
CREATE INDEX "TlsCertificateChallenge_organizationId_certificateId_status_idx" ON "TlsCertificateChallenge"("organizationId", "certificateId", "status");

-- CreateIndex
CREATE UNIQUE INDEX "TlsCertificateChallenge_organizationId_acmeUrl_key" ON "TlsCertificateChallenge"("organizationId", "acmeUrl");

-- CreateIndex
CREATE INDEX "TlsCertificateHistory_organizationId_certificateId_createdA_idx" ON "TlsCertificateHistory"("organizationId", "certificateId", "createdAt");

-- CreateIndex
CREATE INDEX "TlsCertificateHistory_organizationId_createdAt_idx" ON "TlsCertificateHistory"("organizationId", "createdAt");

-- CreateIndex
CREATE INDEX "TlsRenewalJob_status_nextAttemptAt_leaseUntil_idx" ON "TlsRenewalJob"("status", "nextAttemptAt", "leaseUntil");

-- CreateIndex
CREATE INDEX "TlsRenewalJob_organizationId_certificateId_createdAt_idx" ON "TlsRenewalJob"("organizationId", "certificateId", "createdAt");

-- AddForeignKey
ALTER TABLE "AcmeAccount" ADD CONSTRAINT "AcmeAccount_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AcmeAccount" ADD CONSTRAINT "AcmeAccount_createdById_fkey" FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TlsCertificate" ADD CONSTRAINT "TlsCertificate_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TlsCertificate" ADD CONSTRAINT "TlsCertificate_organizationId_projectId_fkey" FOREIGN KEY ("organizationId", "projectId") REFERENCES "Project"("organizationId", "id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TlsCertificate" ADD CONSTRAINT "TlsCertificate_organizationId_proxyApplicationId_fkey" FOREIGN KEY ("organizationId", "proxyApplicationId") REFERENCES "ProxyApplication"("organizationId", "id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TlsCertificate" ADD CONSTRAINT "TlsCertificate_organizationId_acmeAccountId_fkey" FOREIGN KEY ("organizationId", "acmeAccountId") REFERENCES "AcmeAccount"("organizationId", "id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TlsCertificate" ADD CONSTRAINT "TlsCertificate_createdById_fkey" FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TlsCertificateHostname" ADD CONSTRAINT "TlsCertificateHostname_organizationId_certificateId_fkey" FOREIGN KEY ("organizationId", "certificateId") REFERENCES "TlsCertificate"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TlsCertificateOrder" ADD CONSTRAINT "TlsCertificateOrder_organizationId_certificateId_fkey" FOREIGN KEY ("organizationId", "certificateId") REFERENCES "TlsCertificate"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TlsCertificateChallenge" ADD CONSTRAINT "TlsCertificateChallenge_organizationId_certificateId_fkey" FOREIGN KEY ("organizationId", "certificateId") REFERENCES "TlsCertificate"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TlsCertificateChallenge" ADD CONSTRAINT "TlsCertificateChallenge_organizationId_orderId_fkey" FOREIGN KEY ("organizationId", "orderId") REFERENCES "TlsCertificateOrder"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TlsCertificateHistory" ADD CONSTRAINT "TlsCertificateHistory_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TlsCertificateHistory" ADD CONSTRAINT "TlsCertificateHistory_organizationId_certificateId_fkey" FOREIGN KEY ("organizationId", "certificateId") REFERENCES "TlsCertificate"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TlsCertificateHistory" ADD CONSTRAINT "TlsCertificateHistory_createdById_fkey" FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TlsRenewalJob" ADD CONSTRAINT "TlsRenewalJob_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TlsRenewalJob" ADD CONSTRAINT "TlsRenewalJob_organizationId_certificateId_fkey" FOREIGN KEY ("organizationId", "certificateId") REFERENCES "TlsCertificate"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TlsRenewalJob" ADD CONSTRAINT "TlsRenewalJob_createdById_fkey" FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- RenameIndex
ALTER INDEX "ProxyCachePurgeRequest_organizationId_proxyApplicationId_create" RENAME TO "ProxyCachePurgeRequest_organizationId_proxyApplicationId_cr_idx";
