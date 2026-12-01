-- CreateEnum
CREATE TYPE "DomainVerificationMethod" AS ENUM ('TXT', 'CNAME', 'HTTP');

-- CreateEnum
CREATE TYPE "DomainVerificationStatus" AS ENUM ('PENDING', 'VERIFIED', 'FAILED', 'EXPIRED');

-- CreateEnum
CREATE TYPE "DomainNameserverKind" AS ENUM ('EXPECTED', 'OBSERVED');

-- CreateTable
CREATE TABLE "ManagedDomain" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "projectId" UUID,
    "dnsZoneId" UUID,
    "domain" VARCHAR(253) NOT NULL,
    "lastCheckedAt" TIMESTAMPTZ(6),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "ManagedDomain_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DomainVerification" (
    "id" UUID NOT NULL,
    "domainId" UUID NOT NULL,
    "method" "DomainVerificationMethod" NOT NULL,
    "status" "DomainVerificationStatus" NOT NULL DEFAULT 'PENDING',
    "tokenHash" CHAR(64) NOT NULL,
    "expiresAt" TIMESTAMPTZ(6) NOT NULL,
    "attemptCount" INTEGER NOT NULL DEFAULT 0,
    "lastCheckedAt" TIMESTAMPTZ(6),
    "verifiedAt" TIMESTAMPTZ(6),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "DomainVerification_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DomainNameserver" (
    "id" UUID NOT NULL,
    "domainId" UUID NOT NULL,
    "hostname" VARCHAR(253) NOT NULL,
    "kind" "DomainNameserverKind" NOT NULL,
    "lastCheckedAt" TIMESTAMPTZ(6),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "DomainNameserver_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DomainSettings" (
    "id" UUID NOT NULL,
    "domainId" UUID NOT NULL,
    "label" VARCHAR(120),
    "notes" VARCHAR(500),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "DomainSettings_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DomainEvent" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "domainId" UUID,
    "domainIdSnapshot" UUID NOT NULL,
    "actorId" UUID,
    "operation" VARCHAR(80) NOT NULL,
    "previousValue" JSONB,
    "newValue" JSONB,
    "requestId" VARCHAR(100) NOT NULL,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "DomainEvent_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "ManagedDomain_domain_key" ON "ManagedDomain"("domain");

-- CreateIndex
CREATE INDEX "ManagedDomain_organizationId_createdAt_idx" ON "ManagedDomain"("organizationId", "createdAt");

-- CreateIndex
CREATE INDEX "ManagedDomain_projectId_idx" ON "ManagedDomain"("projectId");

-- CreateIndex
CREATE INDEX "ManagedDomain_dnsZoneId_idx" ON "ManagedDomain"("dnsZoneId");

-- CreateIndex
CREATE UNIQUE INDEX "ManagedDomain_organizationId_id_key" ON "ManagedDomain"("organizationId", "id");

-- CreateIndex
CREATE INDEX "DomainVerification_domainId_createdAt_idx" ON "DomainVerification"("domainId", "createdAt");

-- CreateIndex
CREATE INDEX "DomainVerification_status_expiresAt_idx" ON "DomainVerification"("status", "expiresAt");

-- CreateIndex
CREATE INDEX "DomainNameserver_domainId_kind_idx" ON "DomainNameserver"("domainId", "kind");

-- CreateIndex
CREATE UNIQUE INDEX "DomainNameserver_domainId_hostname_kind_key" ON "DomainNameserver"("domainId", "hostname", "kind");

-- CreateIndex
CREATE UNIQUE INDEX "DomainSettings_domainId_key" ON "DomainSettings"("domainId");

-- CreateIndex
CREATE INDEX "DomainEvent_organizationId_createdAt_idx" ON "DomainEvent"("organizationId", "createdAt");

-- CreateIndex
CREATE INDEX "DomainEvent_domainId_createdAt_idx" ON "DomainEvent"("domainId", "createdAt");

-- CreateIndex
CREATE INDEX "DomainEvent_domainIdSnapshot_createdAt_idx" ON "DomainEvent"("domainIdSnapshot", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "DnsZone_organizationId_id_key" ON "DnsZone"("organizationId", "id");

-- AddForeignKey
ALTER TABLE "ManagedDomain" ADD CONSTRAINT "ManagedDomain_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ManagedDomain" ADD CONSTRAINT "ManagedDomain_organizationId_projectId_fkey" FOREIGN KEY ("organizationId", "projectId") REFERENCES "Project"("organizationId", "id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ManagedDomain" ADD CONSTRAINT "ManagedDomain_organizationId_dnsZoneId_fkey" FOREIGN KEY ("organizationId", "dnsZoneId") REFERENCES "DnsZone"("organizationId", "id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DomainVerification" ADD CONSTRAINT "DomainVerification_domainId_fkey" FOREIGN KEY ("domainId") REFERENCES "ManagedDomain"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DomainNameserver" ADD CONSTRAINT "DomainNameserver_domainId_fkey" FOREIGN KEY ("domainId") REFERENCES "ManagedDomain"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DomainSettings" ADD CONSTRAINT "DomainSettings_domainId_fkey" FOREIGN KEY ("domainId") REFERENCES "ManagedDomain"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DomainEvent" ADD CONSTRAINT "DomainEvent_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DomainEvent" ADD CONSTRAINT "DomainEvent_domainId_fkey" FOREIGN KEY ("domainId") REFERENCES "ManagedDomain"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DomainEvent" ADD CONSTRAINT "DomainEvent_actorId_fkey" FOREIGN KEY ("actorId") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE "ManagedDomain"
ADD CONSTRAINT "ManagedDomain_domain_format_check"
CHECK (
    "domain" = lower("domain")
    AND "domain" ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'
);

ALTER TABLE "DomainVerification"
ADD CONSTRAINT "DomainVerification_token_hash_check"
CHECK ("tokenHash" ~ '^[a-f0-9]{64}$');

ALTER TABLE "DomainVerification"
ADD CONSTRAINT "DomainVerification_attempt_count_check"
CHECK ("attemptCount" BETWEEN 0 AND 10);

ALTER TABLE "DomainNameserver"
ADD CONSTRAINT "DomainNameserver_hostname_format_check"
CHECK (
    "hostname" = lower("hostname")
    AND "hostname" ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'
);

