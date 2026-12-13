CREATE TYPE "CdnCacheTierStatus" AS ENUM ('ACTIVE', 'DISABLED', 'DEGRADED');
CREATE TYPE "CdnPurgeScope" AS ENUM ('URL', 'PREFIX', 'HOSTNAME', 'ZONE', 'APPLICATION');
CREATE TYPE "CdnPurgeJobStatus" AS ENUM ('PENDING', 'PROPAGATING', 'PARTIAL', 'COMPLETE', 'FAILED', 'EXPIRED');
CREATE TYPE "CdnImageFormat" AS ENUM ('ORIGINAL', 'WEBP', 'AVIF', 'JPEG', 'PNG');

CREATE TABLE "CdnCacheTier" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "regionId" UUID,
  "name" VARCHAR(100) NOT NULL,
  "status" "CdnCacheTierStatus" NOT NULL DEFAULT 'ACTIVE',
  "priority" INTEGER NOT NULL DEFAULT 100,
  "maximumBytes" BIGINT NOT NULL DEFAULT 536870912,
  "maximumObjectBytes" BIGINT NOT NULL DEFAULT 8388608,
  "fillConcurrency" INTEGER NOT NULL DEFAULT 4,
  "shieldRegionId" UUID,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "CdnCacheTier_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "CdnCacheTier_organizationId_name_key" ON "CdnCacheTier"("organizationId", "name");
CREATE INDEX "CdnCacheTier_organizationId_regionId_status_priority_idx" ON "CdnCacheTier"("organizationId", "regionId", "status", "priority");
ALTER TABLE "CdnCacheTier"
  ADD CONSTRAINT "CdnCacheTier_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "CdnOriginShield" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "regionId" UUID NOT NULL,
  "status" "CdnCacheTierStatus" NOT NULL DEFAULT 'ACTIVE',
  "deduplicateOriginRequests" BOOLEAN NOT NULL DEFAULT true,
  "fillConcurrency" INTEGER NOT NULL DEFAULT 4,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "CdnOriginShield_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "CdnOriginShield_organizationId_proxyApplicationId_regionId_key"
  ON "CdnOriginShield"("organizationId", "proxyApplicationId", "regionId");
CREATE INDEX "CdnOriginShield_organizationId_proxyApplicationId_status_idx"
  ON "CdnOriginShield"("organizationId", "proxyApplicationId", "status");
ALTER TABLE "CdnOriginShield"
  ADD CONSTRAINT "CdnOriginShield_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "CdnPurgeJob" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID,
  "scope" "CdnPurgeScope" NOT NULL,
  "targetHash" CHAR(64) NOT NULL,
  "targetValue" VARCHAR(2048) NOT NULL,
  "regionIds" UUID[] NOT NULL DEFAULT ARRAY[]::UUID[],
  "status" "CdnPurgeJobStatus" NOT NULL DEFAULT 'PENDING',
  "idempotencyKey" VARCHAR(128) NOT NULL,
  "attemptCount" INTEGER NOT NULL DEFAULT 0,
  "expiresAt" TIMESTAMPTZ(6) NOT NULL,
  "completedAt" TIMESTAMPTZ(6),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "CdnPurgeJob_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "CdnPurgeJob_organizationId_idempotencyKey_key"
  ON "CdnPurgeJob"("organizationId", "idempotencyKey");
CREATE INDEX "CdnPurgeJob_organizationId_status_createdAt_idx"
  ON "CdnPurgeJob"("organizationId", "status", "createdAt");
CREATE INDEX "CdnPurgeJob_status_expiresAt_idx" ON "CdnPurgeJob"("status", "expiresAt");
ALTER TABLE "CdnPurgeJob"
  ADD CONSTRAINT "CdnPurgeJob_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "CdnPurgeNodeAck" (
  "id" UUID NOT NULL,
  "purgeJobId" UUID NOT NULL,
  "regionId" UUID NOT NULL,
  "nodeId" UUID NOT NULL,
  "status" "CdnPurgeJobStatus" NOT NULL,
  "entriesRemoved" INTEGER NOT NULL DEFAULT 0,
  "bytesRemoved" BIGINT NOT NULL DEFAULT 0,
  "errorCode" VARCHAR(80),
  "acknowledgedAt" TIMESTAMPTZ(6),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "CdnPurgeNodeAck_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "CdnPurgeNodeAck_purgeJobId_regionId_nodeId_key"
  ON "CdnPurgeNodeAck"("purgeJobId", "regionId", "nodeId");
CREATE INDEX "CdnPurgeNodeAck_purgeJobId_status_idx" ON "CdnPurgeNodeAck"("purgeJobId", "status");
CREATE INDEX "CdnPurgeNodeAck_nodeId_acknowledgedAt_idx" ON "CdnPurgeNodeAck"("nodeId", "acknowledgedAt");
ALTER TABLE "CdnPurgeNodeAck"
  ADD CONSTRAINT "CdnPurgeNodeAck_purgeJobId_fkey"
  FOREIGN KEY ("purgeJobId") REFERENCES "CdnPurgeJob"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "CdnImagePolicy" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID,
  "hostname" VARCHAR(253),
  "enabled" BOOLEAN NOT NULL DEFAULT false,
  "allowedFormats" "CdnImageFormat"[] NOT NULL DEFAULT ARRAY['ORIGINAL','WEBP','AVIF']::"CdnImageFormat"[],
  "defaultQuality" INTEGER NOT NULL DEFAULT 82,
  "maximumWidth" INTEGER NOT NULL DEFAULT 4096,
  "maximumHeight" INTEGER NOT NULL DEFAULT 4096,
  "maximumInputBytes" BIGINT NOT NULL DEFAULT 20971520,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "CdnImagePolicy_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "CdnImagePolicy_organizationId_proxyApplicationId_hostname_key"
  ON "CdnImagePolicy"("organizationId", "proxyApplicationId", "hostname");
CREATE INDEX "CdnImagePolicy_organizationId_enabled_idx" ON "CdnImagePolicy"("organizationId", "enabled");
ALTER TABLE "CdnImagePolicy"
  ADD CONSTRAINT "CdnImagePolicy_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "CdnRegionalCachePolicy" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "regionId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "hostname" VARCHAR(253),
  "pathPrefix" VARCHAR(2048) NOT NULL,
  "defaultTtlSeconds" INTEGER NOT NULL,
  "maximumTtlSeconds" INTEGER NOT NULL,
  "bypass" BOOLEAN NOT NULL DEFAULT false,
  "version" INTEGER NOT NULL DEFAULT 1,
  "enabled" BOOLEAN NOT NULL DEFAULT false,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "CdnRegionalCachePolicy_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "CdnRegionalCachePolicy_scope_key"
  ON "CdnRegionalCachePolicy"("organizationId", "regionId", "proxyApplicationId", "hostname", "pathPrefix", "version");
CREATE INDEX "CdnRegionalCachePolicy_scope_enabled_idx"
  ON "CdnRegionalCachePolicy"("organizationId", "proxyApplicationId", "regionId", "enabled");
ALTER TABLE "CdnRegionalCachePolicy"
  ADD CONSTRAINT "CdnRegionalCachePolicy_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
