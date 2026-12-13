-- Phase 6 Step 1: analytics rollups and telemetry persistence.
-- Additive only: new tables + one enum value. No existing tables altered.

ALTER TYPE "PersistentJobType" ADD VALUE IF NOT EXISTS 'ANALYTICS_ROLLUP';

CREATE TABLE "ProxyTrafficRollup" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "proxyApplicationId" UUID NOT NULL,
    "granularity" VARCHAR(8) NOT NULL,
    "periodStart" TIMESTAMPTZ(6) NOT NULL,
    "hostname" VARCHAR(253) NOT NULL,
    "method" VARCHAR(10) NOT NULL,
    "statusCode" INTEGER NOT NULL,
    "cacheStatus" VARCHAR(8) NOT NULL,
    "requestCount" BIGINT NOT NULL DEFAULT 0,
    "incomingBytes" BIGINT NOT NULL DEFAULT 0,
    "outgoingBytes" BIGINT NOT NULL DEFAULT 0,
    "originLatencyTotalMs" BIGINT NOT NULL DEFAULT 0,
    "originLatencyCount" BIGINT NOT NULL DEFAULT 0,
    "processingLatencyTotalMs" BIGINT NOT NULL DEFAULT 0,
    "processingLatencyCount" BIGINT NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ProxyTrafficRollup_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "DnsQueryMinute" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "zoneName" VARCHAR(253) NOT NULL,
    "bucketAt" TIMESTAMPTZ(6) NOT NULL,
    "queryType" VARCHAR(16) NOT NULL,
    "rcode" VARCHAR(16) NOT NULL,
    "queryCount" BIGINT NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "DnsQueryMinute_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "ApiUsageMinute" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "bucketAt" TIMESTAMPTZ(6) NOT NULL,
    "routeGroup" VARCHAR(128) NOT NULL,
    "method" VARCHAR(10) NOT NULL,
    "statusClass" VARCHAR(8) NOT NULL,
    "requestCount" BIGINT NOT NULL DEFAULT 0,
    "latencyTotalMs" BIGINT NOT NULL DEFAULT 0,
    "latencyCount" BIGINT NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ApiUsageMinute_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "StorageUsageSnapshot" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "bucketId" UUID NOT NULL,
    "capturedAt" TIMESTAMPTZ(6) NOT NULL,
    "objectCount" BIGINT NOT NULL DEFAULT 0,
    "totalBytes" BIGINT NOT NULL DEFAULT 0,
    "versionCount" BIGINT NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "StorageUsageSnapshot_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "StorageTransferMinute" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "bucketId" UUID NOT NULL,
    "bucketAt" TIMESTAMPTZ(6) NOT NULL,
    "operation" VARCHAR(16) NOT NULL,
    "requestCount" BIGINT NOT NULL DEFAULT 0,
    "bytesTotal" BIGINT NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "StorageTransferMinute_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "ProxyTrafficRollup_scope_period_dimensions_key" ON "ProxyTrafficRollup"("organizationId", "proxyApplicationId", "granularity", "periodStart", "hostname", "method", "statusCode", "cacheStatus");
CREATE INDEX "ProxyTrafficRollup_scope_granularity_period_idx" ON "ProxyTrafficRollup"("organizationId", "proxyApplicationId", "granularity", "periodStart");
CREATE INDEX "ProxyTrafficRollup_org_granularity_period_idx" ON "ProxyTrafficRollup"("organizationId", "granularity", "periodStart");

CREATE UNIQUE INDEX "DnsQueryMinute_scope_bucket_dimensions_key" ON "DnsQueryMinute"("organizationId", "zoneName", "bucketAt", "queryType", "rcode");
CREATE INDEX "DnsQueryMinute_org_bucket_idx" ON "DnsQueryMinute"("organizationId", "bucketAt");
CREATE INDEX "DnsQueryMinute_bucket_idx" ON "DnsQueryMinute"("bucketAt");

CREATE UNIQUE INDEX "ApiUsageMinute_scope_bucket_dimensions_key" ON "ApiUsageMinute"("organizationId", "bucketAt", "routeGroup", "method", "statusClass");
CREATE INDEX "ApiUsageMinute_org_bucket_idx" ON "ApiUsageMinute"("organizationId", "bucketAt");

CREATE UNIQUE INDEX "StorageUsageSnapshot_bucket_captured_key" ON "StorageUsageSnapshot"("bucketId", "capturedAt");
CREATE INDEX "StorageUsageSnapshot_org_bucket_captured_idx" ON "StorageUsageSnapshot"("organizationId", "bucketId", "capturedAt");

CREATE UNIQUE INDEX "StorageTransferMinute_scope_bucket_dimensions_key" ON "StorageTransferMinute"("organizationId", "bucketId", "bucketAt", "operation");
CREATE INDEX "StorageTransferMinute_org_bucket_idx" ON "StorageTransferMinute"("organizationId", "bucketAt");

ALTER TABLE "ProxyTrafficRollup" ADD CONSTRAINT "ProxyTrafficRollup_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ProxyTrafficRollup" ADD CONSTRAINT "ProxyTrafficRollup_application_fkey" FOREIGN KEY ("organizationId", "proxyApplicationId") REFERENCES "ProxyApplication"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "DnsQueryMinute" ADD CONSTRAINT "DnsQueryMinute_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "ApiUsageMinute" ADD CONSTRAINT "ApiUsageMinute_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "StorageUsageSnapshot" ADD CONSTRAINT "StorageUsageSnapshot_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "StorageUsageSnapshot" ADD CONSTRAINT "StorageUsageSnapshot_bucket_fkey" FOREIGN KEY ("organizationId", "bucketId") REFERENCES "StorageBucket"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "StorageTransferMinute" ADD CONSTRAINT "StorageTransferMinute_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "StorageTransferMinute" ADD CONSTRAINT "StorageTransferMinute_bucket_fkey" FOREIGN KEY ("organizationId", "bucketId") REFERENCES "StorageBucket"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE;
