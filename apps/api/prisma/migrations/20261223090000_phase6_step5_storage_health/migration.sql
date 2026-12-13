-- Phase 6 Step 5: native storage health, integrity and recovery monitoring.
-- Additive only: two job types, three telemetry tables. No existing tables altered.

ALTER TYPE "PersistentJobType" ADD VALUE IF NOT EXISTS 'STORAGE_HEALTH_COLLECTION';
ALTER TYPE "PersistentJobType" ADD VALUE IF NOT EXISTS 'STORAGE_INTEGRITY_SCAN';

CREATE TABLE "StorageHealthSnapshot" (
    "id" UUID NOT NULL,
    "trigger" VARCHAR(32) NOT NULL,
    "available" BOOLEAN NOT NULL,
    "initialized" BOOLEAN NOT NULL,
    "usedBytes" BIGINT NOT NULL DEFAULT 0,
    "maximumBytes" BIGINT NOT NULL DEFAULT 0,
    "utilizationPercent" DECIMAL(20,6),
    "objectCount" BIGINT NOT NULL DEFAULT 0,
    "corruptObjectCount" BIGINT NOT NULL DEFAULT 0,
    "dbObjectCount" BIGINT NOT NULL DEFAULT 0,
    "dbTotalBytes" BIGINT NOT NULL DEFAULT 0,
    "missingObjectCount" BIGINT NOT NULL DEFAULT 0,
    "metadataMismatchCount" BIGINT NOT NULL DEFAULT 0,
    "interruptedMultipartCount" BIGINT NOT NULL DEFAULT 0,
    "staleMultipartCount" BIGINT NOT NULL DEFAULT 0,
    "versionInconsistentCount" BIGINT NOT NULL DEFAULT 0,
    "replicationStatus" VARCHAR(32) NOT NULL,
    "readLatencyMs" DECIMAL(20,6),
    "writeLatencyMs" DECIMAL(20,6),
    "readFailureCount" BIGINT NOT NULL DEFAULT 0,
    "writeFailureCount" BIGINT NOT NULL DEFAULT 0,
    "failuresJson" JSONB,
    "collectedAt" TIMESTAMPTZ(6) NOT NULL,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "StorageHealthSnapshot_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "StorageIntegrityScan" (
    "id" UUID NOT NULL,
    "trigger" VARCHAR(32) NOT NULL,
    "status" VARCHAR(16) NOT NULL,
    "cursorObjectId" UUID,
    "scannedCount" INTEGER NOT NULL DEFAULT 0,
    "verifiedCount" INTEGER NOT NULL DEFAULT 0,
    "corruptCount" INTEGER NOT NULL DEFAULT 0,
    "missingCount" INTEGER NOT NULL DEFAULT 0,
    "metadataMismatchCount" INTEGER NOT NULL DEFAULT 0,
    "errorCount" INTEGER NOT NULL DEFAULT 0,
    "batchSize" INTEGER NOT NULL DEFAULT 100,
    "startedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,
    "completedAt" TIMESTAMP(3),

    CONSTRAINT "StorageIntegrityScan_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "StorageIntegrityFinding" (
    "id" UUID NOT NULL,
    "scanId" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "bucketId" UUID NOT NULL,
    "objectId" UUID NOT NULL,
    "nativeObjectId" CHAR(64) NOT NULL,
    "kind" VARCHAR(32) NOT NULL,
    "detail" VARCHAR(300),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "StorageIntegrityFinding_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "StorageHealthSnapshot_collectedAt_idx" ON "StorageHealthSnapshot"("collectedAt");
CREATE INDEX "StorageIntegrityScan_status_started_idx" ON "StorageIntegrityScan"("status", "startedAt");
CREATE INDEX "StorageIntegrityFinding_scan_kind_idx" ON "StorageIntegrityFinding"("scanId", "kind");
CREATE INDEX "StorageIntegrityFinding_org_created_idx" ON "StorageIntegrityFinding"("organizationId", "createdAt");

ALTER TABLE "StorageIntegrityFinding" ADD CONSTRAINT "StorageIntegrityFinding_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "StorageIntegrityScan"("id") ON DELETE CASCADE ON UPDATE CASCADE;
