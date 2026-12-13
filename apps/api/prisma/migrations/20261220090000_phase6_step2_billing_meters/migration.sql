-- Phase 6 Step 2: automated billing-meter writers and usage reconciliation.
-- Additive only: two job types, two run-history tables, supporting indexes.
-- No existing tables or historical billing records are altered.

ALTER TYPE "PersistentJobType" ADD VALUE IF NOT EXISTS 'BILLING_METER_SYNC';
ALTER TYPE "PersistentJobType" ADD VALUE IF NOT EXISTS 'BILLING_RECONCILIATION';
ALTER TYPE "BillingUsageMeter" ADD VALUE IF NOT EXISTS 'STORAGE_UPLOAD';
ALTER TYPE "BillingUsageMeter" ADD VALUE IF NOT EXISTS 'STORAGE_DOWNLOAD';

CREATE TABLE "BillingMeterSyncRun" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "trigger" VARCHAR(32) NOT NULL,
    "status" VARCHAR(24) NOT NULL,
    "periodsProcessed" INTEGER NOT NULL DEFAULT 0,
    "eventsCreated" INTEGER NOT NULL DEFAULT 0,
    "eventsUpdated" INTEGER NOT NULL DEFAULT 0,
    "eventsUnchanged" INTEGER NOT NULL DEFAULT 0,
    "lagMinutes" INTEGER,
    "errorCode" VARCHAR(80),
    "startedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "completedAt" TIMESTAMPTZ(6),

    CONSTRAINT "BillingMeterSyncRun_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "BillingReconciliationRun" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "trigger" VARCHAR(32) NOT NULL,
    "status" VARCHAR(24) NOT NULL,
    "periodsChecked" INTEGER NOT NULL DEFAULT 0,
    "discrepancies" INTEGER NOT NULL DEFAULT 0,
    "eventsRepaired" INTEGER NOT NULL DEFAULT 0,
    "aggregatesChecked" INTEGER NOT NULL DEFAULT 0,
    "aggregatesRepaired" INTEGER NOT NULL DEFAULT 0,
    "detailsJson" JSONB,
    "errorCode" VARCHAR(80),
    "startedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "completedAt" TIMESTAMPTZ(6),

    CONSTRAINT "BillingReconciliationRun_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "BillingMeterSyncRun_org_started_idx" ON "BillingMeterSyncRun"("organizationId", "startedAt");
CREATE INDEX "BillingReconciliationRun_org_started_idx" ON "BillingReconciliationRun"("organizationId", "startedAt");

CREATE INDEX "BillingUsageEvent_org_meter_occurred_idx" ON "BillingUsageEvent"("organizationId", "meter", "occurredAt");

ALTER TABLE "BillingMeterSyncRun" ADD CONSTRAINT "BillingMeterSyncRun_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "BillingReconciliationRun" ADD CONSTRAINT "BillingReconciliationRun_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
