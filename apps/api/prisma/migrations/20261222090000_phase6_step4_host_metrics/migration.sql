-- Phase 6 Step 4: host resource metrics and infrastructure telemetry.
-- Additive only: one job type, two telemetry tables. No existing tables altered.

ALTER TYPE "PersistentJobType" ADD VALUE IF NOT EXISTS 'HOST_METRICS_COLLECTION';

CREATE TABLE "HostMetricSample" (
    "id" UUID NOT NULL,
    "scope" VARCHAR(16) NOT NULL,
    "subject" VARCHAR(64) NOT NULL,
    "metric" VARCHAR(48) NOT NULL,
    "value" DECIMAL(20,6) NOT NULL,
    "unit" VARCHAR(16) NOT NULL,
    "labelsJson" JSONB,
    "collectedAt" TIMESTAMPTZ(6) NOT NULL,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "HostMetricSample_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "HostCollectionRun" (
    "id" UUID NOT NULL,
    "trigger" VARCHAR(32) NOT NULL,
    "status" VARCHAR(16) NOT NULL,
    "samplesWritten" INTEGER NOT NULL DEFAULT 0,
    "failuresJson" JSONB,
    "startedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "completedAt" TIMESTAMP(3),

    CONSTRAINT "HostCollectionRun_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "HostMetricSample_scope_subject_metric_time_key" ON "HostMetricSample"("scope", "subject", "metric", "collectedAt");
CREATE INDEX "HostMetricSample_scope_subject_metric_time_idx" ON "HostMetricSample"("scope", "subject", "metric", "collectedAt");
CREATE INDEX "HostMetricSample_collectedAt_idx" ON "HostMetricSample"("collectedAt");
CREATE INDEX "HostCollectionRun_startedAt_idx" ON "HostCollectionRun"("startedAt");
