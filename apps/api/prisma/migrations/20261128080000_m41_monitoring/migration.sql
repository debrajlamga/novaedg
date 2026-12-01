-- CreateEnum
CREATE TYPE "DomainMonitorStatus" AS ENUM ('ENABLED', 'PAUSED', 'ERROR');

-- CreateEnum
CREATE TYPE "DomainMonitorAttemptStatus" AS ENUM ('SUCCEEDED', 'FAILED', 'TIMEOUT');

-- CreateTable
CREATE TABLE "DomainMonitoringJob" (
    "id" UUID NOT NULL,
    "domainId" UUID NOT NULL,
    "status" "DomainMonitorStatus" NOT NULL DEFAULT 'ENABLED',
    "intervalMs" INTEGER NOT NULL,
    "nextCheckAt" TIMESTAMP(3) NOT NULL,
    "lastCheckedAt" TIMESTAMPTZ(6),
    "lastSuccessAt" TIMESTAMPTZ(6),
    "lastFailureAt" TIMESTAMPTZ(6),
    "consecutiveFailures" INTEGER NOT NULL DEFAULT 0,
    "failureCount" INTEGER NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "DomainMonitoringJob_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DomainMonitorAttempt" (
    "id" UUID NOT NULL,
    "domainId" UUID NOT NULL,
    "status" "DomainMonitorAttemptStatus" NOT NULL,
    "durationMs" INTEGER NOT NULL,
    "responseStatus" VARCHAR(40) NOT NULL,
    "errorCode" VARCHAR(80),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "DomainMonitorAttempt_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "DomainMonitoringJob_domainId_key" ON "DomainMonitoringJob"("domainId");

-- CreateIndex
CREATE INDEX "DomainMonitoringJob_status_nextCheckAt_idx" ON "DomainMonitoringJob"("status", "nextCheckAt");

-- CreateIndex
CREATE INDEX "DomainMonitorAttempt_domainId_createdAt_idx" ON "DomainMonitorAttempt"("domainId", "createdAt");

-- CreateIndex
CREATE INDEX "DomainMonitorAttempt_status_createdAt_idx" ON "DomainMonitorAttempt"("status", "createdAt");

-- AddForeignKey
ALTER TABLE "DomainMonitoringJob" ADD CONSTRAINT "DomainMonitoringJob_domainId_fkey" FOREIGN KEY ("domainId") REFERENCES "ManagedDomain"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DomainMonitorAttempt" ADD CONSTRAINT "DomainMonitorAttempt_domainId_fkey" FOREIGN KEY ("domainId") REFERENCES "ManagedDomain"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "DomainMonitoringJob"
ADD CONSTRAINT "DomainMonitoringJob_interval_check"
CHECK ("intervalMs" BETWEEN 60000 AND 86400000);

ALTER TABLE "DomainMonitoringJob"
ADD CONSTRAINT "DomainMonitoringJob_failure_count_check"
CHECK (
    "consecutiveFailures" >= 0
    AND "failureCount" >= 0
);

ALTER TABLE "DomainMonitorAttempt"
ADD CONSTRAINT "DomainMonitorAttempt_duration_check"
CHECK ("durationMs" >= 0);

