-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


DO $$ BEGIN
  ALTER TYPE "DomainVerificationStatus" ADD VALUE 'RUNNING';
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
  ALTER TYPE "DomainVerificationStatus" ADD VALUE 'RETRY_SCHEDULED';
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

-- AlterTable
ALTER TABLE "DomainMonitoringJob"
ADD COLUMN IF NOT EXISTS "leaseUntil" TIMESTAMPTZ(6),
ADD COLUMN IF NOT EXISTS "runningAt" TIMESTAMPTZ(6);

-- AlterTable
ALTER TABLE "DomainVerification"
ADD COLUMN IF NOT EXISTS "attemptNumber" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN IF NOT EXISTS "completedAt" TIMESTAMPTZ(6),
ADD COLUMN IF NOT EXISTS "errorCode" VARCHAR(80),
ADD COLUMN IF NOT EXISTS "leaseUntil" TIMESTAMPTZ(6),
ADD COLUMN IF NOT EXISTS "retryAt" TIMESTAMPTZ(6),
ADD COLUMN IF NOT EXISTS "runningAt" TIMESTAMPTZ(6);

DO $$ BEGIN
  ALTER TABLE "DomainVerification"
  ADD CONSTRAINT "DomainVerification_attempt_number_check"
  CHECK ("attemptNumber" >= 0);
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
  ALTER TABLE "DomainMonitoringJob"
  ADD CONSTRAINT "DomainMonitoringJob_running_lease_check"
  CHECK (
      ("runningAt" IS NULL AND "leaseUntil" IS NULL)
      OR ("runningAt" IS NOT NULL AND "leaseUntil" IS NOT NULL)
  );
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

