CREATE TYPE "PersistentJobType" AS ENUM (
  'DOMAIN_MONITOR',
  'DOMAIN_VERIFICATION',
  'TLS_RENEWAL_DISPATCH'
);

CREATE TYPE "PersistentJobStatus" AS ENUM (
  'QUEUED',
  'RUNNING',
  'RETRY_SCHEDULED',
  'SUCCEEDED',
  'FAILED',
  'DEAD_LETTER',
  'CANCELLED'
);

CREATE TYPE "PersistentJobAttemptStatus" AS ENUM (
  'RUNNING',
  'SUCCEEDED',
  'RETRY_SCHEDULED',
  'FAILED',
  'DEAD_LETTER',
  'LEASE_EXPIRED',
  'CANCELLED'
);

CREATE TYPE "QueueWorkerStatus" AS ENUM ('RUNNING', 'DRAINING', 'STOPPED');

CREATE TABLE "PersistentJob" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "createdById" UUID,
  "jobType" "PersistentJobType" NOT NULL,
  "schemaVersion" INTEGER NOT NULL DEFAULT 1,
  "payload" JSONB NOT NULL,
  "idempotencyKey" VARCHAR(128) NOT NULL,
  "priority" INTEGER NOT NULL DEFAULT 0,
  "status" "PersistentJobStatus" NOT NULL DEFAULT 'QUEUED',
  "availableAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "attemptCount" INTEGER NOT NULL DEFAULT 0,
  "maxAttempts" INTEGER NOT NULL DEFAULT 5,
  "reprocessCount" INTEGER NOT NULL DEFAULT 0,
  "leaseOwner" VARCHAR(128),
  "leaseToken" UUID,
  "leaseUntil" TIMESTAMPTZ(6),
  "startedAt" TIMESTAMPTZ(6),
  "completedAt" TIMESTAMPTZ(6),
  "cancelRequestedAt" TIMESTAMPTZ(6),
  "result" JSONB,
  "lastErrorCode" VARCHAR(80),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "PersistentJob_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "PersistentJob_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id")
    ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "PersistentJob_createdById_fkey"
    FOREIGN KEY ("createdById") REFERENCES "User"("id")
    ON DELETE SET NULL ON UPDATE CASCADE
);

CREATE TABLE "PersistentJobAttempt" (
  "id" UUID NOT NULL,
  "jobId" UUID NOT NULL,
  "attemptNumber" INTEGER NOT NULL,
  "workerId" VARCHAR(128) NOT NULL,
  "status" "PersistentJobAttemptStatus" NOT NULL DEFAULT 'RUNNING',
  "startedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "completedAt" TIMESTAMPTZ(6),
  "durationMs" INTEGER,
  "errorCode" VARCHAR(80),
  "errorClass" VARCHAR(80),
  "result" JSONB,
  CONSTRAINT "PersistentJobAttempt_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "PersistentJobAttempt_jobId_fkey"
    FOREIGN KEY ("jobId") REFERENCES "PersistentJob"("id")
    ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE TABLE "QueueWorkerHeartbeat" (
  "id" VARCHAR(128) NOT NULL,
  "status" "QueueWorkerStatus" NOT NULL DEFAULT 'RUNNING',
  "concurrency" INTEGER NOT NULL,
  "activeJobs" INTEGER NOT NULL DEFAULT 0,
  "processId" INTEGER NOT NULL,
  "startedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "lastHeartbeatAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "QueueWorkerHeartbeat_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "PersistentJob_idempotency_key"
  ON "PersistentJob"("organizationId", "jobType", "idempotencyKey");
CREATE INDEX "PersistentJob_status_availableAt_priority_idx"
  ON "PersistentJob"("status", "availableAt", "priority");
CREATE INDEX "PersistentJob_organizationId_status_createdAt_idx"
  ON "PersistentJob"("organizationId", "status", "createdAt");
CREATE INDEX "PersistentJob_status_leaseUntil_idx"
  ON "PersistentJob"("status", "leaseUntil");
CREATE INDEX "PersistentJob_completedAt_idx"
  ON "PersistentJob"("completedAt");
CREATE INDEX "PersistentJobAttempt_jobId_startedAt_idx"
  ON "PersistentJobAttempt"("jobId", "startedAt");
CREATE INDEX "PersistentJobAttempt_status_startedAt_idx"
  ON "PersistentJobAttempt"("status", "startedAt");
CREATE INDEX "QueueWorkerHeartbeat_status_lastHeartbeatAt_idx"
  ON "QueueWorkerHeartbeat"("status", "lastHeartbeatAt");
