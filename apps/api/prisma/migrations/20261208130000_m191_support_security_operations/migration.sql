-- Add scanner states and queue work without exposing existing unscanned files.
CREATE TYPE "SupportAttachmentScanStatus" AS ENUM ('PENDING', 'SCANNING', 'CLEAN', 'INFECTED', 'ERROR');
ALTER TYPE "PersistentJobType" ADD VALUE 'SUPPORT_ATTACHMENT_SCAN';

ALTER TABLE "SupportAttachment"
  ADD COLUMN "scanStatus" "SupportAttachmentScanStatus" NOT NULL DEFAULT 'PENDING',
  ADD COLUMN "scannedAt" TIMESTAMPTZ(6),
  ADD COLUMN "scannerResult" VARCHAR(255),
  ADD COLUMN "scanAttempts" INTEGER NOT NULL DEFAULT 0;

CREATE INDEX "SupportAttachment_scanStatus_createdAt_idx"
  ON "SupportAttachment"("scanStatus", "createdAt");

-- Store each ticket's SLA target/calendar snapshot; policy edits do not rewrite it.
ALTER TABLE "SupportTicket"
  ADD COLUMN "slaCalendar" JSONB NOT NULL DEFAULT '{"mode":"24x7"}',
  ADD COLUMN "firstResponseTargetMinutes" INTEGER NOT NULL DEFAULT 240,
  ADD COLUMN "resolutionTargetMinutes" INTEGER NOT NULL DEFAULT 4320,
  ADD COLUMN "slaPausedAt" TIMESTAMPTZ(6);

UPDATE "SupportTicket"
SET
  "firstResponseTargetMinutes" = CASE
    WHEN "firstResponseDueAt" IS NULL THEN "firstResponseTargetMinutes"
    ELSE GREATEST(1, CEIL(EXTRACT(EPOCH FROM ("firstResponseDueAt" - "createdAt")) / 60)::INTEGER)
  END,
  "resolutionTargetMinutes" = CASE
    WHEN "resolutionDueAt" IS NULL THEN "resolutionTargetMinutes"
    ELSE GREATEST(1, CEIL(EXTRACT(EPOCH FROM ("resolutionDueAt" - "createdAt")) / 60)::INTEGER)
  END;

ALTER TYPE "SupportSlaEventType" ADD VALUE 'PAUSED';
ALTER TYPE "SupportSlaEventType" ADD VALUE 'RESUMED';
ALTER TYPE "SupportSlaEventType" ADD VALUE 'DEADLINE_CHANGED';
CREATE TYPE "SupportSlaType" AS ENUM ('FIRST_RESPONSE', 'RESOLUTION');

CREATE TABLE "SupportSlaDeadlineHistory" (
  "id" UUID NOT NULL,
  "ticketId" UUID NOT NULL,
  "slaType" "SupportSlaType" NOT NULL,
  "dueAt" TIMESTAMPTZ(6) NOT NULL,
  "reason" VARCHAR(40) NOT NULL,
  "policySnapshot" JSONB NOT NULL,
  "recordedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "SupportSlaDeadlineHistory_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "SupportSlaDeadlineHistory_ticketId_recordedAt_idx"
  ON "SupportSlaDeadlineHistory"("ticketId", "recordedAt");
ALTER TABLE "SupportSlaDeadlineHistory"
  ADD CONSTRAINT "SupportSlaDeadlineHistory_ticketId_fkey"
  FOREIGN KEY ("ticketId") REFERENCES "SupportTicket"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "SupportStaffInvitation" (
  "id" UUID NOT NULL,
  "email" VARCHAR(320) NOT NULL,
  "role" "SupportAgentRole" NOT NULL,
  "tokenHash" CHAR(64) NOT NULL,
  "createdById" UUID NOT NULL,
  "expiresAt" TIMESTAMPTZ(6) NOT NULL,
  "acceptedAt" TIMESTAMPTZ(6),
  "revokedAt" TIMESTAMPTZ(6),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "SupportStaffInvitation_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "SupportStaffInvitation_tokenHash_key"
  ON "SupportStaffInvitation"("tokenHash");
CREATE INDEX "SupportStaffInvitation_email_createdAt_idx"
  ON "SupportStaffInvitation"("email", "createdAt");
CREATE INDEX "SupportStaffInvitation_expiresAt_acceptedAt_revokedAt_idx"
  ON "SupportStaffInvitation"("expiresAt", "acceptedAt", "revokedAt");
ALTER TABLE "SupportStaffInvitation"
  ADD CONSTRAINT "SupportStaffInvitation_createdById_fkey"
  FOREIGN KEY ("createdById") REFERENCES "User"("id")
  ON DELETE CASCADE ON UPDATE CASCADE;
