-- CreateEnum
CREATE TYPE "SupportTicketCategory" AS ENUM ('TECHNICAL', 'DNS', 'CDN', 'SECURITY', 'BILLING', 'ACCOUNT', 'OTHER');

-- CreateEnum
CREATE TYPE "SupportTicketPriority" AS ENUM ('LOW', 'NORMAL', 'HIGH', 'URGENT');

-- CreateEnum
CREATE TYPE "SupportTicketStatus" AS ENUM ('OPEN', 'IN_PROGRESS', 'WAITING_FOR_CUSTOMER', 'WAITING_FOR_SUPPORT', 'RESOLVED', 'CLOSED');

-- CreateEnum
CREATE TYPE "SupportAgentRole" AS ENUM ('AGENT', 'SENIOR', 'ADMIN');

-- CreateEnum
CREATE TYPE "SupportSlaEventType" AS ENUM ('WARNING', 'BREACH', 'ESCALATION', 'FIRST_RESPONSE', 'RESOLUTION');

-- AlterEnum
ALTER TYPE "PersistentJobType" ADD VALUE 'SUPPORT_SLA_CHECK';

-- CreateTable
CREATE TABLE "SupportAgent" (
    "id" UUID NOT NULL,
    "userId" UUID NOT NULL,
    "role" "SupportAgentRole" NOT NULL DEFAULT 'AGENT',
    "active" BOOLEAN NOT NULL DEFAULT true,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "SupportAgent_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SupportTeam" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "name" VARCHAR(80) NOT NULL,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "SupportTeam_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SupportTicket" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "ticketNumber" VARCHAR(24) NOT NULL,
    "idempotencyKey" VARCHAR(128) NOT NULL,
    "createdById" UUID NOT NULL,
    "assignedToId" UUID,
    "teamId" UUID,
    "category" "SupportTicketCategory" NOT NULL,
    "priority" "SupportTicketPriority" NOT NULL DEFAULT 'NORMAL',
    "status" "SupportTicketStatus" NOT NULL DEFAULT 'OPEN',
    "subject" VARCHAR(180) NOT NULL,
    "firstResponseDueAt" TIMESTAMPTZ(6),
    "resolutionDueAt" TIMESTAMPTZ(6),
    "firstResponseAt" TIMESTAMPTZ(6),
    "resolvedAt" TIMESTAMPTZ(6),
    "closedAt" TIMESTAMPTZ(6),
    "escalatedAt" TIMESTAMPTZ(6),
    "lastMessageAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "SupportTicket_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SupportMessage" (
    "id" UUID NOT NULL,
    "ticketId" UUID NOT NULL,
    "senderId" UUID NOT NULL,
    "isInternal" BOOLEAN NOT NULL DEFAULT false,
    "body" VARCHAR(20000) NOT NULL,
    "idempotencyKey" VARCHAR(128),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SupportMessage_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SupportAttachment" (
    "id" UUID NOT NULL,
    "messageId" UUID NOT NULL,
    "filename" VARCHAR(255) NOT NULL,
    "mediaType" VARCHAR(100) NOT NULL,
    "sizeBytes" INTEGER NOT NULL,
    "encryptedContent" BYTEA NOT NULL,
    "contentIv" BYTEA NOT NULL,
    "contentTag" BYTEA NOT NULL,
    "encryptionKeyVersion" INTEGER NOT NULL,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SupportAttachment_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SupportAssignment" (
    "id" UUID NOT NULL,
    "ticketId" UUID NOT NULL,
    "assignedToId" UUID,
    "assignedById" UUID NOT NULL,
    "teamId" UUID,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SupportAssignment_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SupportSlaPolicy" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "priority" "SupportTicketPriority" NOT NULL,
    "firstResponseMinutes" INTEGER NOT NULL,
    "resolutionMinutes" INTEGER NOT NULL,
    "businessHours" JSONB NOT NULL DEFAULT '{"mode":"24x7"}',
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "SupportSlaPolicy_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SupportSlaEvent" (
    "id" UUID NOT NULL,
    "ticketId" UUID NOT NULL,
    "type" "SupportSlaEventType" NOT NULL,
    "dueAt" TIMESTAMPTZ(6) NOT NULL,
    "recordedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "details" JSONB NOT NULL DEFAULT '{}',

    CONSTRAINT "SupportSlaEvent_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SupportAuditEvent" (
    "id" UUID NOT NULL,
    "ticketId" UUID NOT NULL,
    "actorId" UUID NOT NULL,
    "action" VARCHAR(80) NOT NULL,
    "details" JSONB NOT NULL DEFAULT '{}',
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "SupportAuditEvent_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "_SupportAgentToSupportTeam" (
    "A" UUID NOT NULL,
    "B" UUID NOT NULL,

    CONSTRAINT "_SupportAgentToSupportTeam_AB_pkey" PRIMARY KEY ("A","B")
);

-- CreateIndex
CREATE UNIQUE INDEX "SupportAgent_userId_key" ON "SupportAgent"("userId");

-- CreateIndex
CREATE INDEX "SupportAgent_active_role_idx" ON "SupportAgent"("active", "role");

-- CreateIndex
CREATE INDEX "SupportTeam_organizationId_createdAt_idx" ON "SupportTeam"("organizationId", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "SupportTeam_organizationId_name_key" ON "SupportTeam"("organizationId", "name");

-- CreateIndex
CREATE UNIQUE INDEX "SupportTeam_organizationId_id_key" ON "SupportTeam"("organizationId", "id");

-- CreateIndex
CREATE UNIQUE INDEX "SupportTicket_ticketNumber_key" ON "SupportTicket"("ticketNumber");

-- CreateIndex
CREATE INDEX "SupportTicket_organizationId_status_lastMessageAt_idx" ON "SupportTicket"("organizationId", "status", "lastMessageAt");

-- CreateIndex
CREATE INDEX "SupportTicket_organizationId_priority_createdAt_idx" ON "SupportTicket"("organizationId", "priority", "createdAt");

-- CreateIndex
CREATE INDEX "SupportTicket_assignedToId_status_updatedAt_idx" ON "SupportTicket"("assignedToId", "status", "updatedAt");

-- CreateIndex
CREATE INDEX "SupportTicket_teamId_status_updatedAt_idx" ON "SupportTicket"("teamId", "status", "updatedAt");

-- CreateIndex
CREATE UNIQUE INDEX "SupportTicket_organizationId_id_key" ON "SupportTicket"("organizationId", "id");

-- CreateIndex
CREATE UNIQUE INDEX "SupportTicket_organizationId_idempotencyKey_key" ON "SupportTicket"("organizationId", "idempotencyKey");

-- CreateIndex
CREATE INDEX "SupportMessage_ticketId_isInternal_createdAt_idx" ON "SupportMessage"("ticketId", "isInternal", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "SupportMessage_ticketId_senderId_idempotencyKey_key" ON "SupportMessage"("ticketId", "senderId", "idempotencyKey");

-- CreateIndex
CREATE INDEX "SupportAttachment_messageId_createdAt_idx" ON "SupportAttachment"("messageId", "createdAt");

-- CreateIndex
CREATE INDEX "SupportAssignment_ticketId_createdAt_idx" ON "SupportAssignment"("ticketId", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "SupportSlaPolicy_organizationId_priority_key" ON "SupportSlaPolicy"("organizationId", "priority");

-- CreateIndex
CREATE INDEX "SupportSlaEvent_ticketId_recordedAt_idx" ON "SupportSlaEvent"("ticketId", "recordedAt");

-- CreateIndex
CREATE INDEX "SupportSlaEvent_type_dueAt_idx" ON "SupportSlaEvent"("type", "dueAt");

-- CreateIndex
CREATE UNIQUE INDEX "SupportSlaEvent_ticketId_type_dueAt_key" ON "SupportSlaEvent"("ticketId", "type", "dueAt");

-- CreateIndex
CREATE INDEX "SupportAuditEvent_ticketId_createdAt_idx" ON "SupportAuditEvent"("ticketId", "createdAt");

-- CreateIndex
CREATE INDEX "_SupportAgentToSupportTeam_B_index" ON "_SupportAgentToSupportTeam"("B");

-- AddForeignKey
ALTER TABLE "SupportAgent" ADD CONSTRAINT "SupportAgent_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SupportTeam" ADD CONSTRAINT "SupportTeam_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SupportTicket" ADD CONSTRAINT "SupportTicket_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SupportTicket" ADD CONSTRAINT "SupportTicket_createdById_fkey" FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SupportTicket" ADD CONSTRAINT "SupportTicket_assignedToId_fkey" FOREIGN KEY ("assignedToId") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SupportTicket" ADD CONSTRAINT "SupportTicket_teamId_fkey" FOREIGN KEY ("teamId") REFERENCES "SupportTeam"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SupportMessage" ADD CONSTRAINT "SupportMessage_ticketId_fkey" FOREIGN KEY ("ticketId") REFERENCES "SupportTicket"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SupportMessage" ADD CONSTRAINT "SupportMessage_senderId_fkey" FOREIGN KEY ("senderId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SupportAttachment" ADD CONSTRAINT "SupportAttachment_messageId_fkey" FOREIGN KEY ("messageId") REFERENCES "SupportMessage"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SupportAssignment" ADD CONSTRAINT "SupportAssignment_ticketId_fkey" FOREIGN KEY ("ticketId") REFERENCES "SupportTicket"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SupportAssignment" ADD CONSTRAINT "SupportAssignment_assignedToId_fkey" FOREIGN KEY ("assignedToId") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SupportAssignment" ADD CONSTRAINT "SupportAssignment_assignedById_fkey" FOREIGN KEY ("assignedById") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SupportSlaPolicy" ADD CONSTRAINT "SupportSlaPolicy_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SupportSlaEvent" ADD CONSTRAINT "SupportSlaEvent_ticketId_fkey" FOREIGN KEY ("ticketId") REFERENCES "SupportTicket"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SupportAuditEvent" ADD CONSTRAINT "SupportAuditEvent_ticketId_fkey" FOREIGN KEY ("ticketId") REFERENCES "SupportTicket"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SupportAuditEvent" ADD CONSTRAINT "SupportAuditEvent_actorId_fkey" FOREIGN KEY ("actorId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "_SupportAgentToSupportTeam" ADD CONSTRAINT "_SupportAgentToSupportTeam_A_fkey" FOREIGN KEY ("A") REFERENCES "SupportAgent"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "_SupportAgentToSupportTeam" ADD CONSTRAINT "_SupportAgentToSupportTeam_B_fkey" FOREIGN KEY ("B") REFERENCES "SupportTeam"("id") ON DELETE CASCADE ON UPDATE CASCADE;
