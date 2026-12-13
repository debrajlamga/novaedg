-- Phase 6 Step 6: distributed storage and replication foundation.
-- Additive only: two job types, node registry + durable replication tasks.
-- No existing tables altered; customer replication tasks are enqueued
-- transactionally with object commits when nodes are registered.

ALTER TYPE "PersistentJobType" ADD VALUE IF NOT EXISTS 'STORAGE_REPLICATION';
ALTER TYPE "PersistentJobType" ADD VALUE IF NOT EXISTS 'STORAGE_NODE_HEALTH';

CREATE TABLE "StorageNode" (
    "id" UUID NOT NULL,
    "name" VARCHAR(120) NOT NULL,
    "endpoint" VARCHAR(512) NOT NULL,
    "status" VARCHAR(16) NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "credentialRef" VARCHAR(128),
    "lastSeenAt" TIMESTAMP(3),
    "lastHealthyAt" TIMESTAMP(3),
    "consecutiveFailures" INTEGER NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "StorageNode_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "StorageReplicationTask" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "bucketId" UUID NOT NULL,
    "objectId" UUID NOT NULL,
    "nativeObjectId" CHAR(64) NOT NULL,
    "operation" VARCHAR(16) NOT NULL,
    "generation" INTEGER NOT NULL,
    "fencingToken" INTEGER NOT NULL,
    "bodySha256" CHAR(64) NOT NULL,
    "bodyLength" BIGINT NOT NULL,
    "targetNodeId" UUID NOT NULL,
    "requestId" VARCHAR(64) NOT NULL,
    "status" VARCHAR(16) NOT NULL,
    "attemptCount" INTEGER NOT NULL DEFAULT 0,
    "nextAttemptAt" TIMESTAMP(3),
    "lastErrorCode" VARCHAR(80),
    "acknowledgedAt" TIMESTAMP(3),
    "verifiedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "StorageReplicationTask_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "StorageNode_status_enabled_idx" ON "StorageNode"("status", "enabled");
CREATE UNIQUE INDEX "StorageReplicationTask_target_object_gen_op_key" ON "StorageReplicationTask"("targetNodeId", "nativeObjectId", "generation", "operation");
CREATE UNIQUE INDEX "StorageReplicationTask_requestId_key" ON "StorageReplicationTask"("requestId");
CREATE INDEX "StorageReplicationTask_status_next_idx" ON "StorageReplicationTask"("status", "nextAttemptAt");
CREATE INDEX "StorageReplicationTask_org_created_idx" ON "StorageReplicationTask"("organizationId", "createdAt");
CREATE INDEX "StorageReplicationTask_target_status_idx" ON "StorageReplicationTask"("targetNodeId", "status");

ALTER TABLE "StorageReplicationTask" ADD CONSTRAINT "StorageReplicationTask_targetNodeId_fkey" FOREIGN KEY ("targetNodeId") REFERENCES "StorageNode"("id") ON DELETE CASCADE ON UPDATE CASCADE;
