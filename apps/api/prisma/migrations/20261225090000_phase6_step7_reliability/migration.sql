-- Phase 6 Step 7: distributed storage reliability, failover & recovery.
-- Additive only: two job types, node capacity columns, health-event
-- history, and durable recovery/rebalance tasks. No existing tables
-- altered destructively; no data rewritten.

ALTER TYPE "PersistentJobType" ADD VALUE IF NOT EXISTS 'STORAGE_RECOVERY';
ALTER TYPE "PersistentJobType" ADD VALUE IF NOT EXISTS 'STORAGE_REBALANCE';

ALTER TABLE "StorageNode" ADD COLUMN "capacityBytes" BIGINT;
ALTER TABLE "StorageNode" ADD COLUMN "usedBytes" BIGINT;
ALTER TABLE "StorageNode" ADD COLUMN "objectCount" BIGINT;
ALTER TABLE "StorageNode" ADD COLUMN "capacityObservedAt" TIMESTAMP(3);

CREATE TABLE "StorageNodeHealthEvent" (
    "id" UUID NOT NULL,
    "nodeId" UUID NOT NULL,
    "previousStatus" VARCHAR(16) NOT NULL,
    "newStatus" VARCHAR(16) NOT NULL,
    "consecutiveFailures" INTEGER NOT NULL,
    "probeStatus" VARCHAR(64) NOT NULL,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "StorageNodeHealthEvent_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "StorageRecoveryTask" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "bucketId" UUID NOT NULL,
    "objectId" UUID NOT NULL,
    "nativeObjectId" CHAR(64) NOT NULL,
    "generation" INTEGER NOT NULL,
    "fencingToken" INTEGER NOT NULL,
    "bodySha256" CHAR(64) NOT NULL,
    "bodyLength" BIGINT NOT NULL,
    "targetNodeId" UUID NOT NULL,
    "kind" VARCHAR(16) NOT NULL,
    "reason" VARCHAR(32) NOT NULL,
    "requestId" VARCHAR(64) NOT NULL,
    "status" VARCHAR(16) NOT NULL,
    "attemptCount" INTEGER NOT NULL DEFAULT 0,
    "nextAttemptAt" TIMESTAMP(3),
    "lastErrorCode" VARCHAR(80),
    "verifiedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "StorageRecoveryTask_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "StorageNodeHealthEvent_node_created_idx" ON "StorageNodeHealthEvent"("nodeId", "createdAt");
CREATE UNIQUE INDEX "StorageRecoveryTask_target_object_gen_kind_key" ON "StorageRecoveryTask"("targetNodeId", "nativeObjectId", "generation", "kind");
CREATE UNIQUE INDEX "StorageRecoveryTask_requestId_key" ON "StorageRecoveryTask"("requestId");
CREATE INDEX "StorageRecoveryTask_status_next_idx" ON "StorageRecoveryTask"("status", "nextAttemptAt");
CREATE INDEX "StorageRecoveryTask_org_created_idx" ON "StorageRecoveryTask"("organizationId", "createdAt");

ALTER TABLE "StorageNodeHealthEvent" ADD CONSTRAINT "StorageNodeHealthEvent_nodeId_fkey" FOREIGN KEY ("nodeId") REFERENCES "StorageNode"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "StorageRecoveryTask" ADD CONSTRAINT "StorageRecoveryTask_targetNodeId_fkey" FOREIGN KEY ("targetNodeId") REFERENCES "StorageNode"("id") ON DELETE CASCADE ON UPDATE CASCADE;
