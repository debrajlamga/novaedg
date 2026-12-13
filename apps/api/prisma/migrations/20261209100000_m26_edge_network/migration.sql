CREATE TYPE "EdgeRegionStatus" AS ENUM ('ACTIVE', 'DEGRADED', 'OFFLINE', 'MAINTENANCE');
CREATE TYPE "EdgeNodeStatus" AS ENUM ('REGISTERED', 'HEALTHY', 'DEGRADED', 'QUARANTINED', 'DRAINING', 'DECOMMISSIONED');
CREATE TYPE "EdgeConfigSyncStatus" AS ENUM ('PENDING', 'SYNCHRONIZING', 'SYNCHRONIZED', 'STALE', 'FAILED', 'ROLLED_BACK');
CREATE TYPE "EdgePurgeStatus" AS ENUM ('PENDING', 'PROPAGATING', 'ACKNOWLEDGED', 'FAILED', 'EXPIRED');
CREATE TYPE "EdgeRoutingPolicyStatus" AS ENUM ('ACTIVE', 'DISABLED');

CREATE TABLE "EdgeRegion" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "code" VARCHAR(32) NOT NULL,
  "displayName" VARCHAR(100) NOT NULL,
  "locationDescription" VARCHAR(200) NOT NULL,
  "status" "EdgeRegionStatus" NOT NULL DEFAULT 'ACTIVE',
  "priority" INTEGER NOT NULL DEFAULT 100,
  "weight" INTEGER NOT NULL DEFAULT 100,
  "capacityMetadataJson" JSONB,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "EdgeRegion_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "EdgeRegion_organizationId_code_key" ON "EdgeRegion"("organizationId", "code");
CREATE UNIQUE INDEX "EdgeRegion_organizationId_id_key" ON "EdgeRegion"("organizationId", "id");
CREATE INDEX "EdgeRegion_organizationId_status_priority_idx" ON "EdgeRegion"("organizationId", "status", "priority");
ALTER TABLE "EdgeRegion"
  ADD CONSTRAINT "EdgeRegion_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "EdgeNode" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "regionId" UUID NOT NULL,
  "name" VARCHAR(100) NOT NULL,
  "publicKeyFingerprint" CHAR(64),
  "softwareVersion" VARCHAR(64) NOT NULL,
  "compatibilityVersion" INTEGER NOT NULL DEFAULT 1,
  "status" "EdgeNodeStatus" NOT NULL DEFAULT 'REGISTERED',
  "credentialExpiresAt" TIMESTAMPTZ(6) NOT NULL,
  "credentialRevokedAt" TIMESTAMPTZ(6),
  "lastHeartbeatAt" TIMESTAMPTZ(6),
  "lastSyncedAt" TIMESTAMPTZ(6),
  "configurationVersion" INTEGER,
  "configurationHash" CHAR(64),
  "drainRequestedAt" TIMESTAMPTZ(6),
  "decommissionedAt" TIMESTAMPTZ(6),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "EdgeNode_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "EdgeNode_organizationId_name_key" ON "EdgeNode"("organizationId", "name");
CREATE UNIQUE INDEX "EdgeNode_organizationId_id_key" ON "EdgeNode"("organizationId", "id");
CREATE INDEX "EdgeNode_organizationId_regionId_status_idx" ON "EdgeNode"("organizationId", "regionId", "status");
CREATE INDEX "EdgeNode_status_lastHeartbeatAt_idx" ON "EdgeNode"("status", "lastHeartbeatAt");
ALTER TABLE "EdgeNode"
  ADD CONSTRAINT "EdgeNode_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  ADD CONSTRAINT "EdgeNode_region_fkey"
  FOREIGN KEY ("organizationId", "regionId") REFERENCES "EdgeRegion"("organizationId", "id") ON DELETE RESTRICT ON UPDATE CASCADE;

CREATE TABLE "EdgeNodeCredential" (
  "id" UUID NOT NULL,
  "nodeId" UUID NOT NULL,
  "tokenHash" CHAR(64) NOT NULL,
  "expiresAt" TIMESTAMPTZ(6) NOT NULL,
  "revokedAt" TIMESTAMPTZ(6),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "EdgeNodeCredential_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "EdgeNodeCredential_tokenHash_key" ON "EdgeNodeCredential"("tokenHash");
CREATE INDEX "EdgeNodeCredential_nodeId_revokedAt_expiresAt_idx" ON "EdgeNodeCredential"("nodeId", "revokedAt", "expiresAt");
ALTER TABLE "EdgeNodeCredential"
  ADD CONSTRAINT "EdgeNodeCredential_nodeId_fkey"
  FOREIGN KEY ("nodeId") REFERENCES "EdgeNode"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "EdgeNodeHeartbeat" (
  "id" UUID NOT NULL,
  "nodeId" UUID NOT NULL,
  "softwareVersion" VARCHAR(64) NOT NULL,
  "configurationVersion" INTEGER,
  "configurationHash" CHAR(64),
  "requestCount" BIGINT NOT NULL DEFAULT 0,
  "errorCount" BIGINT NOT NULL DEFAULT 0,
  "receivedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "EdgeNodeHeartbeat_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "EdgeNodeHeartbeat_nodeId_receivedAt_idx" ON "EdgeNodeHeartbeat"("nodeId", "receivedAt");
CREATE INDEX "EdgeNodeHeartbeat_receivedAt_idx" ON "EdgeNodeHeartbeat"("receivedAt");
ALTER TABLE "EdgeNodeHeartbeat"
  ADD CONSTRAINT "EdgeNodeHeartbeat_nodeId_fkey"
  FOREIGN KEY ("nodeId") REFERENCES "EdgeNode"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "EdgeNodeConfigSync" (
  "id" UUID NOT NULL,
  "nodeId" UUID NOT NULL,
  "configurationVersion" INTEGER NOT NULL,
  "configurationHash" CHAR(64) NOT NULL,
  "status" "EdgeConfigSyncStatus" NOT NULL DEFAULT 'PENDING',
  "attemptCount" INTEGER NOT NULL DEFAULT 0,
  "lastAttemptAt" TIMESTAMPTZ(6),
  "lastSuccessAt" TIMESTAMPTZ(6),
  "staleAt" TIMESTAMPTZ(6),
  "errorCode" VARCHAR(80),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "EdgeNodeConfigSync_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "EdgeNodeConfigSync_nodeId_configurationVersion_key" ON "EdgeNodeConfigSync"("nodeId", "configurationVersion");
CREATE INDEX "EdgeNodeConfigSync_nodeId_status_updatedAt_idx" ON "EdgeNodeConfigSync"("nodeId", "status", "updatedAt");
ALTER TABLE "EdgeNodeConfigSync"
  ADD CONSTRAINT "EdgeNodeConfigSync_nodeId_fkey"
  FOREIGN KEY ("nodeId") REFERENCES "EdgeNode"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "EdgeRoutingPolicy" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "regionId" UUID NOT NULL,
  "name" VARCHAR(100) NOT NULL,
  "status" "EdgeRoutingPolicyStatus" NOT NULL DEFAULT 'ACTIVE',
  "priority" INTEGER NOT NULL DEFAULT 100,
  "weight" INTEGER NOT NULL DEFAULT 100,
  "failoverRegionId" UUID,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "EdgeRoutingPolicy_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "EdgeRoutingPolicy_organizationId_name_key" ON "EdgeRoutingPolicy"("organizationId", "name");
CREATE INDEX "EdgeRoutingPolicy_organizationId_status_priority_idx" ON "EdgeRoutingPolicy"("organizationId", "status", "priority");
ALTER TABLE "EdgeRoutingPolicy"
  ADD CONSTRAINT "EdgeRoutingPolicy_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  ADD CONSTRAINT "EdgeRoutingPolicy_region_fkey"
  FOREIGN KEY ("organizationId", "regionId") REFERENCES "EdgeRegion"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "EdgePurgeEvent" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "regionId" UUID NOT NULL,
  "eventKey" VARCHAR(128) NOT NULL,
  "scope" VARCHAR(32) NOT NULL,
  "targetHash" CHAR(64) NOT NULL,
  "status" "EdgePurgeStatus" NOT NULL DEFAULT 'PENDING',
  "expiresAt" TIMESTAMPTZ(6) NOT NULL,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "EdgePurgeEvent_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "EdgePurgeEvent_organizationId_eventKey_key" ON "EdgePurgeEvent"("organizationId", "eventKey");
CREATE INDEX "EdgePurgeEvent_regionId_status_expiresAt_idx" ON "EdgePurgeEvent"("regionId", "status", "expiresAt");
ALTER TABLE "EdgePurgeEvent"
  ADD CONSTRAINT "EdgePurgeEvent_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  ADD CONSTRAINT "EdgePurgeEvent_region_fkey"
  FOREIGN KEY ("organizationId", "regionId") REFERENCES "EdgeRegion"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "EdgePurgeAcknowledgement" (
  "id" UUID NOT NULL,
  "purgeId" UUID NOT NULL,
  "nodeId" UUID NOT NULL,
  "entriesRemoved" INTEGER NOT NULL DEFAULT 0,
  "bytesRemoved" BIGINT NOT NULL DEFAULT 0,
  "errorCode" VARCHAR(80),
  "acknowledgedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "EdgePurgeAcknowledgement_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "EdgePurgeAcknowledgement_purgeId_nodeId_key" ON "EdgePurgeAcknowledgement"("purgeId", "nodeId");
CREATE INDEX "EdgePurgeAcknowledgement_nodeId_acknowledgedAt_idx" ON "EdgePurgeAcknowledgement"("nodeId", "acknowledgedAt");
ALTER TABLE "EdgePurgeAcknowledgement"
  ADD CONSTRAINT "EdgePurgeAcknowledgement_purgeId_fkey"
  FOREIGN KEY ("purgeId") REFERENCES "EdgePurgeEvent"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  ADD CONSTRAINT "EdgePurgeAcknowledgement_nodeId_fkey"
  FOREIGN KEY ("nodeId") REFERENCES "EdgeNode"("id") ON DELETE CASCADE ON UPDATE CASCADE;
