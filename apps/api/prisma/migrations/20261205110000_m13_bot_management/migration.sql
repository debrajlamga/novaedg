CREATE TYPE "BotClassification" AS ENUM (
  'VERIFIED_BOT',
  'LIKELY_BOT',
  'SUSPICIOUS_AUTOMATION',
  'HUMAN_LIKE',
  'UNKNOWN'
);

CREATE TYPE "BotAction" AS ENUM ('ALLOW', 'LOG', 'RATE_LIMIT', 'BLOCK');

CREATE TYPE "BotPolicyStatus" AS ENUM ('DISABLED', 'PENDING', 'ACTIVE', 'FAILED');

ALTER TABLE "RateLimitEvent"
  ADD COLUMN "enforcementSource" VARCHAR(24) NOT NULL DEFAULT 'RATE_LIMIT_POLICY',
  ADD CONSTRAINT "RateLimitEvent_enforcementSource_check"
    CHECK ("enforcementSource" IN ('RATE_LIMIT_POLICY', 'BOT_MANAGEMENT'));

CREATE TABLE "BotManagementPolicy" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "hostname" VARCHAR(253),
  "enabled" BOOLEAN NOT NULL DEFAULT false,
  "defaultAction" "BotAction" NOT NULL DEFAULT 'LOG',
  "rules" JSONB NOT NULL DEFAULT '[]'::jsonb,
  "frequencyLimit" INTEGER NOT NULL DEFAULT 120,
  "mitigationSeconds" INTEGER NOT NULL DEFAULT 60,
  "version" INTEGER NOT NULL DEFAULT 1,
  "status" "BotPolicyStatus" NOT NULL DEFAULT 'PENDING',
  "desiredHash" CHAR(64),
  "runtimeHash" CHAR(64),
  "runtimeGeneration" INTEGER,
  "failureCode" VARCHAR(80),
  "activatedAt" TIMESTAMPTZ(6),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "BotManagementPolicy_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "BotManagementPolicy_version_check" CHECK ("version" > 0),
  CONSTRAINT "BotManagementPolicy_frequencyLimit_check" CHECK ("frequencyLimit" BETWEEN 10 AND 10000),
  CONSTRAINT "BotManagementPolicy_mitigationSeconds_check" CHECK ("mitigationSeconds" BETWEEN 1 AND 300),
  CONSTRAINT "BotManagementPolicy_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "BotManagementPolicy_application_fkey"
    FOREIGN KEY ("organizationId", "proxyApplicationId")
    REFERENCES "ProxyApplication"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE UNIQUE INDEX "BotManagementPolicy_organizationId_id_key"
  ON "BotManagementPolicy"("organizationId", "id");
CREATE UNIQUE INDEX "BotManagementPolicy_scope_key"
  ON "BotManagementPolicy"("organizationId", "proxyApplicationId", "hostname");
CREATE INDEX "BotManagementPolicy_scope_status_idx"
  ON "BotManagementPolicy"("organizationId", "proxyApplicationId", "status");
CREATE INDEX "BotManagementPolicy_organizationId_hostname_idx"
  ON "BotManagementPolicy"("organizationId", "hostname");

CREATE TABLE "BotManagementPolicyVersion" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "policyId" UUID NOT NULL,
  "version" INTEGER NOT NULL,
  "snapshot" JSONB NOT NULL,
  "createdById" UUID,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "BotManagementPolicyVersion_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "BotManagementPolicyVersion_version_check" CHECK ("version" > 0),
  CONSTRAINT "BotManagementPolicyVersion_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "BotManagementPolicyVersion_policy_fkey"
    FOREIGN KEY ("organizationId", "policyId")
    REFERENCES "BotManagementPolicy"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "BotManagementPolicyVersion_createdById_fkey"
    FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE
);

CREATE UNIQUE INDEX "BotManagementPolicyVersion_policy_version_key"
  ON "BotManagementPolicyVersion"("policyId", "version");
CREATE INDEX "BotManagementPolicyVersion_scope_created_idx"
  ON "BotManagementPolicyVersion"("organizationId", "policyId", "createdAt");

CREATE TABLE "BotBehaviorBucket" (
  "id" UUID NOT NULL,
  "policyId" UUID NOT NULL,
  "sourceKey" CHAR(64) NOT NULL,
  "bucketAt" TIMESTAMPTZ(6) NOT NULL,
  "expiresAt" TIMESTAMPTZ(6) NOT NULL,
  "requestCount" INTEGER NOT NULL DEFAULT 0,
  "getRequests" INTEGER NOT NULL DEFAULT 0,
  "headRequests" INTEGER NOT NULL DEFAULT 0,
  "postRequests" INTEGER NOT NULL DEFAULT 0,
  "otherMethodRequests" INTEGER NOT NULL DEFAULT 0,
  "navigationRequests" INTEGER NOT NULL DEFAULT 0,
  "apiRequests" INTEGER NOT NULL DEFAULT 0,
  "assetRequests" INTEGER NOT NULL DEFAULT 0,
  "cookieRequests" INTEGER NOT NULL DEFAULT 0,
  "refererRequests" INTEGER NOT NULL DEFAULT 0,
  "clientErrorResponses" INTEGER NOT NULL DEFAULT 0,
  "serverErrorResponses" INTEGER NOT NULL DEFAULT 0,
  "repeatedEndpointRequests" INTEGER NOT NULL DEFAULT 0,
  "lastEndpointKey" CHAR(64),
  "lastRequestAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "BotBehaviorBucket_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "BotBehaviorBucket_policyId_fkey"
    FOREIGN KEY ("policyId") REFERENCES "BotManagementPolicy"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "BotBehaviorBucket_counts_check" CHECK (
    "requestCount" >= 0 AND "getRequests" >= 0 AND "headRequests" >= 0
    AND "postRequests" >= 0 AND "otherMethodRequests" >= 0
    AND "navigationRequests" >= 0 AND "apiRequests" >= 0 AND "assetRequests" >= 0
    AND "cookieRequests" >= 0 AND "refererRequests" >= 0
    AND "clientErrorResponses" >= 0 AND "serverErrorResponses" >= 0
    AND "repeatedEndpointRequests" >= 0
  )
);

CREATE UNIQUE INDEX "BotBehaviorBucket_identity_bucket_key"
  ON "BotBehaviorBucket"("policyId", "sourceKey", "bucketAt");
CREATE INDEX "BotBehaviorBucket_policy_expires_idx"
  ON "BotBehaviorBucket"("policyId", "expiresAt");
CREATE INDEX "BotBehaviorBucket_expiresAt_idx"
  ON "BotBehaviorBucket"("expiresAt");

CREATE TABLE "BotManagementEvent" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "policyId" UUID NOT NULL,
  "hostname" VARCHAR(253) NOT NULL,
  "classification" "BotClassification" NOT NULL,
  "confidenceMax" INTEGER NOT NULL,
  "reasonSignals" JSONB NOT NULL,
  "action" "BotAction" NOT NULL,
  "policyVersion" INTEGER NOT NULL,
  "crawlerKey" VARCHAR(32) NOT NULL DEFAULT '',
  "verifiedCrawler" VARCHAR(32),
  "requestCount" BIGINT NOT NULL DEFAULT 0,
  "bucketAt" TIMESTAMPTZ(6) NOT NULL,
  "lastSeenAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "correlationId" VARCHAR(100) NOT NULL,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "BotManagementEvent_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "BotManagementEvent_confidence_check" CHECK ("confidenceMax" BETWEEN 0 AND 100),
  CONSTRAINT "BotManagementEvent_requestCount_check" CHECK ("requestCount" >= 0),
  CONSTRAINT "BotManagementEvent_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "BotManagementEvent_application_fkey"
    FOREIGN KEY ("organizationId", "proxyApplicationId")
    REFERENCES "ProxyApplication"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "BotManagementEvent_policy_fkey"
    FOREIGN KEY ("organizationId", "policyId")
    REFERENCES "BotManagementPolicy"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE UNIQUE INDEX "BotManagementEvent_bucket_key"
  ON "BotManagementEvent"("policyId", "bucketAt", "classification", "action", "crawlerKey");
CREATE INDEX "BotManagementEvent_application_created_idx"
  ON "BotManagementEvent"("organizationId", "proxyApplicationId", "createdAt");
CREATE INDEX "BotManagementEvent_hostname_created_idx"
  ON "BotManagementEvent"("organizationId", "hostname", "createdAt");
CREATE INDEX "BotManagementEvent_classification_created_idx"
  ON "BotManagementEvent"("organizationId", "classification", "createdAt");
CREATE INDEX "BotManagementEvent_policy_created_idx"
  ON "BotManagementEvent"("policyId", "createdAt");
CREATE INDEX "BotManagementEvent_createdAt_idx"
  ON "BotManagementEvent"("createdAt");

CREATE TABLE "BotMitigation" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "policyId" UUID NOT NULL,
  "hostname" VARCHAR(253) NOT NULL,
  "sourceKey" CHAR(64) NOT NULL,
  "policyVersion" INTEGER NOT NULL,
  "classification" "BotClassification" NOT NULL,
  "action" "BotAction" NOT NULL,
  "expiresAt" TIMESTAMPTZ(6) NOT NULL,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "BotMitigation_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "BotMitigation_policyVersion_check" CHECK ("policyVersion" > 0),
  CONSTRAINT "BotMitigation_action_check" CHECK ("action" IN ('BLOCK', 'RATE_LIMIT')),
  CONSTRAINT "BotMitigation_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "BotMitigation_application_fkey"
    FOREIGN KEY ("organizationId", "proxyApplicationId")
    REFERENCES "ProxyApplication"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "BotMitigation_policy_fkey"
    FOREIGN KEY ("organizationId", "policyId")
    REFERENCES "BotManagementPolicy"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE UNIQUE INDEX "BotMitigation_policy_host_source_key"
  ON "BotMitigation"("policyId", "hostname", "sourceKey");
CREATE INDEX "BotMitigation_policy_expires_idx"
  ON "BotMitigation"("policyId", "expiresAt");
CREATE INDEX "BotMitigation_application_expires_idx"
  ON "BotMitigation"("organizationId", "proxyApplicationId", "expiresAt");
