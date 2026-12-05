CREATE TYPE "DdosMitigationAction" AS ENUM ('LOG', 'THROTTLE', 'BLOCK');
CREATE TYPE "DdosPolicyStatus" AS ENUM ('DISABLED', 'PENDING', 'ACTIVE', 'FAILED');

CREATE TABLE "DdosProtectionPolicy" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "hostname" VARCHAR(253) NOT NULL,
  "enabled" BOOLEAN NOT NULL DEFAULT false,
  "emergencyMode" BOOLEAN NOT NULL DEFAULT false,
  "sensitivity" VARCHAR(16) NOT NULL DEFAULT 'STANDARD',
  "windowMs" INTEGER NOT NULL DEFAULT 10000,
  "requestThreshold" INTEGER NOT NULL DEFAULT 100,
  "expensiveRequestThreshold" INTEGER NOT NULL DEFAULT 20,
  "expensiveEndpointPrefixes" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  "baselineMultiplier" DECIMAL(5,2) NOT NULL DEFAULT 3,
  "mitigationAction" "DdosMitigationAction" NOT NULL DEFAULT 'LOG',
  "mitigationDurationSeconds" INTEGER NOT NULL DEFAULT 60,
  "maxInflightOriginRequests" INTEGER NOT NULL DEFAULT 100,
  "version" INTEGER NOT NULL DEFAULT 1,
  "status" "DdosPolicyStatus" NOT NULL DEFAULT 'DISABLED',
  "desiredHash" CHAR(64),
  "runtimeHash" CHAR(64),
  "runtimeGeneration" INTEGER,
  "failureCode" VARCHAR(80),
  "activatedAt" TIMESTAMPTZ(6),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "DdosProtectionPolicy_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "DdosProtectionPolicy_organizationId_id_key" UNIQUE ("organizationId", "id"),
  CONSTRAINT "DdosProtectionPolicy_scope_hostname_key" UNIQUE ("organizationId", "proxyApplicationId", "hostname"),
  CONSTRAINT "DdosProtectionPolicy_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "DdosProtectionPolicy_application_fkey" FOREIGN KEY ("organizationId", "proxyApplicationId") REFERENCES "ProxyApplication"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "DdosProtectionPolicy_windowMs_check" CHECK ("windowMs" BETWEEN 10000 AND 60000 AND "windowMs" % 10000 = 0),
  CONSTRAINT "DdosProtectionPolicy_requestThreshold_check" CHECK ("requestThreshold" BETWEEN 10 AND 50000),
  CONSTRAINT "DdosProtectionPolicy_expensiveRequestThreshold_check" CHECK ("expensiveRequestThreshold" BETWEEN 10 AND 10000),
  CONSTRAINT "DdosProtectionPolicy_mitigationDurationSeconds_check" CHECK ("mitigationDurationSeconds" BETWEEN 1 AND 300),
  CONSTRAINT "DdosProtectionPolicy_maxInflightOriginRequests_check" CHECK ("maxInflightOriginRequests" BETWEEN 1 AND 10000)
);

CREATE INDEX "DdosProtectionPolicy_organizationId_proxyApplicationId_status_idx"
  ON "DdosProtectionPolicy"("organizationId", "proxyApplicationId", "status");
CREATE INDEX "DdosProtectionPolicy_organizationId_hostname_idx"
  ON "DdosProtectionPolicy"("organizationId", "hostname");

CREATE TABLE "DdosProtectionEvent" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "policyId" UUID NOT NULL,
  "hostname" VARCHAR(253) NOT NULL,
  "category" VARCHAR(40) NOT NULL,
  "originId" UUID,
  "originKey" VARCHAR(40) NOT NULL DEFAULT '',
  "confidence" INTEGER NOT NULL,
  "action" "DdosMitigationAction" NOT NULL,
  "policyVersion" INTEGER NOT NULL,
  "observedRequests" BIGINT NOT NULL DEFAULT 0,
  "baselineRequests" BIGINT NOT NULL DEFAULT 0,
  "correlationId" VARCHAR(100) NOT NULL,
  "windowStart" TIMESTAMPTZ(6) NOT NULL,
  "mitigationExpiresAt" TIMESTAMPTZ(6),
  "firstSeenAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "lastSeenAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "DdosProtectionEvent_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "DdosProtectionEvent_policy_window_category_originKey_key" UNIQUE ("policyId", "windowStart", "category", "originKey"),
  CONSTRAINT "DdosProtectionEvent_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "DdosProtectionEvent_application_fkey" FOREIGN KEY ("organizationId", "proxyApplicationId") REFERENCES "ProxyApplication"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "DdosProtectionEvent_policy_fkey" FOREIGN KEY ("organizationId", "policyId") REFERENCES "DdosProtectionPolicy"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "DdosProtectionEvent_confidence_check" CHECK ("confidence" BETWEEN 0 AND 100)
);

CREATE INDEX "DdosProtectionEvent_organizationId_proxyApplicationId_firstSeenAt_idx"
  ON "DdosProtectionEvent"("organizationId", "proxyApplicationId", "firstSeenAt");
CREATE INDEX "DdosProtectionEvent_organizationId_hostname_firstSeenAt_idx"
  ON "DdosProtectionEvent"("organizationId", "hostname", "firstSeenAt");
CREATE INDEX "DdosProtectionEvent_firstSeenAt_idx"
  ON "DdosProtectionEvent"("firstSeenAt");

CREATE TABLE "DdosMitigation" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "policyId" UUID NOT NULL,
  "hostname" VARCHAR(253) NOT NULL,
  "sourceKey" CHAR(64) NOT NULL,
  "action" "DdosMitigationAction" NOT NULL,
  "expiresAt" TIMESTAMPTZ(6) NOT NULL,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "DdosMitigation_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "DdosMitigation_policy_hostname_source_key" UNIQUE ("policyId", "hostname", "sourceKey"),
  CONSTRAINT "DdosMitigation_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "DdosMitigation_application_fkey" FOREIGN KEY ("organizationId", "proxyApplicationId") REFERENCES "ProxyApplication"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "DdosMitigation_policy_fkey" FOREIGN KEY ("organizationId", "policyId") REFERENCES "DdosProtectionPolicy"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX "DdosMitigation_policyId_expiresAt_idx" ON "DdosMitigation"("policyId", "expiresAt");
CREATE INDEX "DdosMitigation_organizationId_proxyApplicationId_expiresAt_idx"
  ON "DdosMitigation"("organizationId", "proxyApplicationId", "expiresAt");

CREATE TABLE "DdosTrafficBucket" (
  "id" UUID NOT NULL,
  "policyId" UUID NOT NULL,
  "bucketAt" TIMESTAMPTZ(6) NOT NULL,
  "requestCount" BIGINT NOT NULL DEFAULT 0,
  "incomingBytes" BIGINT NOT NULL DEFAULT 0,
  "expensiveRequestCount" BIGINT NOT NULL DEFAULT 0,
  CONSTRAINT "DdosTrafficBucket_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "DdosTrafficBucket_policy_bucket_key" UNIQUE ("policyId", "bucketAt"),
  CONSTRAINT "DdosTrafficBucket_policyId_fkey" FOREIGN KEY ("policyId") REFERENCES "DdosProtectionPolicy"("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX "DdosTrafficBucket_policyId_bucketAt_idx" ON "DdosTrafficBucket"("policyId", "bucketAt");
CREATE INDEX "DdosTrafficBucket_bucketAt_idx" ON "DdosTrafficBucket"("bucketAt");
