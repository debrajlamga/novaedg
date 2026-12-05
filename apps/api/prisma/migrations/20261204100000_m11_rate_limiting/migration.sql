CREATE TYPE "RateLimitAlgorithm" AS ENUM ('SLIDING_WINDOW', 'TOKEN_BUCKET');
CREATE TYPE "RateLimitScope" AS ENUM ('SOURCE_IP', 'USER', 'API_KEY', 'ORGANIZATION', 'APPLICATION', 'HOSTNAME', 'ENDPOINT');
CREATE TYPE "RateLimitAction" AS ENUM ('BLOCK', 'LOG');
CREATE TYPE "RateLimitPolicyStatus" AS ENUM ('DISABLED', 'PENDING', 'ACTIVE', 'FAILED');

CREATE TABLE "RateLimitPolicy" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID,
  "hostname" VARCHAR(253),
  "endpointPattern" VARCHAR(512),
  "methods" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  "scopeTypes" "RateLimitScope"[] NOT NULL,
  "algorithm" "RateLimitAlgorithm" NOT NULL,
  "action" "RateLimitAction" NOT NULL,
  "enabled" BOOLEAN NOT NULL DEFAULT TRUE,
  "priority" INTEGER NOT NULL DEFAULT 100,
  "version" INTEGER NOT NULL DEFAULT 1,
  "requestLimit" INTEGER,
  "windowMs" INTEGER,
  "bucketCapacity" INTEGER,
  "refillPerSecond" DECIMAL(12,4),
  "activationStatus" "RateLimitPolicyStatus" NOT NULL DEFAULT 'PENDING',
  "activeVersion" INTEGER,
  "activationError" VARCHAR(300),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "RateLimitPolicy_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "RateLimitPolicy_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "RateLimitPolicy_proxyApplicationId_fkey" FOREIGN KEY ("proxyApplicationId") REFERENCES "ProxyApplication"("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE UNIQUE INDEX "RateLimitPolicy_organizationId_id_key" ON "RateLimitPolicy"("organizationId", "id");
CREATE INDEX "RateLimitPolicy_organizationId_enabled_priority_idx" ON "RateLimitPolicy"("organizationId", "enabled", "priority");
CREATE INDEX "RateLimitPolicy_proxyApplicationId_hostname_enabled_priority_idx" ON "RateLimitPolicy"("proxyApplicationId", "hostname", "enabled", "priority");

CREATE TABLE "RateLimitEvent" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "policyId" UUID NOT NULL,
  "policyVersion" INTEGER NOT NULL,
  "proxyApplicationId" UUID,
  "hostname" VARCHAR(253),
  "scopeType" "RateLimitScope" NOT NULL,
  "action" "RateLimitAction" NOT NULL,
  "exceeded" BOOLEAN NOT NULL,
  "endpoint" VARCHAR(512) NOT NULL,
  "method" VARCHAR(16) NOT NULL,
  "correlationId" VARCHAR(100) NOT NULL,
  "limitValue" INTEGER NOT NULL,
  "remaining" INTEGER NOT NULL,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "RateLimitEvent_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "RateLimitEvent_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "RateLimitEvent_policyId_fkey" FOREIGN KEY ("policyId") REFERENCES "RateLimitPolicy"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "RateLimitEvent_proxyApplicationId_fkey" FOREIGN KEY ("proxyApplicationId") REFERENCES "ProxyApplication"("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX "RateLimitEvent_organizationId_createdAt_idx" ON "RateLimitEvent"("organizationId", "createdAt");
CREATE INDEX "RateLimitEvent_organizationId_policyId_createdAt_idx" ON "RateLimitEvent"("organizationId", "policyId", "createdAt");
CREATE INDEX "RateLimitEvent_organizationId_action_createdAt_idx" ON "RateLimitEvent"("organizationId", "action", "createdAt");
CREATE INDEX "RateLimitEvent_proxyApplicationId_hostname_createdAt_idx" ON "RateLimitEvent"("proxyApplicationId", "hostname", "createdAt");
CREATE INDEX "RateLimitEvent_createdAt_idx" ON "RateLimitEvent"("createdAt");

CREATE TABLE "RateLimitHit" (
  "id" BIGSERIAL NOT NULL,
  "key" CHAR(64) NOT NULL,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "RateLimitHit_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "RateLimitHit_key_createdAt_idx" ON "RateLimitHit"("key", "createdAt");
CREATE INDEX "RateLimitHit_createdAt_idx" ON "RateLimitHit"("createdAt");

CREATE TABLE "RateLimitIdentityKey" (
  "key" CHAR(64) NOT NULL,
  "policyId" UUID NOT NULL,
  "expiresAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "RateLimitIdentityKey_pkey" PRIMARY KEY ("key"),
  CONSTRAINT "RateLimitIdentityKey_policyId_fkey" FOREIGN KEY ("policyId") REFERENCES "RateLimitPolicy"("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX "RateLimitIdentityKey_policyId_expiresAt_idx" ON "RateLimitIdentityKey"("policyId", "expiresAt");
CREATE INDEX "RateLimitIdentityKey_expiresAt_idx" ON "RateLimitIdentityKey"("expiresAt");

CREATE TABLE "RateLimitTokenBucket" (
  "key" CHAR(64) NOT NULL,
  "tokens" DECIMAL(20,8) NOT NULL,
  "allowed" BOOLEAN NOT NULL DEFAULT TRUE,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  "expiresAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "RateLimitTokenBucket_pkey" PRIMARY KEY ("key")
);
CREATE INDEX "RateLimitTokenBucket_expiresAt_idx" ON "RateLimitTokenBucket"("expiresAt");
