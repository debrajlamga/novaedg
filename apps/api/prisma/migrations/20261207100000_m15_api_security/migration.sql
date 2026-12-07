CREATE TYPE "ApiSecurityPolicyStatus" AS ENUM ('DISABLED', 'PENDING', 'ACTIVE', 'FAILED');
CREATE TYPE "ApiSecurityMode" AS ENUM ('MONITOR', 'ENFORCE');
CREATE TYPE "ApiSchemaStatus" AS ENUM ('PENDING', 'ACTIVE', 'FAILED', 'ROLLED_BACK');

CREATE TABLE "ApiDiscoveredEndpoint" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "hostname" VARCHAR(253) NOT NULL,
  "method" VARCHAR(10) NOT NULL,
  "routePattern" VARCHAR(2048) NOT NULL,
  "requestTypes" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  "responseTypes" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  "statusCodes" JSONB NOT NULL DEFAULT '{}'::JSONB,
  "requestCount" BIGINT NOT NULL DEFAULT 0,
  "responseCount" BIGINT NOT NULL DEFAULT 0,
  "firstSeenAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "lastSeenAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "firstStatusCode" INTEGER,
  "lastStatusCode" INTEGER,
  "verifiedSchema" BOOLEAN NOT NULL DEFAULT false,
  CONSTRAINT "ApiDiscoveredEndpoint_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "ApiSchema" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "hostname" VARCHAR(253) NOT NULL,
  "name" VARCHAR(120) NOT NULL,
  "sourceFormat" VARCHAR(16) NOT NULL,
  "specification" JSONB NOT NULL,
  "specificationHash" CHAR(64) NOT NULL,
  "version" INTEGER NOT NULL DEFAULT 1,
  "status" "ApiSchemaStatus" NOT NULL DEFAULT 'PENDING',
  "mode" "ApiSecurityMode" NOT NULL DEFAULT 'MONITOR',
  "enabled" BOOLEAN NOT NULL DEFAULT false,
  "desiredHash" CHAR(64),
  "runtimeHash" CHAR(64),
  "runtimeGeneration" INTEGER,
  "failureCode" VARCHAR(80),
  "activatedAt" TIMESTAMPTZ(6),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "ApiSchema_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "ApiSchemaVersion" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "schemaId" UUID NOT NULL,
  "version" INTEGER NOT NULL,
  "specification" JSONB NOT NULL,
  "specificationHash" CHAR(64) NOT NULL,
  "mode" "ApiSecurityMode" NOT NULL,
  "enabled" BOOLEAN NOT NULL,
  "createdById" UUID,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "ApiSchemaVersion_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "ApiSecurityPolicy" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "hostname" VARCHAR(253) NOT NULL,
  "enabled" BOOLEAN NOT NULL DEFAULT false,
  "mode" "ApiSecurityMode" NOT NULL DEFAULT 'MONITOR',
  "maxRequestBodyBytes" INTEGER NOT NULL DEFAULT 65536,
  "invalidRequestThreshold" INTEGER NOT NULL DEFAULT 20,
  "invalidRequestWindowMs" INTEGER NOT NULL DEFAULT 60000,
  "endpointRequestThreshold" INTEGER NOT NULL DEFAULT 300,
  "endpointWindowMs" INTEGER NOT NULL DEFAULT 60000,
  "authFailureThreshold" INTEGER NOT NULL DEFAULT 10,
  "authFailureWindowMs" INTEGER NOT NULL DEFAULT 60000,
  "expensivePathPrefixes" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  "version" INTEGER NOT NULL DEFAULT 1,
  "status" "ApiSecurityPolicyStatus" NOT NULL DEFAULT 'PENDING',
  "desiredHash" CHAR(64),
  "runtimeHash" CHAR(64),
  "runtimeGeneration" INTEGER,
  "failureCode" VARCHAR(80),
  "activatedAt" TIMESTAMPTZ(6),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "ApiSecurityPolicy_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "ApiSecurityPolicyVersion" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "policyId" UUID NOT NULL,
  "version" INTEGER NOT NULL,
  "snapshot" JSONB NOT NULL,
  "createdById" UUID,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "ApiSecurityPolicyVersion_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "ApiAbuseEvent" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "policyId" UUID NOT NULL,
  "hostname" VARCHAR(253) NOT NULL,
  "endpointPattern" VARCHAR(2048) NOT NULL,
  "category" VARCHAR(40) NOT NULL,
  "action" "ApiSecurityMode" NOT NULL,
  "method" VARCHAR(10) NOT NULL,
  "sourceIdentityHash" CHAR(64) NOT NULL,
  "requestCount" BIGINT NOT NULL DEFAULT 1,
  "bucketAt" TIMESTAMPTZ(6) NOT NULL,
  "lastSeenAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "ApiAbuseEvent_pkey" PRIMARY KEY ("id")
);

-- Create composite unique targets before foreign keys that reference them.
CREATE UNIQUE INDEX "ApiDiscoveredEndpoint_organizationId_id_key" ON "ApiDiscoveredEndpoint"("organizationId","id");
CREATE UNIQUE INDEX "ApiSchema_organizationId_id_key" ON "ApiSchema"("organizationId","id");
CREATE UNIQUE INDEX "ApiSecurityPolicy_organizationId_id_key" ON "ApiSecurityPolicy"("organizationId","id");

ALTER TABLE "ApiDiscoveredEndpoint" ADD CONSTRAINT "ApiDiscoveredEndpoint_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ApiDiscoveredEndpoint" ADD CONSTRAINT "ApiDiscoveredEndpoint_application_fkey"
  FOREIGN KEY ("organizationId","proxyApplicationId") REFERENCES "ProxyApplication"("organizationId","id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ApiSchema" ADD CONSTRAINT "ApiSchema_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ApiSchema" ADD CONSTRAINT "ApiSchema_application_fkey"
  FOREIGN KEY ("organizationId","proxyApplicationId") REFERENCES "ProxyApplication"("organizationId","id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ApiSchemaVersion" ADD CONSTRAINT "ApiSchemaVersion_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ApiSchemaVersion" ADD CONSTRAINT "ApiSchemaVersion_schema_fkey"
  FOREIGN KEY ("organizationId","schemaId") REFERENCES "ApiSchema"("organizationId","id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ApiSchemaVersion" ADD CONSTRAINT "ApiSchemaVersion_createdById_fkey"
  FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "ApiSecurityPolicy" ADD CONSTRAINT "ApiSecurityPolicy_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ApiSecurityPolicy" ADD CONSTRAINT "ApiSecurityPolicy_application_fkey"
  FOREIGN KEY ("organizationId","proxyApplicationId") REFERENCES "ProxyApplication"("organizationId","id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ApiSecurityPolicyVersion" ADD CONSTRAINT "ApiSecurityPolicyVersion_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ApiSecurityPolicyVersion" ADD CONSTRAINT "ApiSecurityPolicyVersion_policy_fkey"
  FOREIGN KEY ("organizationId","policyId") REFERENCES "ApiSecurityPolicy"("organizationId","id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ApiSecurityPolicyVersion" ADD CONSTRAINT "ApiSecurityPolicyVersion_createdById_fkey"
  FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "ApiAbuseEvent" ADD CONSTRAINT "ApiAbuseEvent_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ApiAbuseEvent" ADD CONSTRAINT "ApiAbuseEvent_application_fkey"
  FOREIGN KEY ("organizationId","proxyApplicationId") REFERENCES "ProxyApplication"("organizationId","id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "ApiAbuseEvent" ADD CONSTRAINT "ApiAbuseEvent_policy_fkey"
  FOREIGN KEY ("organizationId","policyId") REFERENCES "ApiSecurityPolicy"("organizationId","id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE UNIQUE INDEX "ApiDiscoveredEndpoint_scope_key" ON "ApiDiscoveredEndpoint"("organizationId","proxyApplicationId","hostname","method","routePattern");
CREATE INDEX "ApiDiscoveredEndpoint_scope_seen_idx" ON "ApiDiscoveredEndpoint"("organizationId","proxyApplicationId","lastSeenAt");
CREATE INDEX "ApiDiscoveredEndpoint_host_seen_idx" ON "ApiDiscoveredEndpoint"("organizationId","hostname","lastSeenAt");
CREATE INDEX "ApiDiscoveredEndpoint_lastSeenAt_idx" ON "ApiDiscoveredEndpoint"("lastSeenAt");
CREATE UNIQUE INDEX "ApiSchema_scope_key" ON "ApiSchema"("organizationId","proxyApplicationId","hostname","name");
CREATE INDEX "ApiSchema_scope_status_idx" ON "ApiSchema"("organizationId","proxyApplicationId","status");
CREATE UNIQUE INDEX "ApiSchemaVersion_schema_version_key" ON "ApiSchemaVersion"("schemaId","version");
CREATE INDEX "ApiSchemaVersion_scope_created_idx" ON "ApiSchemaVersion"("organizationId","schemaId","createdAt");
CREATE UNIQUE INDEX "ApiSecurityPolicy_scope_key" ON "ApiSecurityPolicy"("organizationId","proxyApplicationId","hostname");
CREATE INDEX "ApiSecurityPolicy_scope_status_idx" ON "ApiSecurityPolicy"("organizationId","proxyApplicationId","status");
CREATE UNIQUE INDEX "ApiSecurityPolicyVersion_policy_version_key" ON "ApiSecurityPolicyVersion"("policyId","version");
CREATE INDEX "ApiSecurityPolicyVersion_scope_created_idx" ON "ApiSecurityPolicyVersion"("organizationId","policyId","createdAt");
CREATE UNIQUE INDEX "ApiAbuseEvent_bucket_key" ON "ApiAbuseEvent"("policyId","hostname","endpointPattern","category","sourceIdentityHash","bucketAt");
CREATE INDEX "ApiAbuseEvent_application_created_idx" ON "ApiAbuseEvent"("organizationId","proxyApplicationId","createdAt");
CREATE INDEX "ApiAbuseEvent_hostname_created_idx" ON "ApiAbuseEvent"("organizationId","hostname","createdAt");
CREATE INDEX "ApiAbuseEvent_policy_created_idx" ON "ApiAbuseEvent"("policyId","createdAt");
CREATE INDEX "ApiAbuseEvent_createdAt_idx" ON "ApiAbuseEvent"("createdAt");
