CREATE TYPE "FirewallAction" AS ENUM ('ALLOW', 'BLOCK', 'LOG');

CREATE TYPE "FirewallPolicyStatus" AS ENUM ('DISABLED', 'PENDING', 'ACTIVE', 'FAILED');

CREATE TABLE "FirewallPolicy" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "hostname" VARCHAR(253) NOT NULL DEFAULT '',
  "enabled" BOOLEAN NOT NULL DEFAULT false,
  "defaultAction" "FirewallAction" NOT NULL DEFAULT 'ALLOW',
  "rules" JSONB NOT NULL DEFAULT '[]'::jsonb,
  "version" INTEGER NOT NULL DEFAULT 1,
  "status" "FirewallPolicyStatus" NOT NULL DEFAULT 'PENDING',
  "desiredHash" CHAR(64),
  "runtimeHash" CHAR(64),
  "runtimeGeneration" INTEGER,
  "failureCode" VARCHAR(80),
  "activatedAt" TIMESTAMPTZ(6),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "FirewallPolicy_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "FirewallPolicy_version_check" CHECK ("version" > 0),
  CONSTRAINT "FirewallPolicy_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "FirewallPolicy_application_fkey"
    FOREIGN KEY ("organizationId", "proxyApplicationId")
    REFERENCES "ProxyApplication"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE UNIQUE INDEX "FirewallPolicy_organizationId_id_key"
  ON "FirewallPolicy"("organizationId", "id");
CREATE UNIQUE INDEX "FirewallPolicy_scope_key"
  ON "FirewallPolicy"("organizationId", "proxyApplicationId", "hostname");
CREATE INDEX "FirewallPolicy_scope_status_idx"
  ON "FirewallPolicy"("organizationId", "proxyApplicationId", "status");
CREATE INDEX "FirewallPolicy_organizationId_hostname_idx"
  ON "FirewallPolicy"("organizationId", "hostname");

CREATE TABLE "FirewallPolicyVersion" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "policyId" UUID NOT NULL,
  "version" INTEGER NOT NULL,
  "snapshot" JSONB NOT NULL,
  "createdById" UUID,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "FirewallPolicyVersion_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "FirewallPolicyVersion_version_check" CHECK ("version" > 0),
  CONSTRAINT "FirewallPolicyVersion_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "FirewallPolicyVersion_policy_fkey"
    FOREIGN KEY ("organizationId", "policyId")
    REFERENCES "FirewallPolicy"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "FirewallPolicyVersion_createdById_fkey"
    FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE
);

CREATE UNIQUE INDEX "FirewallPolicyVersion_policy_version_key"
  ON "FirewallPolicyVersion"("policyId", "version");
CREATE INDEX "FirewallPolicyVersion_scope_created_idx"
  ON "FirewallPolicyVersion"("organizationId", "policyId", "createdAt");

CREATE TABLE "FirewallSecurityEvent" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "policyId" UUID NOT NULL,
  "hostname" VARCHAR(253) NOT NULL,
  "ruleId" VARCHAR(36) NOT NULL DEFAULT '',
  "policyVersion" INTEGER NOT NULL,
  "action" "FirewallAction" NOT NULL,
  "sourceIdentityHash" CHAR(64) NOT NULL,
  "ipFamily" INTEGER NOT NULL,
  "matchedNetwork" VARCHAR(64),
  "method" VARCHAR(10) NOT NULL,
  "normalizedPath" VARCHAR(512) NOT NULL,
  "correlationId" VARCHAR(100) NOT NULL,
  "requestCount" BIGINT NOT NULL DEFAULT 1,
  "bucketAt" TIMESTAMPTZ(6) NOT NULL,
  "lastSeenAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "FirewallSecurityEvent_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "FirewallSecurityEvent_policyVersion_check" CHECK ("policyVersion" > 0),
  CONSTRAINT "FirewallSecurityEvent_ipFamily_check" CHECK ("ipFamily" IN (4, 6)),
  CONSTRAINT "FirewallSecurityEvent_requestCount_check" CHECK ("requestCount" > 0),
  CONSTRAINT "FirewallSecurityEvent_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "FirewallSecurityEvent_application_fkey"
    FOREIGN KEY ("organizationId", "proxyApplicationId")
    REFERENCES "ProxyApplication"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "FirewallSecurityEvent_policy_fkey"
    FOREIGN KEY ("organizationId", "policyId")
    REFERENCES "FirewallPolicy"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE UNIQUE INDEX "FirewallSecurityEvent_bucket_key"
  ON "FirewallSecurityEvent"(
    "policyId", "hostname", "ruleId", "policyVersion", "action", "sourceIdentityHash", "bucketAt"
  );
CREATE INDEX "FirewallSecurityEvent_application_created_idx"
  ON "FirewallSecurityEvent"("organizationId", "proxyApplicationId", "createdAt");
CREATE INDEX "FirewallSecurityEvent_hostname_created_idx"
  ON "FirewallSecurityEvent"("organizationId", "hostname", "createdAt");
CREATE INDEX "FirewallSecurityEvent_action_created_idx"
  ON "FirewallSecurityEvent"("organizationId", "action", "createdAt");
CREATE INDEX "FirewallSecurityEvent_policy_created_idx"
  ON "FirewallSecurityEvent"("policyId", "createdAt");
CREATE INDEX "FirewallSecurityEvent_createdAt_idx"
  ON "FirewallSecurityEvent"("createdAt");
