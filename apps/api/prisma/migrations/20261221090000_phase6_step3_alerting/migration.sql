-- Phase 6 Step 3: production alerting and incident notification engine.
-- Additive only: new job types, alert tables, partial unique dedupe index.
-- No existing tables or historical records are altered.

ALTER TYPE "PersistentJobType" ADD VALUE IF NOT EXISTS 'ALERT_EVALUATION';
ALTER TYPE "PersistentJobType" ADD VALUE IF NOT EXISTS 'ALERT_NOTIFICATION_DELIVERY';

CREATE TABLE "AlertRule" (
    "id" UUID NOT NULL,
    "organizationId" UUID,
    "scope" VARCHAR(16) NOT NULL,
    "name" VARCHAR(120) NOT NULL,
    "signal" VARCHAR(48) NOT NULL,
    "comparator" VARCHAR(8) NOT NULL,
    "threshold" DECIMAL(20,6) NOT NULL,
    "recoveryThreshold" DECIMAL(20,6),
    "severity" VARCHAR(16) NOT NULL,
    "windowMinutes" INTEGER NOT NULL DEFAULT 5,
    "evaluationIntervalSec" INTEGER NOT NULL DEFAULT 60,
    "cooldownMinutes" INTEGER NOT NULL DEFAULT 15,
    "escalationAfterMinutes" INTEGER NOT NULL DEFAULT 60,
    "notify" BOOLEAN NOT NULL DEFAULT true,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "createdById" UUID,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "AlertRule_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "AlertIncident" (
    "id" UUID NOT NULL,
    "ruleId" UUID NOT NULL,
    "organizationId" UUID,
    "scope" VARCHAR(16) NOT NULL,
    "fingerprint" VARCHAR(160) NOT NULL,
    "status" VARCHAR(16) NOT NULL,
    "severity" VARCHAR(16) NOT NULL,
    "title" VARCHAR(200) NOT NULL,
    "observedValue" DECIMAL(20,6),
    "threshold" DECIMAL(20,6) NOT NULL,
    "signal" VARCHAR(48) NOT NULL,
    "firstSeenAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "acknowledgedAt" TIMESTAMP(3),
    "acknowledgedById" UUID,
    "resolvedAt" TIMESTAMP(3),
    "escalatedAt" TIMESTAMP(3),
    "escalationLevel" INTEGER NOT NULL DEFAULT 0,
    "suppressedUntil" TIMESTAMP(3),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "AlertIncident_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "AlertNotification" (
    "id" UUID NOT NULL,
    "incidentId" UUID NOT NULL,
    "kind" VARCHAR(24) NOT NULL,
    "channel" VARCHAR(16) NOT NULL,
    "recipient" VARCHAR(320) NOT NULL,
    "status" VARCHAR(16) NOT NULL,
    "attemptCount" INTEGER NOT NULL DEFAULT 0,
    "emailMessageId" UUID,
    "lastErrorCode" VARCHAR(80),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "AlertNotification_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "AlertEvaluation" (
    "id" UUID NOT NULL,
    "ruleId" UUID NOT NULL,
    "organizationId" UUID,
    "scope" VARCHAR(16) NOT NULL,
    "signal" VARCHAR(48) NOT NULL,
    "observedValue" DECIMAL(20,6),
    "threshold" DECIMAL(20,6) NOT NULL,
    "breached" BOOLEAN NOT NULL,
    "unavailable" BOOLEAN NOT NULL DEFAULT false,
    "incidentId" UUID,
    "evaluatedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "AlertEvaluation_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "AlertRule_org_enabled_idx" ON "AlertRule"("organizationId", "enabled");
CREATE INDEX "AlertRule_scope_enabled_idx" ON "AlertRule"("scope", "enabled");
CREATE INDEX "AlertIncident_org_status_seen_idx" ON "AlertIncident"("organizationId", "status", "lastSeenAt");
CREATE INDEX "AlertIncident_scope_status_seen_idx" ON "AlertIncident"("scope", "status", "lastSeenAt");
CREATE INDEX "AlertIncident_rule_status_idx" ON "AlertIncident"("ruleId", "status");
CREATE UNIQUE INDEX "AlertIncident_active_fingerprint_key" ON "AlertIncident"("fingerprint") WHERE "status" IN ('FIRING', 'ACKNOWLEDGED', 'SUPPRESSED');
CREATE INDEX "AlertNotification_incident_created_idx" ON "AlertNotification"("incidentId", "createdAt");
CREATE INDEX "AlertNotification_status_created_idx" ON "AlertNotification"("status", "createdAt");
CREATE INDEX "AlertEvaluation_rule_evaluated_idx" ON "AlertEvaluation"("ruleId", "evaluatedAt");
CREATE INDEX "AlertEvaluation_org_evaluated_idx" ON "AlertEvaluation"("organizationId", "evaluatedAt");

ALTER TABLE "AlertRule" ADD CONSTRAINT "AlertRule_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "AlertRule" ADD CONSTRAINT "AlertRule_createdById_fkey" FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "AlertIncident" ADD CONSTRAINT "AlertIncident_ruleId_fkey" FOREIGN KEY ("ruleId") REFERENCES "AlertRule"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "AlertIncident" ADD CONSTRAINT "AlertIncident_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "AlertIncident" ADD CONSTRAINT "AlertIncident_acknowledgedById_fkey" FOREIGN KEY ("acknowledgedById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "AlertNotification" ADD CONSTRAINT "AlertNotification_incidentId_fkey" FOREIGN KEY ("incidentId") REFERENCES "AlertIncident"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "AlertEvaluation" ADD CONSTRAINT "AlertEvaluation_ruleId_fkey" FOREIGN KEY ("ruleId") REFERENCES "AlertRule"("id") ON DELETE CASCADE ON UPDATE CASCADE;
