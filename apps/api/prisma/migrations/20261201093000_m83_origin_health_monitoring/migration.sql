CREATE TYPE "ProxyOriginHealthStatus" AS ENUM (
    'UNKNOWN',
    'HEALTHY',
    'DEGRADED',
    'UNHEALTHY',
    'DISABLED'
);

CREATE TYPE "ProxyOriginHealthJobStatus" AS ENUM ('ENABLED', 'DISABLED');

CREATE TYPE "ProxyOriginHealthAttemptType" AS ENUM ('SCHEDULED', 'MANUAL');

CREATE TYPE "ProxyOriginHealthAttemptOutcome" AS ENUM (
    'SUCCEEDED',
    'FAILED',
    'TIMEOUT'
);

ALTER TABLE "ProxyOrigin"
    ADD COLUMN "monitoringEnabled" BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN "monitorIntervalMs" INTEGER NOT NULL DEFAULT 300000,
    ADD COLUMN "monitorTimeoutMs" INTEGER NOT NULL DEFAULT 5000,
    ADD COLUMN "healthCheckPath" VARCHAR(512) NOT NULL DEFAULT '/',
    ADD COLUMN "expectedStatusCodes" INTEGER[] NOT NULL DEFAULT ARRAY[200]::INTEGER[],
    ADD COLUMN "failureThreshold" INTEGER NOT NULL DEFAULT 3,
    ADD COLUMN "recoveryThreshold" INTEGER NOT NULL DEFAULT 2,
    ADD COLUMN "healthConfigVersion" INTEGER NOT NULL DEFAULT 1,
    ADD COLUMN "healthStatus" "ProxyOriginHealthStatus" NOT NULL DEFAULT 'UNKNOWN',
    ADD COLUMN "lastCheckAt" TIMESTAMPTZ(6),
    ADD COLUMN "lastSuccessAt" TIMESTAMPTZ(6),
    ADD COLUMN "lastFailureAt" TIMESTAMPTZ(6),
    ADD COLUMN "consecutiveFailures" INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN "consecutiveSuccesses" INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN "failureReason" VARCHAR(120),
    ADD COLUMN "responseTimeMs" INTEGER;

ALTER TABLE "ProxyOrigin"
    ADD CONSTRAINT "ProxyOrigin_health_configuration_check"
    CHECK (
        "monitorIntervalMs" BETWEEN 30000 AND 86400000
        AND "monitorTimeoutMs" BETWEEN 250 AND 10000
        AND "healthCheckPath" LIKE '/%'
        AND cardinality("expectedStatusCodes") BETWEEN 1 AND 10
        AND "failureThreshold" BETWEEN 1 AND 10
        AND "recoveryThreshold" BETWEEN 1 AND 10
        AND "healthConfigVersion" >= 1
        AND "consecutiveFailures" >= 0
        AND "consecutiveSuccesses" >= 0
        AND ("responseTimeMs" IS NULL OR "responseTimeMs" >= 0)
    );

CREATE TABLE "ProxyOriginHealthJob" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "proxyOriginId" UUID NOT NULL,
    "status" "ProxyOriginHealthJobStatus" NOT NULL DEFAULT 'ENABLED',
    "nextCheckAt" TIMESTAMPTZ(6),
    "attemptNumber" INTEGER NOT NULL DEFAULT 0,
    "retryCount" INTEGER NOT NULL DEFAULT 0,
    "attemptType" "ProxyOriginHealthAttemptType" NOT NULL DEFAULT 'SCHEDULED',
    "configurationVersion" INTEGER NOT NULL DEFAULT 1,
    "runningAt" TIMESTAMPTZ(6),
    "leaseUntil" TIMESTAMPTZ(6),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "ProxyOriginHealthJob_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "ProxyOriginHealthJob_counters_check"
        CHECK ("attemptNumber" >= 0 AND "retryCount" >= 0 AND "configurationVersion" >= 1),
    CONSTRAINT "ProxyOriginHealthJob_origin_fkey"
        FOREIGN KEY ("organizationId", "proxyOriginId")
        REFERENCES "ProxyOrigin"("organizationId", "id")
        ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE UNIQUE INDEX "ProxyOriginHealthJob_proxyOriginId_key"
    ON "ProxyOriginHealthJob"("proxyOriginId");
CREATE UNIQUE INDEX "ProxyOriginHealthJob_organizationId_proxyOriginId_key"
    ON "ProxyOriginHealthJob"("organizationId", "proxyOriginId");
CREATE INDEX "ProxyOriginHealthJob_status_nextCheckAt_leaseUntil_idx"
    ON "ProxyOriginHealthJob"("status", "nextCheckAt", "leaseUntil");

CREATE TABLE "ProxyOriginHealthAttempt" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "proxyOriginId" UUID NOT NULL,
    "outcome" "ProxyOriginHealthAttemptOutcome" NOT NULL,
    "attemptType" "ProxyOriginHealthAttemptType" NOT NULL,
    "configurationVersion" INTEGER NOT NULL,
    "httpStatusCode" INTEGER,
    "responseTimeMs" INTEGER NOT NULL,
    "failureCategory" VARCHAR(40),
    "safeErrorSummary" VARCHAR(120),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ProxyOriginHealthAttempt_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "ProxyOriginHealthAttempt_evidence_check"
        CHECK (
            "configurationVersion" >= 1
            AND "responseTimeMs" >= 0
            AND ("httpStatusCode" IS NULL OR "httpStatusCode" BETWEEN 100 AND 599)
            AND (("outcome" = 'SUCCEEDED' AND "failureCategory" IS NULL AND "safeErrorSummary" IS NULL)
                OR ("outcome" <> 'SUCCEEDED' AND "failureCategory" IS NOT NULL AND "safeErrorSummary" IS NOT NULL))
        ),
    CONSTRAINT "ProxyOriginHealthAttempt_origin_fkey"
        FOREIGN KEY ("organizationId", "proxyOriginId")
        REFERENCES "ProxyOrigin"("organizationId", "id")
        ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE INDEX "ProxyOriginHealthAttempt_proxyOriginId_createdAt_id_idx"
    ON "ProxyOriginHealthAttempt"("proxyOriginId", "createdAt", "id");
CREATE INDEX "ProxyOriginHealthAttempt_organizationId_createdAt_idx"
    ON "ProxyOriginHealthAttempt"("organizationId", "createdAt");

CREATE INDEX "ProxyOrigin_organizationId_monitoringEnabled_removedAt_idx"
    ON "ProxyOrigin"("organizationId", "monitoringEnabled", "removedAt");
CREATE INDEX "ProxyOrigin_proxyApplicationId_healthStatus_removedAt_idx"
    ON "ProxyOrigin"("proxyApplicationId", "healthStatus", "removedAt");
