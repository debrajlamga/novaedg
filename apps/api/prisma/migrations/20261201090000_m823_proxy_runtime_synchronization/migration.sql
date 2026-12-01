-- CreateEnum
CREATE TYPE "ProxySynchronizationStatus" AS ENUM (
    'PENDING',
    'SYNCHRONIZING',
    'SYNCHRONIZED',
    'FAILED',
    'RETRY_SCHEDULED',
    'RUNTIME_UNAVAILABLE'
);

-- CreateTable
CREATE TABLE "ProxySynchronization" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "proxyApplicationId" UUID NOT NULL,
    "desiredVersionId" UUID,
    "desiredVersion" INTEGER,
    "desiredHash" CHAR(64),
    "runtimeVersion" INTEGER,
    "runtimeHash" CHAR(64),
    "status" "ProxySynchronizationStatus" NOT NULL DEFAULT 'PENDING',
    "attemptCount" INTEGER NOT NULL DEFAULT 0,
    "lastAttemptAt" TIMESTAMPTZ(6),
    "lastSuccessAt" TIMESTAMPTZ(6),
    "nextRetryAt" TIMESTAMPTZ(6),
    "runtimeGeneration" INTEGER NOT NULL DEFAULT 0,
    "errorCode" VARCHAR(80),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "ProxySynchronization_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ProxyRuntimeSyncState" (
    "id" INTEGER NOT NULL DEFAULT 1,
    "desiredGeneration" INTEGER NOT NULL DEFAULT 0,
    "desiredManifestHash" CHAR(64),
    "runtimeGeneration" INTEGER NOT NULL DEFAULT 0,
    "runtimeManifestHash" CHAR(64),
    "status" "ProxySynchronizationStatus" NOT NULL DEFAULT 'RUNTIME_UNAVAILABLE',
    "attemptCount" INTEGER NOT NULL DEFAULT 0,
    "lastAttemptAt" TIMESTAMPTZ(6),
    "lastSuccessAt" TIMESTAMPTZ(6),
    "nextRetryAt" TIMESTAMPTZ(6),
    "errorCode" VARCHAR(80),
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "ProxyRuntimeSyncState_pkey" PRIMARY KEY ("id")
);

-- Constraints
ALTER TABLE "ProxySynchronization"
    ADD CONSTRAINT "ProxySynchronization_desired_version_check"
    CHECK (
        ("desiredVersionId" IS NULL AND "desiredVersion" IS NULL AND "desiredHash" IS NULL)
        OR
        ("desiredVersionId" IS NOT NULL AND "desiredVersion" IS NOT NULL
            AND "desiredVersion" >= 1 AND "desiredHash" IS NOT NULL
            AND "desiredHash" ~ '^[a-f0-9]{64}$')
    );

ALTER TABLE "ProxySynchronization"
    ADD CONSTRAINT "ProxySynchronization_runtime_version_check"
    CHECK (
        ("runtimeVersion" IS NULL AND "runtimeHash" IS NULL)
        OR
        ("runtimeVersion" IS NOT NULL AND "runtimeVersion" >= 1
            AND "runtimeHash" IS NOT NULL AND "runtimeHash" ~ '^[a-f0-9]{64}$')
    );

ALTER TABLE "ProxySynchronization"
    ADD CONSTRAINT "ProxySynchronization_counters_check"
    CHECK ("attemptCount" >= 0 AND "runtimeGeneration" >= 0);

ALTER TABLE "ProxyRuntimeSyncState"
    ADD CONSTRAINT "ProxyRuntimeSyncState_singleton_check"
    CHECK (
        "id" = 1
        AND "desiredGeneration" >= 0
        AND "runtimeGeneration" >= 0
        AND "attemptCount" >= 0
    );

ALTER TABLE "ProxyRuntimeSyncState"
    ADD CONSTRAINT "ProxyRuntimeSyncState_hash_check"
    CHECK (
        ("desiredManifestHash" IS NULL OR "desiredManifestHash" ~ '^[a-f0-9]{64}$')
        AND
        ("runtimeManifestHash" IS NULL OR "runtimeManifestHash" ~ '^[a-f0-9]{64}$')
    );

-- Indexes
CREATE UNIQUE INDEX "ProxySynchronization_proxyApplicationId_key"
    ON "ProxySynchronization"("proxyApplicationId");
CREATE UNIQUE INDEX "ProxySynchronization_organizationId_proxyApplicationId_key"
    ON "ProxySynchronization"("organizationId", "proxyApplicationId");
CREATE INDEX "ProxySynchronization_status_nextRetryAt_idx"
    ON "ProxySynchronization"("status", "nextRetryAt");
CREATE INDEX "ProxySynchronization_organizationId_status_idx"
    ON "ProxySynchronization"("organizationId", "status");

-- Foreign keys
ALTER TABLE "ProxySynchronization"
    ADD CONSTRAINT "ProxySynchronization_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id")
    ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "ProxySynchronization"
    ADD CONSTRAINT "ProxySynchronization_organizationId_proxyApplicationId_fkey"
    FOREIGN KEY ("organizationId", "proxyApplicationId")
    REFERENCES "ProxyApplication"("organizationId", "id")
    ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "ProxySynchronization"
    ADD CONSTRAINT "ProxySynchronization_organizationId_proxyApplicationId_des_fkey"
    FOREIGN KEY ("organizationId", "proxyApplicationId", "desiredVersionId")
    REFERENCES "ProxyConfigurationVersion"("organizationId", "proxyApplicationId", "id")
    ON DELETE RESTRICT ON UPDATE CASCADE;
