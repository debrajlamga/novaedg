-- CreateEnum
CREATE TYPE "ProxyConfigurationValidationStatus" AS ENUM ('VALID', 'INVALID');

-- CreateEnum
CREATE TYPE "ProxyActivationKind" AS ENUM ('ACTIVATE', 'ROLLBACK', 'DEACTIVATE');

-- CreateEnum
CREATE TYPE "ProxyActivationStatus" AS ENUM ('SUCCEEDED', 'FAILED');

-- AlterTable
ALTER TABLE "ProxyApplication"
    ADD COLUMN "activeConfigurationVersionId" UUID;

-- CreateTable
CREATE TABLE "ProxyConfigurationVersion" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "proxyApplicationId" UUID NOT NULL,
    "projectId" UUID,
    "version" INTEGER NOT NULL,
    "snapshotJson" JSONB NOT NULL,
    "snapshotHash" CHAR(64) NOT NULL,
    "validationStatus" "ProxyConfigurationValidationStatus" NOT NULL DEFAULT 'VALID',
    "validationErrors" JSONB,
    "createdById" UUID,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ProxyConfigurationVersion_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ProxyActivation" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "proxyApplicationId" UUID NOT NULL,
    "configurationVersionId" UUID,
    "previousConfigurationVersionId" UUID,
    "kind" "ProxyActivationKind" NOT NULL,
    "status" "ProxyActivationStatus" NOT NULL,
    "requestId" VARCHAR(100) NOT NULL,
    "errorCode" VARCHAR(80),
    "createdById" UUID,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ProxyActivation_pkey" PRIMARY KEY ("id")
);

-- Constraints
ALTER TABLE "ProxyConfigurationVersion"
    ADD CONSTRAINT "ProxyConfigurationVersion_version_check"
    CHECK ("version" >= 1);

ALTER TABLE "ProxyConfigurationVersion"
    ADD CONSTRAINT "ProxyConfigurationVersion_hash_check"
    CHECK ("snapshotHash" ~ '^[a-f0-9]{64}$');

ALTER TABLE "ProxyActivation"
    ADD CONSTRAINT "ProxyActivation_request_id_check"
    CHECK ("requestId" <> '');

-- Indexes
CREATE INDEX "ProxyConfigurationVersion_organizationId_createdAt_idx" ON "ProxyConfigurationVersion"("organizationId", "createdAt");
CREATE INDEX "ProxyConfigurationVersion_proxyApplicationId_createdAt_idx" ON "ProxyConfigurationVersion"("proxyApplicationId", "createdAt");
CREATE INDEX "ProxyConfigurationVersion_snapshotHash_idx" ON "ProxyConfigurationVersion"("snapshotHash");
CREATE UNIQUE INDEX "ProxyConfigurationVersion_proxyApplicationId_version_key" ON "ProxyConfigurationVersion"("proxyApplicationId", "version");
CREATE UNIQUE INDEX "ProxyConfigurationVersion_organizationId_proxyApplicationId_key" ON "ProxyConfigurationVersion"("organizationId", "proxyApplicationId", "id");

CREATE INDEX "ProxyActivation_organizationId_proxyApplicationId_createdAt_idx" ON "ProxyActivation"("organizationId", "proxyApplicationId", "createdAt");
CREATE INDEX "ProxyActivation_configurationVersionId_createdAt_idx" ON "ProxyActivation"("configurationVersionId", "createdAt");

-- Foreign keys
ALTER TABLE "ProxyApplication"
    ADD CONSTRAINT "ProxyApplication_organizationId_id_activeConfigurationVers_fkey"
    FOREIGN KEY ("organizationId", "id", "activeConfigurationVersionId")
    REFERENCES "ProxyConfigurationVersion"("organizationId", "proxyApplicationId", "id")
    ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "ProxyConfigurationVersion"
    ADD CONSTRAINT "ProxyConfigurationVersion_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id")
    ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "ProxyConfigurationVersion"
    ADD CONSTRAINT "ProxyConfigurationVersion_organizationId_proxyApplicationI_fkey"
    FOREIGN KEY ("organizationId", "proxyApplicationId")
    REFERENCES "ProxyApplication"("organizationId", "id")
    ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "ProxyConfigurationVersion"
    ADD CONSTRAINT "ProxyConfigurationVersion_organizationId_projectId_fkey"
    FOREIGN KEY ("organizationId", "projectId")
    REFERENCES "Project"("organizationId", "id")
    ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "ProxyConfigurationVersion"
    ADD CONSTRAINT "ProxyConfigurationVersion_createdById_fkey"
    FOREIGN KEY ("createdById") REFERENCES "User"("id")
    ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE "ProxyActivation"
    ADD CONSTRAINT "ProxyActivation_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id")
    ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "ProxyActivation"
    ADD CONSTRAINT "ProxyActivation_organizationId_proxyApplicationId_fkey"
    FOREIGN KEY ("organizationId", "proxyApplicationId")
    REFERENCES "ProxyApplication"("organizationId", "id")
    ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "ProxyActivation"
    ADD CONSTRAINT "ProxyActivation_organizationId_proxyApplicationId_configur_fkey"
    FOREIGN KEY ("organizationId", "proxyApplicationId", "configurationVersionId")
    REFERENCES "ProxyConfigurationVersion"("organizationId", "proxyApplicationId", "id")
    ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "ProxyActivation"
    ADD CONSTRAINT "ProxyActivation_createdById_fkey"
    FOREIGN KEY ("createdById") REFERENCES "User"("id")
    ON DELETE SET NULL ON UPDATE CASCADE;

-- Snapshot immutability
CREATE OR REPLACE FUNCTION prevent_proxy_configuration_version_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'Proxy configuration versions are immutable';
END;
$$;

CREATE TRIGGER proxy_configuration_version_immutable_update
BEFORE UPDATE OR DELETE ON "ProxyConfigurationVersion"
FOR EACH ROW EXECUTE FUNCTION prevent_proxy_configuration_version_mutation();
