-- CreateEnum
CREATE TYPE "AuthoritativeZoneLoadStatus" AS ENUM ('NOT_LOADED', 'LOADED', 'ERROR', 'RELOADING');

-- CreateEnum
CREATE TYPE "AuthoritativeReplicaRole" AS ENUM ('PRIMARY', 'SECONDARY');

-- CreateEnum
CREATE TYPE "AuthoritativeTransferStatus" AS ENUM ('PENDING', 'SUCCEEDED', 'FAILED');

-- CreateTable
CREATE TABLE "AuthoritativeZoneState" (
    "id" UUID NOT NULL,
    "zoneId" UUID NOT NULL,
    "role" "AuthoritativeReplicaRole" NOT NULL DEFAULT 'PRIMARY',
    "loadStatus" "AuthoritativeZoneLoadStatus" NOT NULL DEFAULT 'NOT_LOADED',
    "version" INTEGER NOT NULL DEFAULT 0,
    "serial" BIGINT NOT NULL DEFAULT 0,
    "sourceHash" CHAR(64) NOT NULL,
    "loadedAt" TIMESTAMPTZ(6),
    "lastReloadAt" TIMESTAMPTZ(6),
    "lastError" VARCHAR(500),
    "secondaryRefreshSeconds" INTEGER NOT NULL DEFAULT 3600,
    "secondaryRetrySeconds" INTEGER NOT NULL DEFAULT 600,
    "secondaryExpireSeconds" INTEGER NOT NULL DEFAULT 604800,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "AuthoritativeZoneState_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AuthoritativeTransfer" (
    "id" UUID NOT NULL,
    "stateId" UUID NOT NULL,
    "transferType" VARCHAR(10) NOT NULL,
    "status" "AuthoritativeTransferStatus" NOT NULL DEFAULT 'PENDING',
    "fromSerial" BIGINT NOT NULL,
    "toSerial" BIGINT NOT NULL,
    "requestedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "completedAt" TIMESTAMPTZ(6),
    "errorCode" VARCHAR(80),

    CONSTRAINT "AuthoritativeTransfer_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "AuthoritativeZoneState_zoneId_key" ON "AuthoritativeZoneState"("zoneId");

-- CreateIndex
CREATE INDEX "AuthoritativeZoneState_loadStatus_updatedAt_idx" ON "AuthoritativeZoneState"("loadStatus", "updatedAt");

-- CreateIndex
CREATE INDEX "AuthoritativeTransfer_stateId_requestedAt_idx" ON "AuthoritativeTransfer"("stateId", "requestedAt");

-- CreateIndex
CREATE INDEX "AuthoritativeTransfer_status_requestedAt_idx" ON "AuthoritativeTransfer"("status", "requestedAt");

-- AddForeignKey
ALTER TABLE "AuthoritativeZoneState" ADD CONSTRAINT "AuthoritativeZoneState_zoneId_fkey" FOREIGN KEY ("zoneId") REFERENCES "DnsZone"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuthoritativeTransfer" ADD CONSTRAINT "AuthoritativeTransfer_stateId_fkey" FOREIGN KEY ("stateId") REFERENCES "AuthoritativeZoneState"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "AuthoritativeZoneState"
ADD CONSTRAINT "AuthoritativeZoneState_hash_check"
CHECK ("sourceHash" ~ '^[a-f0-9]{64}$');

ALTER TABLE "AuthoritativeZoneState"
ADD CONSTRAINT "AuthoritativeZoneState_numeric_check"
CHECK (
  "version" >= 0
  AND "serial" >= 0
  AND "secondaryRefreshSeconds" > 0
  AND "secondaryRetrySeconds" > 0
  AND "secondaryExpireSeconds" > 0
);

ALTER TABLE "AuthoritativeTransfer"
ADD CONSTRAINT "AuthoritativeTransfer_type_check"
CHECK ("transferType" IN ('AXFR', 'IXFR'));

ALTER TABLE "AuthoritativeTransfer"
ADD CONSTRAINT "AuthoritativeTransfer_serial_check"
CHECK ("fromSerial" >= 0 AND "toSerial" >= 0);

