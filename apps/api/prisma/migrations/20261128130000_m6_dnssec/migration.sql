-- CreateEnum
CREATE TYPE "DnssecKeyRole" AS ENUM ('KSK', 'ZSK');

-- CreateEnum
CREATE TYPE "DnssecKeyStatus" AS ENUM ('PENDING', 'ACTIVE', 'ROLLOVER', 'REVOKED', 'RETIRED');

-- CreateEnum
CREATE TYPE "DnssecSigningStatus" AS ENUM ('DISABLED', 'ENABLED', 'SIGNING', 'VALID', 'INVALID', 'ERROR');

-- CreateTable
CREATE TABLE "DnssecState" (
    "id" UUID NOT NULL,
    "zoneId" UUID NOT NULL,
    "status" "DnssecSigningStatus" NOT NULL DEFAULT 'DISABLED',
    "nsecMode" VARCHAR(10) NOT NULL DEFAULT 'NSEC',
    "signedSerial" BIGINT NOT NULL DEFAULT 0,
    "signedSourceHash" CHAR(64) NOT NULL DEFAULT '',
    "inceptionAt" TIMESTAMPTZ(6),
    "expiresAt" TIMESTAMPTZ(6),
    "lastSignedAt" TIMESTAMPTZ(6),
    "lastValidationAt" TIMESTAMPTZ(6),
    "lastError" VARCHAR(500),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,
    "kskId" UUID,
    "zskId" UUID,

    CONSTRAINT "DnssecState_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DnssecKey" (
    "id" UUID NOT NULL,
    "zoneId" UUID NOT NULL,
    "role" "DnssecKeyRole" NOT NULL,
    "status" "DnssecKeyStatus" NOT NULL DEFAULT 'PENDING',
    "algorithm" INTEGER NOT NULL DEFAULT 13,
    "flags" INTEGER NOT NULL,
    "keyTag" INTEGER NOT NULL,
    "publicKey" TEXT NOT NULL,
    "publicKeyHash" CHAR(64) NOT NULL,
    "privateKeyEncrypted" TEXT NOT NULL,
    "privateKeyIv" CHAR(24) NOT NULL,
    "privateKeyTag" CHAR(32) NOT NULL,
    "activatedAt" TIMESTAMPTZ(6),
    "revokedAt" TIMESTAMPTZ(6),
    "retiredAt" TIMESTAMPTZ(6),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "DnssecKey_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DnssecSignature" (
    "id" UUID NOT NULL,
    "zoneId" UUID NOT NULL,
    "ownerName" VARCHAR(253) NOT NULL,
    "typeCovered" VARCHAR(10) NOT NULL,
    "keyTag" INTEGER NOT NULL,
    "algorithm" INTEGER NOT NULL DEFAULT 13,
    "labels" INTEGER NOT NULL,
    "originalTtl" INTEGER NOT NULL,
    "inceptionEpoch" INTEGER NOT NULL,
    "expirationEpoch" INTEGER NOT NULL,
    "signature" TEXT NOT NULL,
    "signersName" VARCHAR(253) NOT NULL,
    "sourceHash" CHAR(64) NOT NULL,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "DnssecSignature_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DnssecNsec" (
    "id" UUID NOT NULL,
    "zoneId" UUID NOT NULL,
    "ownerName" VARCHAR(253) NOT NULL,
    "nextDomain" VARCHAR(253) NOT NULL,
    "rrtypes" TEXT[],
    "sourceHash" CHAR(64) NOT NULL,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "DnssecNsec_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "DnssecState_zoneId_key" ON "DnssecState"("zoneId");

-- CreateIndex
CREATE INDEX "DnssecState_status_updatedAt_idx" ON "DnssecState"("status", "updatedAt");

-- CreateIndex
CREATE INDEX "DnssecKey_zoneId_role_status_idx" ON "DnssecKey"("zoneId", "role", "status");

-- CreateIndex
CREATE INDEX "DnssecKey_keyTag_idx" ON "DnssecKey"("keyTag");

-- CreateIndex
CREATE UNIQUE INDEX "DnssecKey_zoneId_role_publicKeyHash_key" ON "DnssecKey"("zoneId", "role", "publicKeyHash");

-- CreateIndex
CREATE INDEX "DnssecSignature_zoneId_ownerName_typeCovered_idx" ON "DnssecSignature"("zoneId", "ownerName", "typeCovered");

-- CreateIndex
CREATE INDEX "DnssecSignature_expirationEpoch_idx" ON "DnssecSignature"("expirationEpoch");

-- CreateIndex
CREATE UNIQUE INDEX "DnssecSignature_zoneId_ownerName_typeCovered_sourceHash_key_key" ON "DnssecSignature"("zoneId", "ownerName", "typeCovered", "sourceHash", "keyTag");

-- CreateIndex
CREATE INDEX "DnssecNsec_zoneId_ownerName_idx" ON "DnssecNsec"("zoneId", "ownerName");

-- CreateIndex
CREATE UNIQUE INDEX "DnssecNsec_zoneId_ownerName_sourceHash_key" ON "DnssecNsec"("zoneId", "ownerName", "sourceHash");

-- AddForeignKey
ALTER TABLE "DnssecState" ADD CONSTRAINT "DnssecState_zoneId_fkey" FOREIGN KEY ("zoneId") REFERENCES "DnsZone"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DnssecState" ADD CONSTRAINT "DnssecState_kskId_fkey" FOREIGN KEY ("kskId") REFERENCES "DnssecKey"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DnssecState" ADD CONSTRAINT "DnssecState_zskId_fkey" FOREIGN KEY ("zskId") REFERENCES "DnssecKey"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DnssecKey" ADD CONSTRAINT "DnssecKey_zoneId_fkey" FOREIGN KEY ("zoneId") REFERENCES "DnsZone"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DnssecSignature" ADD CONSTRAINT "DnssecSignature_zoneId_fkey" FOREIGN KEY ("zoneId") REFERENCES "DnsZone"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DnssecNsec" ADD CONSTRAINT "DnssecNsec_zoneId_fkey" FOREIGN KEY ("zoneId") REFERENCES "DnsZone"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "DnssecKey"
ADD CONSTRAINT "DnssecKey_algorithm_check"
CHECK ("algorithm" = 13);

ALTER TABLE "DnssecKey"
ADD CONSTRAINT "DnssecKey_flags_check"
CHECK (
  ("role" = 'KSK' AND "flags" = 257)
  OR ("role" = 'ZSK' AND "flags" = 256)
);

ALTER TABLE "DnssecKey"
ADD CONSTRAINT "DnssecKey_hash_check"
CHECK ("publicKeyHash" ~ '^[a-f0-9]{64}$');

ALTER TABLE "DnssecSignature"
ADD CONSTRAINT "DnssecSignature_algorithm_check"
CHECK ("algorithm" = 13);

ALTER TABLE "DnssecSignature"
ADD CONSTRAINT "DnssecSignature_epoch_check"
CHECK ("expirationEpoch" > "inceptionEpoch");

