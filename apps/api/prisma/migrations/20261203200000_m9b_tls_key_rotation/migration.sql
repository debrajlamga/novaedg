ALTER TABLE "TlsCertificateChallenge"
ADD COLUMN "keyVersion" INTEGER NOT NULL DEFAULT 1;

CREATE TABLE "TlsKeyRotation" (
    "id" UUID NOT NULL,
    "targetKeyVersion" INTEGER NOT NULL,
    "status" VARCHAR(24) NOT NULL,
    "processedAccounts" INTEGER NOT NULL DEFAULT 0,
    "processedCertificates" INTEGER NOT NULL DEFAULT 0,
    "processedChallenges" INTEGER NOT NULL DEFAULT 0,
    "lastEntity" VARCHAR(32),
    "lastRecordId" UUID,
    "lastSourceKeyVersion" INTEGER,
    "lastErrorCode" VARCHAR(80),
    "startedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "completedAt" TIMESTAMPTZ(6),
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,
    CONSTRAINT "TlsKeyRotation_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "TlsKeyRotation_targetKeyVersion_status_startedAt_idx"
ON "TlsKeyRotation"("targetKeyVersion", "status", "startedAt");

CREATE TABLE "TlsCertificateWorkerStatus" (
    "id" VARCHAR(64) NOT NULL,
    "lastStartedAt" TIMESTAMPTZ(6),
    "lastCompletedAt" TIMESTAMPTZ(6),
    "lastErrorCode" VARCHAR(80),
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,
    CONSTRAINT "TlsCertificateWorkerStatus_pkey" PRIMARY KEY ("id")
);
