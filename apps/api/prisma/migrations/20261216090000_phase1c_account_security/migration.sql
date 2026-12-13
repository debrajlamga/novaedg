ALTER TABLE "RefreshToken"
  ADD COLUMN "lastActiveAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  ADD COLUMN "ipAddress" VARCHAR(100),
  ADD COLUMN "userAgent" VARCHAR(512);

CREATE TABLE "MfaCredential" (
  "id" UUID NOT NULL,
  "userId" UUID NOT NULL,
  "secretCiphertext" BYTEA NOT NULL,
  "secretIv" BYTEA NOT NULL,
  "secretTag" BYTEA NOT NULL,
  "keyVersion" INTEGER NOT NULL,
  "enabled" BOOLEAN NOT NULL DEFAULT false,
  "enrolledAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "enabledAt" TIMESTAMPTZ(6),
  CONSTRAINT "MfaCredential_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "MfaCredential_userId_key" ON "MfaCredential"("userId");
CREATE INDEX "MfaCredential_enabled_idx" ON "MfaCredential"("enabled");
ALTER TABLE "MfaCredential"
  ADD CONSTRAINT "MfaCredential_userId_fkey"
  FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "RecoveryCode" (
  "id" UUID NOT NULL,
  "userId" UUID NOT NULL,
  "codeHash" CHAR(64) NOT NULL,
  "usedAt" TIMESTAMPTZ(6),
  "revokedAt" TIMESTAMPTZ(6),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "RecoveryCode_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "RecoveryCode_codeHash_key" ON "RecoveryCode"("codeHash");
CREATE INDEX "RecoveryCode_userId_usedAt_revokedAt_idx"
  ON "RecoveryCode"("userId", "usedAt", "revokedAt");
ALTER TABLE "RecoveryCode"
  ADD CONSTRAINT "RecoveryCode_userId_fkey"
  FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
