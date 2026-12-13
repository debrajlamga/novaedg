-- M29.4 Phase 9: shared, atomic Origin Shield replay protection.
-- One row per claimed nonce (SHA-256 of the nonce); the primary key makes
-- INSERT ... ON CONFLICT DO NOTHING an atomic cross-process claim, unlike
-- per-process filesystems where two shield replicas sharing a node identity
-- could both accept the same captured request.
CREATE TABLE "OriginShieldNonce" (
  "nonceHash" CHAR(64) NOT NULL,
  "claimedAt" TIMESTAMPTZ(6) NOT NULL,
  "expiresAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "OriginShieldNonce_pkey" PRIMARY KEY ("nonceHash")
);
CREATE INDEX "OriginShieldNonce_expiresAt_idx"
  ON "OriginShieldNonce"("expiresAt");
