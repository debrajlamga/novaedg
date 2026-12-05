ALTER TABLE "DdosProtectionPolicy"
  ADD COLUMN "baselineLearningWindows" INTEGER NOT NULL DEFAULT 12,
  ADD COLUMN "baselineMinimumRequests" INTEGER NOT NULL DEFAULT 50,
  ADD COLUMN "methodDeviationPercent" INTEGER NOT NULL DEFAULT 40,
  ADD COLUMN "sourceConcentrationPercent" INTEGER NOT NULL DEFAULT 90,
  ADD COLUMN "sourceConcentrationDeviationPercent" INTEGER NOT NULL DEFAULT 25,
  ADD COLUMN "sourceConcentrationMinimumRequests" INTEGER NOT NULL DEFAULT 100,
  ADD COLUMN "slowRequestTimeoutMs" INTEGER NOT NULL DEFAULT 30000,
  ADD COLUMN "suspiciousUserAgentPatterns" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  ADD COLUMN "suspiciousHeaderNames" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];

ALTER TABLE "DdosTrafficBucket"
  ADD COLUMN "getRequests" BIGINT NOT NULL DEFAULT 0,
  ADD COLUMN "headRequests" BIGINT NOT NULL DEFAULT 0,
  ADD COLUMN "postRequests" BIGINT NOT NULL DEFAULT 0,
  ADD COLUMN "putRequests" BIGINT NOT NULL DEFAULT 0,
  ADD COLUMN "patchRequests" BIGINT NOT NULL DEFAULT 0,
  ADD COLUMN "deleteRequests" BIGINT NOT NULL DEFAULT 0,
  ADD COLUMN "optionsRequests" BIGINT NOT NULL DEFAULT 0,
  ADD COLUMN "otherMethodRequests" BIGINT NOT NULL DEFAULT 0,
  ADD COLUMN "sourceSketch" JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE "DdosProtectionEvent"
  ADD COLUMN "observedDurationMs" INTEGER,
  ADD COLUMN "observedSharePercent" INTEGER,
  ADD CONSTRAINT "DdosProtectionEvent_observedDurationMs_check"
    CHECK ("observedDurationMs" IS NULL OR "observedDurationMs" >= 0),
  ADD CONSTRAINT "DdosProtectionEvent_observedSharePercent_check"
    CHECK ("observedSharePercent" IS NULL OR "observedSharePercent" BETWEEN 0 AND 100);

CREATE INDEX "DdosProtectionEvent_policyId_lastSeenAt_idx"
  ON "DdosProtectionEvent"("policyId", "lastSeenAt");
