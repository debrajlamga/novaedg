ALTER TABLE "BotManagementPolicy"
  ADD COLUMN "burstIntervalMs" INTEGER NOT NULL DEFAULT 100,
  ADD CONSTRAINT "BotManagementPolicy_burstIntervalMs_check"
    CHECK ("burstIntervalMs" BETWEEN 10 AND 10000);

ALTER TABLE "BotBehaviorBucket"
  ADD COLUMN "rapidRequests" INTEGER NOT NULL DEFAULT 0,
  ADD CONSTRAINT "BotBehaviorBucket_rapidRequests_check"
    CHECK ("rapidRequests" BETWEEN 0 AND 1000000);
