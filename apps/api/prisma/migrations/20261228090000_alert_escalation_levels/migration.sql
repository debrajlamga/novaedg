-- Final-product pass: multi-level alert escalation (L3-06).
-- Additive only: nullable tier columns on AlertRule; NULL means the
-- legacy single-level behavior (one escalation after
-- escalationAfterMinutes, no further tiers).

ALTER TABLE "AlertRule" ADD COLUMN "escalationLevels" INTEGER;
ALTER TABLE "AlertRule" ADD COLUMN "escalationIntervalMinutes" INTEGER;
