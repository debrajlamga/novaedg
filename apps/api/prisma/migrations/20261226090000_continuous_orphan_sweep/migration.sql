-- Continuous development: integrity-scan orphan detection (L5-02).
-- Additive only: one counter column on StorageIntegrityScan.

ALTER TABLE "StorageIntegrityScan" ADD COLUMN "orphanCount" INTEGER NOT NULL DEFAULT 0;
