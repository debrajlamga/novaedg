-- Final-product pass: integrity scans also verify superseded
-- generations (L5-03). Additive only: per-scan counters for
-- superseded rows scanned/verified and tombstoned rows counted.

ALTER TABLE "StorageIntegrityScan" ADD COLUMN "supersededScannedCount" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "StorageIntegrityScan" ADD COLUMN "supersededVerifiedCount" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "StorageIntegrityScan" ADD COLUMN "tombstonedCount" INTEGER NOT NULL DEFAULT 0;
