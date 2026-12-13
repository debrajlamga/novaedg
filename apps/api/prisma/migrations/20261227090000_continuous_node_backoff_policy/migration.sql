-- Continuous development: per-node replication backoff policy (L6-06).
-- Additive only: nullable policy columns on StorageNode; NULL means
-- the global defaults (base 1000ms, max 300000ms, 5 attempts).

ALTER TABLE "StorageNode" ADD COLUMN "backoffBaseMs" INTEGER;
ALTER TABLE "StorageNode" ADD COLUMN "backoffMaxMs" INTEGER;
ALTER TABLE "StorageNode" ADD COLUMN "maxAttempts" INTEGER;
