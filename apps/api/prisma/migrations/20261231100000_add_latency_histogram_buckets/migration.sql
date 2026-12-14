-- Prompt 10 (L-04): additive fixed-bucket processing-latency histograms.
-- Existing rows get an empty array = "no bucket data" (null percentiles).
ALTER TABLE "ProxyTrafficMinute"
  ADD COLUMN "processingLatencyBuckets" BIGINT[] NOT NULL DEFAULT '{}';

ALTER TABLE "ProxyTrafficRollup"
  ADD COLUMN "processingLatencyBuckets" BIGINT[] NOT NULL DEFAULT '{}';
