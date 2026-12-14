import assert from "node:assert/strict";
import test from "node:test";
import {
  LATENCY_BUCKET_COUNT,
  emptyLatencyHistogram,
  estimateLatencyPercentiles,
  latencyBucketIndex,
  mergeLatencyHistograms,
} from "./latency-histogram.js";

test("bucket index follows exponential boundaries", () => {
  assert.equal(latencyBucketIndex(0), 0);
  assert.equal(latencyBucketIndex(1), 0);
  assert.equal(latencyBucketIndex(2), 1);
  assert.equal(latencyBucketIndex(5), 2);
  assert.equal(latencyBucketIndex(10), 3);
  assert.equal(latencyBucketIndex(25), 4);
  assert.equal(latencyBucketIndex(50), 5);
  assert.equal(latencyBucketIndex(100), 6);
  assert.equal(latencyBucketIndex(250), 7);
  assert.equal(latencyBucketIndex(500), 8);
  assert.equal(latencyBucketIndex(1000), 9);
  assert.equal(latencyBucketIndex(2500), 10);
  assert.equal(latencyBucketIndex(5000), 11);
  assert.equal(latencyBucketIndex(10000), 12);
  assert.equal(latencyBucketIndex(30000), 13);
  assert.equal(latencyBucketIndex(60000), 14);
  assert.equal(latencyBucketIndex(60001), 15);
  assert.equal(LATENCY_BUCKET_COUNT, 16);
});

test("percentiles are nearest-rank estimates on bucket boundaries", () => {
  // 100 samples: 50 at <=10ms (bucket 3), 45 at <=100ms (bucket 6),
  // 5 at <=1000ms (bucket 9).
  const buckets = emptyLatencyHistogram();
  buckets[3] = 50;
  buckets[6] = 45;
  buckets[9] = 5;
  const result = estimateLatencyPercentiles(buckets);
  assert.equal(result.sampleCount, 100);
  assert.equal(result.p50Ms, 10);
  assert.equal(result.p95Ms, 100);
  assert.equal(result.p99Ms, 1000);
  assert.equal(result.estimated, true);
});

test("no bucket data yields null percentiles, never faked zeros", () => {
  assert.deepEqual(estimateLatencyPercentiles([]), {
    p50Ms: null,
    p95Ms: null,
    p99Ms: null,
    sampleCount: 0,
    estimated: true,
  });
  assert.equal(estimateLatencyPercentiles(emptyLatencyHistogram()).p95Ms, null);
});

test("percentile landing in the overflow bucket is null", () => {
  const buckets = emptyLatencyHistogram();
  buckets[15] = 10; // all samples > 60s
  const result = estimateLatencyPercentiles(buckets);
  assert.equal(result.p50Ms, null);
  assert.equal(result.p95Ms, null);
  assert.equal(result.p99Ms, null);
  assert.equal(result.sampleCount, 10);
});

test("merge is element-wise and zero-pads short arrays", () => {
  const a = emptyLatencyHistogram();
  a[3] = 2;
  const merged = mergeLatencyHistograms(a, [1, 2]);
  assert.equal(merged.length, LATENCY_BUCKET_COUNT);
  assert.equal(merged[0], 1);
  assert.equal(merged[1], 2);
  assert.equal(merged[3], 2);
});
