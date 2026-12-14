/**
 * Prompt 10 (L-04) — fixed-bucket processing-latency histograms.
 *
 * Bucket scheme: exponential upper boundaries in milliseconds
 * (1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000,
 * 60000) plus a final overflow bucket (>60s). That is 16 buckets:
 * bucket i counts latencies in (boundaries[i-1], boundaries[i]], with
 * bucket 0 counting latencies <= 1ms and the last bucket counting
 * latencies > 60000ms.
 *
 * Percentiles are ESTIMATED by nearest-rank on bucket boundaries:
 * the estimate for percentile p is the upper boundary of the first
 * bucket whose cumulative count reaches ceil(p/100 * total). The
 * overflow bucket has no finite boundary, so a percentile landing
 * there is reported as null (unknown), never faked.
 *
 * Empty/short arrays mean "no bucket data" (rows written before this
 * feature) and always yield null percentiles.
 */

export const LATENCY_BUCKET_BOUNDARIES_MS: readonly number[] = [
  1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000,
];

export const LATENCY_BUCKET_COUNT = LATENCY_BUCKET_BOUNDARIES_MS.length + 1;

/** Index of the bucket a latency value falls into. */
export function latencyBucketIndex(latencyMs: number): number {
  for (let i = 0; i < LATENCY_BUCKET_BOUNDARIES_MS.length; i += 1) {
    if (latencyMs <= LATENCY_BUCKET_BOUNDARIES_MS[i]!) return i;
  }
  return LATENCY_BUCKET_BOUNDARIES_MS.length;
}

/** Fresh zeroed histogram of the canonical length. */
export function emptyLatencyHistogram(): number[] {
  return new Array<number>(LATENCY_BUCKET_COUNT).fill(0);
}

/**
 * Merge `source` counts into `target` element-wise. Shorter arrays are
 * treated as zero-padded; the result is always canonical length.
 */
export function mergeLatencyHistograms(
  target: readonly number[],
  source: readonly number[],
): number[] {
  const merged = emptyLatencyHistogram();
  for (let i = 0; i < LATENCY_BUCKET_COUNT; i += 1) {
    merged[i] = (target[i] ?? 0) + (source[i] ?? 0);
  }
  return merged;
}

export interface LatencyPercentiles {
  readonly p50Ms: number | null;
  readonly p95Ms: number | null;
  readonly p99Ms: number | null;
  readonly sampleCount: number;
  readonly estimated: true;
}

/**
 * Nearest-rank percentile estimate from merged bucket counts.
 * Returns null percentiles when there is no bucket data, and null for
 * any percentile whose rank lands in the overflow bucket.
 */
export function estimateLatencyPercentiles(
  buckets: readonly number[],
): LatencyPercentiles {
  const total = buckets.reduce((sum, count) => sum + count, 0);
  if (total <= 0) {
    return { p50Ms: null, p95Ms: null, p99Ms: null, sampleCount: 0, estimated: true };
  }
  const estimate = (percentile: number): number | null => {
    const rank = Math.ceil((percentile / 100) * total);
    let cumulative = 0;
    for (let i = 0; i < buckets.length; i += 1) {
      cumulative += buckets[i] ?? 0;
      if (cumulative >= rank) {
        return LATENCY_BUCKET_BOUNDARIES_MS[i] ?? null;
      }
    }
    return null;
  };
  return {
    p50Ms: estimate(50),
    p95Ms: estimate(95),
    p99Ms: estimate(99),
    sampleCount: total,
    estimated: true,
  };
}
