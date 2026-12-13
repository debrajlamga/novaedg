# Prompt 10 — Percentile histograms for analytics APIs (L-04)

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

`NOVAEDGE_PHASE6_STEP1_REMAINING_LIMITATIONS.md` L-04: "API analytics expose
averages, not percentiles. Future step: add histogram buckets to writers if
percentiles are required. Not faked in Step 1." Proxy latency percentiles
(p50/p95/p99) are the usual requirement; confirm scope with the analytics
routes before designing.

Read first: `apps/api/src/proxy-analytics.ts`, `apps/api/src/analytics-telemetry.ts`,
`apps/api/src/analytics-routes.ts`, `apps/api/src/analytics-rollup.ts`.

## Task

1. Decide bucket scheme (document in code + WORKLOG): fixed latency buckets
   (e.g. exponential boundaries to 60s) stored as counters per
   org/app/minute alongside existing aggregates. Additive columns/table —
   no breaking writer schema change for existing fields.
2. Writers: record bucket counts in the existing bounded in-memory
   aggregation (drop-on-overflow discipline unchanged; never block serving).
3. Rollups: hourly/daily percentile estimation from merged histograms
   (nearest-rank on bucket boundaries; label as estimated).
4. API: add `p50Ms/p95Ms/p99Ms` (estimated) to proxy analytics responses;
   keep averages. Update web proxy analytics dashboard to show percentiles
   with an "estimated from buckets" note.
5. Tests: known latency distribution → p95 within expected bucket;
   rollup merge correctness; overflow still drops safely; old rows without
   buckets report null percentiles (never 0-faked).
6. Record the outcome in `../worklog.md`.

## Acceptance criteria

- Percentiles returned only when bucket data exists; null otherwise.
- No hot-path regression (existing proxy perf tests still pass).
- Typecheck/lint PASS; analytics suites PASS on disposable DBs.

## Out of scope

- RUM/Web Vitals (expansion). Exact (non-estimated) percentiles.
