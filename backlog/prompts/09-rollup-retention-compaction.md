# Prompt 09 — Hourly→daily rollup compaction + retention (L-05)

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

`NOVAEDGE_PHASE6_STEP1_REMAINING_LIMITATIONS.md` L-05: "No persisted daily
rollup retention policy yet. Hourly rollups are retained indefinitely;
minute retention (90d, guarded) exists. Daily rollups are computed on demand
by the job when triggered/scheduled." Unbounded hourly growth is the risk.

Read first: `apps/api/src/analytics-rollup.ts`, `apps/api/src/analytics-telemetry.ts`
(retention guard), `apps/api/prisma/schema.prisma` rollup models
(`ProxyTrafficRollup`, `DnsQueryMinute`, `ApiUsageMinute`,
`StorageTransferMinute`, `StorageUsageSnapshot`).

## Task

1. Persist daily rollups: extend the rollup job to materialize daily rows
   from hourly rows (idempotent upsert per org+day+dimension, same
   supersede/idempotency discipline as billing meters in Step 2).
2. Retention: after a day is confirmed rolled up (daily row exists and
   reconciles), delete hourly rows older than the daily horizon
   (env-configurable, default e.g. 90d hourly → daily retained 400d).
   **Guard rule (non-negotiable): never delete minutes/hours without a
   confirmed rollup** — mirror the existing minute-retention guard and its
   test (`NOVAEDGE_PHASE6_RISK_REGISTER.md` R-11).
3. Expose retention state in analytics summary API (oldest available
   granularity per series) so UIs can label ranges honestly.
4. Tests: seed minutes → rollup → daily persisted → retention deletes only
   confirmed hours; unconfirmed hour survives; re-run is idempotent
   (no double-count); billing-meter totals unchanged after compaction.
5. Record the outcome in `../worklog.md`.

## Acceptance criteria

- Daily rows persisted; retention bounded by env config with safe defaults.
- Guard test proves no un-rolled-up data loss. Billing totals invariant.
- Typecheck/lint PASS; analytics + billing-meter suites PASS on disposable DBs.

## Out of scope

- Percentiles (prompt 10). Changing minute writer schemas.
