# Prompt 06 — Periodic replica verification sweep (L6-07)

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

`NOVAEDGE_PHASE6_STEP6_REMAINING_LIMITATIONS.md` L6-07: "No cross-node
consistency check beyond per-task read-back. No periodic full replica audit.
Silent replica tampering between tasks detected only on next write/read."
Step 7 added a bounded replica audit for latest generations; this prompt
extends verification to a **periodic, scheduled** sweep covering all
replicated generations (subject to prompt 04's superseded handling).

Read first: `apps/api/src/storage-reliability.ts`,
`apps/api/src/storage-replication.ts`, `apps/api/src/job-queue-worker.ts`
(scheduled maintenance jobs section), `apps/api/src/storage-health.ts`
(scan batching/cursor pattern).

## Task

1. Add a scheduled replica-verification job (persistent queue, daily like the
   integrity scan at `STORAGE_INTEGRITY_SCAN_HOUR_UTC`, or its own hour env):
   - Walk replication tasks/objects in bounded batches with persisted cursor.
   - For each: fetch replica metadata + verify SHA-256 read-back (reuse
     Step 6 verified-fetch helpers; never trust replica-reported hashes).
   - Mismatch/missing → enqueue RESYNC task (existing mechanism) + finding.
2. Concurrency: respect the existing global scan semaphore discipline
   (≤2 concurrent storage scans) — reuse, don't reinvent.
3. Tests: tamper a replica body out-of-band → scheduled sweep (invoked
   directly in test) detects + resyncs → body verified again; healthy
   replica → no tasks created; superseded generation replica → verified or
   explicitly counted-skipped with reason (mirror prompt 04 semantics).
4. Record the outcome in `../worklog.md`.

## Acceptance criteria

- Tampered replica detected and repaired via resync in integration test.
- Sweep is bounded, resumable, and safe to run concurrently with scans.
- Typecheck/lint PASS; suites PASS on disposable DBs.

## Out of scope

- Cross-region/multi-source verification (prompt 24).
- Automatic source deletion after rebalance (prompt 07 keeps audit-only).
