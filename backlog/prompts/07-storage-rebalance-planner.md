# Prompt 07 — Scheduled storage rebalance planner (L7-05)

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

`NOVAEDGE_PHASE6_STEP7_REMAINING_LIMITATIONS.md` L7-05: "Rebalancing is
audit-driven only. Placement policy exists, but automatic object movement
between nodes (beyond RESYNC to a chosen target) is not scheduled; no source
deletion (by design)." This prompt adds the planner; it must remain
conservative: plan + enqueue RESYNC to chosen targets, never delete source
copies automatically.

Read first: `apps/api/src/storage-reliability.ts` (placement policy),
`apps/api/src/storage-replication.ts` (task enqueue), `apps/api/src/job-queue-worker.ts`
(maintenance scheduling), `apps/api/src/storage-replication-routes.ts`.

## Task

1. Design (write it down in the PR/commit body + WORKLOG before coding):
   - Inputs: per-node capacity/health (existing `/v1/metrics` + health sweep),
     object sizes, current replica counts per node.
   - Policy: target utilization band per node; candidate objects = those on
     over-target nodes; destination = healthiest under-target node.
   - Safety: max objects moved per run (bounded, env-configurable with safe
     default), skip nodes in drain/quarantine, skip objects with in-flight
     tasks, dry-run mode default ON (report-only) until explicitly enabled.
2. Implement planner job: computes plan, records it (audit event + structured
   result), and only when enabled enqueues RESYNC tasks to destinations.
3. API: staff-ADMIN endpoint to preview a plan (dry-run) and optionally
   apply it; both audited. Follow `storage-replication-routes.ts` patterns.
4. Tests: two-node fixture with skewed sizes → dry-run proposes moves off the
   hot node and enqueues nothing; apply mode enqueues RESYNCs; drained node
   excluded; per-run cap respected.
5. Record the outcome in `../worklog.md`.

## Acceptance criteria

- Dry-run is the default and provably side-effect free in tests.
- Apply path reuses existing verified replication; no new wire protocol.
- Typecheck/lint PASS; suites PASS on disposable DBs.

## Out of scope

- Source-copy deletion / tiering lifecycle (needs prompt 22 semantics).
- Multi-source topology (prompt 24).
