# Prompt 24 — OD-8: Multi-source storage topology (F-01/F-02) 🔒 BLOCKED (design milestone)

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

Blocker audit class F: F-01 multi-source/region topology (L6-01/L7-02),
F-02 multipart part replication (prompt 08 covers F-02). Current validated
scope: **single source** store replicating to registered target nodes;
source-host loss relies on failover reads, not promotion. Multi-source is a
genuine design milestone, not a patch.

Read first: `apps/api/src/storage-replication.ts`,
`apps/api/src/storage-reliability.ts`, `apps/api/src/native-storage-node-runtime.ts`,
`NOVAEDGE_PHASE6_STEP7_ARCHITECTURE_REPORT.md`, `docs/M29_DISTRIBUTED_CACHE_STORAGE.md`.

## Step 1 — Design doc (deliverable before code)

`docs/MULTI_SOURCE_STORAGE_DESIGN.md` must decide:

- Source model: active-passive promotion vs active-active per bucket;
  who owns `generation`/`fencingToken` authority after promotion
  (split-brain prevention: fencing token monotonicity across sources).
- Task routing: source-of-truth registry (DB rows already centralize tasks —
  can multiple writers enqueue safely under advisory locks?).
- Read path: failover reads exist; promotion adds write ownership transfer —
  state machine (SOURCE → CANDIDATE → SOURCE) + operator approval points.
- Conflict cases: concurrent writes to same key on two sources (last-writer
  by fencing token? reject? — pick and justify).
- Migration path from single-source deployments (additive schema only).

## Step 2 — Implementation (only after design review + owner approval)

1. Schema (additive): source registry/ownership columns per bucket/node.
2. Promotion workflow + APIs (staff ADMIN, audited, dry-run first).
3. Two-source test topology (existing multihost harness extended):
   promote B → writes land on B → replicate to A/C; partition A → no
   split-brain writes accepted; heal → convergence verified by hash.
4. Update Step 6/7 limitations (L6-01, L7-02) + `../worklog.md`.

## Acceptance criteria

- Design reviewed; implementation matches it; split-brain test passes.
- Single-source deployments unaffected (existing suites green).
- Typecheck/lint PASS on disposable DBs.

## Out of scope

- Cross-region WAN optimization. Automatic (unattended) promotion.
