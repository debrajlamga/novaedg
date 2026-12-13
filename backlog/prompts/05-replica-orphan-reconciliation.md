# Prompt 05 — Replica orphan/drift reconciliation (L6-03)

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

Phase 6 Step 6 (`NOVAEDGE_PHASE6_STEP6_REMAINING_LIMITATIONS.md` L6-03):
"No orphan sweep for replicas. Replica-side objects without tasks (e.g. from
manual writes) are not reconciled." Step 7 partially addressed missing/
corrupt/stale replicas via audit, but **extra** objects on a replica (no
matching task/DB row) are still invisible.

Read first: `apps/api/src/storage-replication.ts`,
`apps/api/src/storage-reliability.ts` (audit/resync), `apps/api/src/native-object-store.ts`
(directory layout + `readMetadataFile`), `apps/api/src/storage-health.ts`
`detectOrphanBodies` (the source-side pattern to mirror).

## Task

1. Add a bounded replica orphan sweep to the storage reliability audit path:
   - Enumerate replica native objects (bounded walk, same
     `ORPHAN_WALK_LIMIT` discipline as source sweep; skip symlinks).
   - An object is an orphan if its `nativeObjectId` has no completed/
     in-flight replication task for that node AND no source `StorageObject`
     row expecting it on that node (use existing task tables — inspect
     `StorageReplicationTask` schema before designing the query).
   - Record findings (new kind or existing reliability finding channel —
     follow the Step 7 audit pattern); **never auto-delete** replica bodies.
2. Expose counts via existing storage-health/replication APIs if a natural
   surface exists; otherwise add to the reliability audit result only.
3. Tests (integration, disposable DB + two local storage-node processes or
   the existing multihost harness — reuse `storage-multihost.integration.test.ts`
   fixtures): write a replica-only object directly via node store API →
   sweep flags it; normal replicated object → not flagged; tombstoned
   replica object → not flagged as orphan.
4. Record the outcome in `../worklog.md` (the old per-step limitations files were removed in the 2026-12-13 cleanup).
   note) and `../worklog.md`.

## Acceptance criteria

- Orphan replica objects detected in test; zero false positives on healthy
  replicas; sweep bounded and read-only.
- Typecheck/lint PASS; relevant suites PASS on disposable DBs.
- No change to replication protocol wire format.

## Out of scope

- Auto-deletion/quarantine of orphans (operator decision).
- Multi-source topology (prompt 24).
