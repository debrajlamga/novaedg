# Prompt 08 — Multipart part-level replication (L6-04) — DESIGN FIRST

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

`NOVAEDGE_PHASE6_STEP6_REMAINING_LIMITATIONS.md` L6-04: "Multipart parts not
replicated incrementally. Only committed objects replicate; in-progress
multipart uploads live on the source only. Source loss mid-upload loses
incomplete uploads." This is a protocol change — design approval checkpoint
before implementation.

Read first: `apps/api/src/customer-storage.ts` (multipart initiate/uploadPart/
complete), `apps/api/src/native-object-store.ts` (part storage layout),
`apps/api/src/storage-replication.ts` (task protocol, fencing),
`apps/api/src/native-storage-node-runtime.ts` (node protocol).

## Step 1 — Design doc (deliverable before code)

Write `docs/MULTIPART_REPLICATION_DESIGN.md` covering:

- Part identity on replicas (nativeObjectId derivation for parts — reuse
  `multipartNativeObjectId` pattern; collision analysis vs committed objects).
- Task model: new operation kind vs reuse PUT with part metadata; fencing
  token rules so a stale part write cannot resurrect after abort/complete.
- Abort semantics: replica parts tombstoned on abort (mirror
  `cleanupMultipartParts`); complete semantics: committed object replication
  remains authoritative, parts become garbage-collectable.
- Bandwidth/CPU bounds: per-part size caps already exist
  (`STORAGE_MAXIMUM_OBJECT_BYTES`); define per-upload replication budget.
- Failure modes: source loss mid-upload → resume from replica parts?
  (explicitly decide yes/no; no = simpler, document data-loss window).
- Rollback: feature flag/env to disable part replication; old nodes ignore
  unknown task kinds safely (verify current executor behavior).

## Step 2 — Implementation (only after design review)

1. Enqueue part replication tasks on part commit (same transaction pattern
   as object PUT tasks in `commitObject`).
2. Node executor: verified part write with generation fencing.
3. Abort/complete cleanup on replicas.
4. Tests: multi-part upload with source killed mid-upload (process-level,
   reuse multihost harness) → parts present on replica; abort → replica
   parts tombstoned; complete → object verifies on replica; stale part
   replay rejected.
5. Record the outcome in `../worklog.md`.

## Acceptance criteria

- Design doc reviewed (owner or recorded self-review with risks listed).
- Integration tests prove the four scenarios above on disposable infra.
- Typecheck/lint PASS; no regression in existing replication suites.

## Out of scope

- Cross-region multipart (prompt 24). Changing committed-object replication.
