# Prompt 22 — OD-6: Lifecycle expiration enforcement semantics (R-04) 🔒 BLOCKED (owner decision)

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

`NOVAEDGE_PHASE6_RISK_REGISTER.md` R-04 (Medium, OPEN): "Lifecycle expiration
stored but not enforced." Bucket lifecycle rules exist in schema/API
(`customer-storage.ts`) but nothing expires objects. Enforcement semantics
are a product decision with data-loss consequences.

## Decisions needed from owner

- Expiration action: hard delete vs tombstone-then-purge after grace days?
- Applies to: latest only or all generations? Multipart incomplete uploads?
- Notification: warn owners before first enforcement run? Audit trail shape?
- Interaction with replication DELETE tasks and legal hold (if any).

## Task (after decision)

1. Implement lifecycle worker job (persistent queue, daily): find expired
   objects per rules (bounded batches, cursor), apply decided action through
   existing delete/tombstone paths (reuse `deleteObject` internals — do not
   write a second delete path).
2. Dry-run mode first: report-only run + API preview endpoint (staff ADMIN)
   listing what *would* expire; enable enforcement via env flag.
3. Safety: per-run cap, per-bucket kill switch, audit every action,
   replication DELETE tasks enqueued transactionally (existing pattern).
4. Tests: expired object tombstoned + replicated DELETE; unexpired untouched;
   dry-run changes nothing; cap respected; versioned bucket semantics per
   decision; rollback of a tombstoned-by-lifecycle generation impossible
   (document) or possible (if grace design chosen — test accordingly).
5. Update R-04 + `../worklog.md`; dashboard shows lifecycle state honestly.

## Acceptance criteria

- Enforcement proven in integration test with replicas; dry-run proven inert.
- No object deleted outside decided semantics (test asserts boundary cases).
- Typecheck/lint PASS; storage suites PASS on disposable DBs.

## Out of scope

- Storage-class tiering transitions. Legal-hold features (separate decision).
