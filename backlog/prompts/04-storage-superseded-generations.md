# Prompt 04 — Verify superseded generations in integrity scans (L5-03) ✅ code done, DB test pending

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

> Status: code + integration test written 2026-12-13; DB-backed verification
> pending via prompt 03. See `../worklog.md`.

## Original task

`NOVAEDGE_PHASE6_STEP5_REMAINING_LIMITATIONS.md` L5-03: "Deleted generations
not verified. Tombstoned/superseded versions are skipped; their bodies'
integrity is unchecked." Extend integrity scans to cover them honestly.

## Key facts discovered (do not re-derive)

- `StorageObject` rows: `deletedAt` set = tombstoned (all generations of a
  key at delete time); `isLatest=false, deletedAt=null` = superseded but
  rollback-able (`rollbackObject` verifies body on demand).
- `deleteObject` tombstones the **native** object (state DELETED,
  generation+1). Therefore a tombstoned DB row's native body is gone by
  design — body-verifying it would false-positive MISSING_BODY. Correct
  handling: count tombstoned rows, never hash them.
- Superseded rows keep distinct `nativeObjectId`s (per-generation entry
  hash) with STORED bodies — these CAN and must be verified.
- Old scan query already included superseded rows (`deletedAt: null`) but
  reported them indistinguishably from latest rows.

## What was implemented

- `apps/api/src/storage-health.ts`:
  - `IntegrityScanResult` gains `supersededScannedCount`,
    `supersededVerifiedCount`, `tombstonedCount` (persisted per scan,
    resumable across batches like other counters).
  - Findings on superseded rows get detail suffix ` (superseded generation)`.
  - At completion, `tombstonedCount` = count of `deletedAt != null` rows.
  - Orphan sweep unchanged (known-id set already includes tombstoned rows,
    so tombstoned native bodies are not false orphans).
- Schema/migration `20261229090000_storage_scan_superseded_counts`
  (additive counters on StorageIntegrityScan).
- API: scan-history serialization exposes counters
  (`storage-health-routes.ts`).
- Web: scan table in `storage-health-dashboard.tsx` shows
  Superseded (verified/scanned) + Tombstoned columns.
- Test: new subtest in `storage-health.integration.test.ts` — two
  generations of one key → superseded verified ≥1; corrupt superseded body
  → CORRUPT_BODY finding with suffix; delete key → tombstonedCount ≥2 and
  zero findings for those objects in the final scan.

## Verify

Prompt 03 (`safe-test-runner.mjs storage-health`). Typecheck/lint/web tests
passed at implementation time; DB run is the remaining proof.
