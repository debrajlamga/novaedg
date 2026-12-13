# Prompt 21 — OD-5: Seed default platform alert rules (L3-04) 🔒 BLOCKED (owner thresholds)

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

`NOVAEDGE_PHASE6_STEP3_REMAINING_LIMITATIONS.md` L3-04: "No default rules are
seeded. A fresh deployment has zero rules and therefore zero alerts until
configured. Seed platform defaults only with owner-approved thresholds."
Alerting engine + webhook (prompt 01) + tiers (prompt 02) are ready; only
the rule set is missing.

## Decision needed from owner

Approve thresholds/severities for the proposed defaults (tune numbers, don't
just accept blindly — flap risk R-08):

| Signal (see `alerting-signals.ts` catalog) | Proposed | Severity |
|---|---|---|
| `queue_dead_letter_jobs` | GT 0 | CRITICAL |
| `storage_missing_objects` | GT 0 | CRITICAL |
| `storage_corrupt_objects` (if catalogued) | GT 0 | CRITICAL |
| `storage_disk_percent` | GT 85 (recovery 80) | WARNING |
| `storage_disk_percent` | GT 95 (recovery 90) | CRITICAL |
| `api_process_unavailable` | EQ 1 | CRITICAL |
| `worker_heartbeat_stale` (if catalogued) | GT threshold per heartbeat config | WARNING |

Verify exact signal IDs in `ALERT_SIGNALS` before seeding; drop any that
don't exist rather than inventing signals.

## Task (after approval)

1. Idempotent seed script (`apps/api/scripts/seed-alert-rules.mjs` or a
   `--import tsx` TS script following `queue-worker-auth-cli.ts` pattern):
   upserts by (scope, name); never overwrites operator-edited thresholds
   (skip-if-exists with report).
2. Wire into deployment docs/runbook as an explicit operator step (not auto
   on boot — seeding is a deployment decision).
3. Test: fresh DB → seed → rules listed via API → evaluate fires on synthetic
   breach (existing integration fixtures); re-seed is a no-op.
4. Update L3-04 + `../worklog.md` with approved thresholds.

## Acceptance criteria

- Fresh deployment can reach a firing alert by following the runbook.
- Re-running seed never duplicates or clobbers rules.
- Typecheck/lint PASS.

## Out of scope

- Organization-level default rules (per-tenant product decision).
- Auto-remediation actions.
