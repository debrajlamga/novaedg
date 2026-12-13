# Prompt 29 — M30 Phase 5: off-site backup/restore proof 🔒 BLOCKED (after prompt 25)

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

Roadmap: "M30 Phase 5 NOVAEDGE-operated off-site backup/restore —
NOT_IMPLEMENTED (off-site). M22 local encrypted base/PITR restore is VERIFIED
for disposable fixtures; no remote/off-site target or restore proof."
Local backup works; off-host survival is unproven.

Read first: `backup/restore.md`, `backup/compose.yml`,
`apps/api/scripts/archive-wal.sh`, `apps/api/scripts/restore-wal.sh`,
`docs/M22_BACKUP_DISASTER_RECOVERY.md`, prompt 20 (endpoint policy).

## Task

1. Provision off-site target per prompt-20 policy (NOVAEDGE-operated host or
   approved endpoint): encrypted (age) base backups + WAL archive shipped
   automatically; keys held separately from backup data (document custody).
2. Restore drill **from the off-site copy only** onto a clean host:
   base restore → WAL replay to timestamp → integrity checks (row counts,
   spot hashes) → app boot smoke. Time the drill (RTO evidence).
3. Failure drill: primary host "lost" (VM destroyed) → restore completes
   without touching primary storage.
4. Retention + verification automation: scheduled restore-verification job
   (monthly minimum) with alerting on failure (prompt 28 channel).
5. Runbook + WORKLOG; roadmap Phase 5 status updated with evidence.

## Acceptance criteria

- Off-site restore proven twice (initial + one scheduled verification).
- RPO (WAL lag) and RTO (drill duration) measured and recorded.
- Backup encryption keys demonstrably separate from backup data.

## Out of scope

- Cross-region replication (prompt 27 HA is separate). Backup of object
  storage bodies (needs its own design — note as follow-up if required).
