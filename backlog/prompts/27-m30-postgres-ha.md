# Prompt 27 — M30 Phase 3: PostgreSQL HA 🔒 BLOCKED (after prompt 25)

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

Roadmap: "M30 Phase 3 PostgreSQL HA — NOT_IMPLEMENTED. No standby, fencing,
promotion/failback, or split-brain drill." Today: single primary. HA claims
require a drilled standby, not config files.

Read first: `docs/M30_IMPLEMENTATION_ROADMAP.md` Phase 3,
`docs/M22_BACKUP_DISASTER_RECOVERY.md` (base backup/WAL foundations to reuse),
`apps/api/src/database.ts` (pool/client wiring that HA must not break).

## Task

1. Design note: standby technology choice (streaming replication + manual
   promotion vs managed service), fencing mechanism (STONITH-equivalent:
   primary must be provably stopped/partitioned before promotion),
   connection-string/DNS failover approach for api/worker/proxy clients.
2. Implement on staging-class hosts (2+ machines or VMs with independent
   failure domains — containers on one host do NOT count, cf. prompt 17).
3. Drills (all recorded with timelines):
   - Primary kill → detect → fence → promote → clients reconnect → writes OK.
   - Split-brain attempt: old primary accepts writes → must be rejected/
     fenced; divergence report produced.
   - Failback: old primary rejoins as standby, catches up, no data loss
     beyond documented RPO.
   - Lag measurement under load (documented RPO evidence).
4. Runbook + WORKLOG; update roadmap Phase 3 status honestly.

## Acceptance criteria

- Promotion/failback drills pass with measured RPO/RTO on independent hosts.
- Split-brain impossible by construction (fencing proven in drill).
- No client code changes required beyond config (or changes tested).

## Out of scope

- Multi-region DB. Automatic failover without fencing proof.
- Production cutover (separate approval).
