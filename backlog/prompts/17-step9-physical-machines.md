# Prompt 17 — OD-1: Step 9 physical multi-machine validation 🔒 BLOCKED (owner hardware)

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

`NOVAEDGE_PHASE6_STEP9_REMAINING_LIMITATIONS.md`: status
**BLOCKED_PENDING_PHYSICAL_INFRASTRUCTURE**. Three independently accessible
physical machines (Node A/B/C) are unavailable; container/VM substitution is
explicitly prohibited by the Step 9 brief and must not be attempted or
reported as equivalent.

## Unblock conditions (owner provides)

- [ ] 3 physical machines, independent volumes/OS/network identities
- [ ] Independent power control per machine
- [ ] Routed network + firewall scoping + partition capability (tc/netem or
      switch-level)
- [ ] NTP sync; SSH key admin access to Nodes B/C
- [ ] Per-node credentials (≥32 chars, secret-delivered) + TLS certs
- [ ] Node.js 24 runtime + NOVAEDGE code on each node
- [ ] Independence evidence recorded (hostnames, MACs, disk serials)

Full checklist: `NOVAEDGE_PHASE6_STEP9_ARCHITECTURE_REPORT.md` §3.

## Task (once unblocked)

1. Record independence evidence; verify no shared storage/power/network
   single points beyond the documented test topology.
2. Execute Step 9 scenarios §3A–§3G from the architecture report (node loss,
   partition, disk pressure, power-loss durability on disposable host,
   clock skew, TLS-terminated replication, failover reads).
3. Write `NOVAEDGE_PHASE6_STEP9_*` reports in the established format
   (architecture/implementation/performance/recovery/security/test +
   remaining limitations). Honest statuses only — a failed scenario is a
   finding, not a rounding error.
4. Update `../worklog.md` + `docs/status.md`.

## Acceptance criteria

- All §3A–§3G scenarios executed on physical hardware with evidence.
- No capacity/HA claim beyond what the measurements support.

## Out of scope

- Production deployment. Any container-as-physical substitution.
