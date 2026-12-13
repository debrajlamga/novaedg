# Prompt 25 — M30 Phase 1 acceptance drill 🔒 BLOCKED (owner inputs)

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

`docs/M30_PHASE1_FINAL_REPORT.md`: **PARTIAL_IMPLEMENTATION_ACCEPTANCE_BLOCKED**.
Native deployment exists (systemd units, file-backed secrets, hardened
service settings, health checks; container tooling removed 2026-12-13),
focused tests pass, but acceptance needs owner-controlled inputs that
don't exist yet: real artifact hashes/provenance, resource budgets,
protected secret files, and a full isolated start/inspect drill.

## Owner provides

- Built native artifacts with sha256 hashes for api/web/worker/proxy
  (+ provenance/SBOM if signing is adopted).
- Resource budgets per service (CPU/mem/PID) for the target host class.
- Secret files (DB creds, JWT, DNSSEC master key) via the documented
  file-backed mechanism — never in repo/env commits.

## Task (once inputs exist)

1. Validate native production environment with real inputs:
   `npm run deploy:preflight` (must pass with zero placeholder values;
   secret files mode 0600, artifact paths absolute).
2. Isolated drill on a non-production host/VM: install via
   `deploy/scripts/install-native.sh`, migrate, `systemctl enable --now`,
   verify health endpoints, `systemctl show` resource limits match budgets,
   sandboxing directives active, journald log rotation, secrets absent
   from `systemctl show` environment output.
3. Migration dry-run against a disposable DB copy; rollback drill to
   previous release artifacts (docs/M25 runbook).
4. Write `docs/M30_PHASE1_ACCEPTANCE_REPORT.md` (or update final report):
   exact digests, budgets, drill log, deviations. Status moves only with
   evidence.
5. Update `../worklog.md` + `docs/status.md`.

## Acceptance criteria

- Full stack starts from pinned artifacts on a clean host; unit settings match budgets.
- Rollback to previous release demonstrated.
- No real secrets in any committed artifact.

## Out of scope

- Production cutover (separate approval). HA (prompt 27).
