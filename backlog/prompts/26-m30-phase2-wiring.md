# Prompt 26 — M30 Phase 2: email/monitoring/backup production wiring 🔒 BLOCKED (after prompt 25)

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

Roadmap: "M30 Phase 2 email/monitoring/backup wiring — NOT_IMPLEMENTED
(production profile). Depends on Phase 1 and valid sender-domain/DKIM test
fixtures. Must deliver real local-MX acceptance..." Local components exist
(SMTP submission server, Prometheus/Grafana, age-encrypted backup); the
production *profile* wiring does not.

Read first: `docs/M30_IMPLEMENTATION_ROADMAP.md` Phase 2,
`deploy/systemd/`, `deploy/env/`, `monitoring/` configs, `backup/` scripts,
`docs/M22_BACKUP_DISASTER_RECOVERY.md`, prompt 23 (sender domain).

## Task

1. Production native profiles: smtp service with TLS cert files,
   monitoring stack (Prometheus/Grafana/blackbox) on internal network only,
   backup agent with WAL archiving to the approved target (prompt 20 policy).
2. Real local-MX acceptance: mail accepted by submission server → queued →
   delivered to local MX fixture → DKIM verifies. Record evidence.
3. Alert delivery path: Prometheus alert rules → Alertmanager (or documented
   alternative) → webhook/email (prompts 01/21) proven with a test alert.
4. Backup: scheduled base backup + WAL archive + restore drill into a fresh
   disposable cluster; PITR to a chosen timestamp verified by row counts.
5. Runbooks updated (`docs/M25_DEPLOYMENT_RUNBOOK.md`); WORKLOG entries.

## Acceptance criteria

- End-to-end mail, alert, and restore proofs on the production profile.
- No service exposed beyond documented ports/networks (inspect evidence).
- Rollback per service documented and spot-checked.

## Out of scope

- Off-site target provisioning (prompt 29). Public deliverability reputation
  building (SPF/DKIM/DMARC done in prompt 23; IP warming is operations).
