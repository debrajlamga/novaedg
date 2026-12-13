# Prompt 28 — M30 Phase 4: alert delivery + centralized logs 🔒 BLOCKED (after prompt 26)

## Context

Roadmap: "M30 Phase 4 alert delivery and centralized logs — NOT_IMPLEMENTED.
Alert rules and local metrics exist; Alertmanager delivery and queryable
NOVAEDGE-operated centralized logs do not." App alerting (prompts 01/02/21)
covers product signals; this prompt covers infrastructure alerting delivery
and log aggregation.

Read first: `monitoring/alerts.yml`, `monitoring/prometheus.yml`,
`apps/api/src/logger.ts`, `apps/api/src/metrics.ts`,
`docs/M21_OBSERVABILITY.md`.

## Task

1. Alertmanager (or equivalent) in monitoring profile: routes Prometheus
   alerts → webhook receiver (reuse prompt-01 signing pattern) and/or email
   (prompt 23 domain). Inhibition/silence rules documented; test alert
   delivered end-to-end with evidence.
2. Centralized logs: ship structured logs from api/worker/proxy/smtp to an
   operator-controlled store (choose: Loki/ELK/vector — decide in a short
   design note with retention + cost bounds). Redaction parity with
   `app.ts` logger redact paths is mandatory (no secrets in central store).
3. Dashboards: Grafana provisioning for service + host + queue panels;
   alert links deep-link to logs/incidents.
4. Retention/cost guardrails: per-service retention days, size caps,
   cardinality limits (ties to registry NE-0099).
5. Runbook updates + WORKLOG.

## Acceptance criteria

- Test infrastructure alert reaches a human-visible channel (recorded).
- Log search finds a known request ID across services within retention.
- Secret-redaction spot-check passes on stored logs.

## Out of scope

- Tracing (separate decision). Third-party SaaS log ingestion of customer
  payloads (privacy review required first).
