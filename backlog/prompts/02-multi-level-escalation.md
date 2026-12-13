# Prompt 02 — Multi-level alert escalation tiers (L3-06) ✅ DONE 2026-12-13

> Status: implemented. Record of what was built; see `../worklog.md`.

## Original task

Escalation was single-level: `escalationLevel` incremented once per incident
and never again (`escalatedAt: null` filter). Add configurable tiers so an
unacknowledged incident keeps escalating (e.g. L1 at 60m, L2 at +30m, L3 at
+30m) without breaking existing single-level rules.

## What was implemented

- Pure helper `dueEscalationLevel(input, ageMinutes)` in
  `apps/api/src/alerting.ts`:
  - Level 1 due at `escalationAfterMinutes`.
  - Each further level due one `escalationIntervalMinutes` later
    (default: reuse `escalationAfterMinutes`).
  - Cap = `escalationLevels` (default/NULL = 1 → legacy behavior).
- `escalateDueIncidents` rewritten: candidates are FIRING/ACKNOWLEDGED
  unresolved incidents (no `escalatedAt` filter); due level recomputed from
  age; inside per-rule advisory-lock transaction the incident jumps to the
  highest due level; repeat passes no-op (idempotent). ESCALATION
  notifications (email + webhook) fire per level advance.
- Schema/migration `20261228090000_alert_escalation_levels`: additive
  nullable `AlertRule.escalationLevels`, `AlertRule.escalationIntervalMinutes`.
- API (`alerting-routes.ts`): both fields on platform + organization rule
  create/update bodies (levels 1–10, interval 1–10080, nullable to clear);
  exposed by `serializeRule`.
- Tests: 3 unit tests in `alerting.test.ts` (legacy default, tier math,
  interval defaulting). Combined unit run 27/27 PASS at implementation time.

## Verify / repair

```sh
cd apps/api
npx tsc -p tsconfig.test.json
node --test --test-concurrency=1 .test-dist/alerting.test.js
```

DB proof: prompt 03 (existing "escalation fires once" integration test must
still pass with default single-level rules; add a tiered-rule subtest there
when re-running). On-call rotation / per-tier recipient lists remain future
work — tiers currently re-notify the same recipients + webhook.
