# Prompt 45 — Client-side script security monitoring ⏸ DEFERRED (expansion)

## Context

Registry NE-0033 (Expansion, Not Started): client-side script inventory,
change/integrity monitoring, third-party domains, suspicious script alerts,
payment/form page monitoring, CSP management/reporting, allow/block
controls. This is browser-side telemetry (like RUM) — no such pipeline
exists; proxy/API security (M15) covers server-side API behavior only.

## Preconditions

- Analytics pipeline stable (prompts 09/10 done) — script telemetry reuses
  ingestion/rollup patterns, with strict payload bounds.
- Privacy review: script inventory observes customer pages; data-minimization
  statement required before any customer-facing rollout.

## Task outline (when unblocked)

1. Design doc: beacon endpoint + JS snippet (customer-installed), what is
   collected (script URLs, hashes, SRI status, CSP violations via
   Reporting API), sampling/bounds, retention, alert thresholds.
2. MVP: inventory + change alerts for one proxy application; dashboard
   listing scripts by page with first-seen/last-seen and hash history;
   suspicious-change alert via existing alerting (new signals).
3. CSP management: report-only policy builder + violation ingestion;
   enforcement guidance only (browser-enforced, documented as such).
4. Tests: beacon ingestion bounds (size/rate), hash-change detection,
   cross-tenant isolation, alert firing on new third-party domain.
5. Registry NE-0033 + WORKLOG per chunk.

## Acceptance criteria (MVP)

- Installed snippet reports real script inventory; a script change fires an
  alert; no payload data beyond the documented schema is stored.

## Out of scope

- Browser isolation (prompt 40 chunk 4). Payment-page compliance claims
  (PCI scope is a legal determination — never claim without counsel).
