# M13 — Advanced Bot Management

**Status: PASS — Local Bot Management Acceptance.**

M13 adds bounded, transparent Bot Management to the existing proxy runtime.
Classifications express observed request signals; they do not prove that a
client is a person or a bot. No CAPTCHA, challenge flow, public deployment,
production detection accuracy, or universal automation protection is claimed.

## Detection and crawler verification

The detector combines bounded User-Agent/header consistency, endpoint and
method patterns, request frequency and configurable burst timing, request
sequencing, repeated errors, and available session/cookie-presence signals.
It emits `VERIFIED_BOT`, `LIKELY_BOT`, `SUSPICIOUS_AUTOMATION`, `HUMAN_LIKE`,
or `UNKNOWN` with transparent reason and confidence metadata. User-Agent alone
cannot establish a classification.

Known crawler claims are verified through reverse DNS followed by forward
resolution against an explicit approved crawler-domain policy. DNS failures
fail closed for crawler identity. Verification caching, lookup concurrency and
rate are bounded. Local resolver tests validate the protocol and spoof
rejection; they do not establish live search-engine verification.

Per-application and per-hostname policies support ordered `ALLOW`, `LOG`,
`RATE_LIMIT`, and `BLOCK` rules, safe `LOG` defaults, bounded thresholds,
version history, and rollback as a new pending policy version. `RATE_LIMIT`
requires an eligible active M11 source-IP block policy. `CHALLENGE` is not
implemented.

## Runtime order and activation

Request enforcement order is:

**M12 DDoS → M13 Bot Management → M11 rate limiting → M10 WAF → cache → origin.**

Bot checks run before cache lookup, so a cache hit cannot bypass policy.
`BLOCK` returns before cache/origin; `RATE_LIMIT` delegates to M11. Policy
activation is accepted only with an eligible enabled hostname and a fresh
runtime acknowledgement matching the tenant, configuration generation and
runtime configuration hash. Missing eligibility leaves the policy `PENDING`;
database state alone does not establish activation. Runtime acknowledgement
and restart/reconciliation behavior are covered by the existing synchronization
tests and M13 API tests.

## Persistence and privacy

Observed request behavior, redacted enforcement events, expiring mitigations,
policy history and aggregate analytics use PostgreSQL. Source and endpoint
identities are HMAC-derived; raw IP addresses, User-Agent values, cookie values,
authorization data and request bodies are not persisted by Bot Management.
Event aggregation, query sizes, retention/cleanup, per-policy behavior state,
DNS verification cache, and request inspection are bounded. Tenant and
organization-role checks apply to policy mutations and event/analytics access;
mutations are audited.

## Evidence and limits

- Two identical full gates passed consecutively with no code changes between
  them. Each gate passed the API suite 210/210, Web suite 10/10, focused
  proxy/WAF/rate-limit/DDoS/Bot suite 125/125, and dedicated Bot Management
  PostgreSQL integration 1/1, all with zero skips. Typecheck, lint, production
  builds (82 Web routes), Prisma validation, both 29-migration statuses,
  development/production Compose validation and `npm audit --audit-level=low`
  (0 vulnerabilities) passed.
- Authenticated local browser checks used the actual APIs and persisted
  organization, application and policy records. Create, edit, policy history,
  rollback, pending activation without eligible hostnames, activation error,
  empty analytics/events, and Viewer write denial (403) were exercised.
  The Bot Management dashboard had no horizontal overflow at 360, 390, 768,
  1024, 1440 and 1920 px. No traffic or analytics were fabricated.
- Crawler tests exercised forward-confirmed DNS, spoofed claims and DNS failure
  handling with controlled local resolver results. No live search-engine
  crawler verification is claimed. Proxy tests verified block-before-origin,
  pre-cache ordering and M11 rate-limit delegation; database tests verified
  persisted aggregation, expiry and redaction.
- A local application-wide policy stayed `PENDING` because no eligible,
  enabled hostname was configured. No runtime `ACTIVE` state or live runtime
  acknowledgement is claimed from the browser session; generation/hash
  acknowledgement and restart recovery were verified in the local runtime and
  API synchronization tests.
- The first Gate #1 attempt exposed two timing-sensitive proxy test failures
  under parallel execution and wall-clock adjustment. No assertions were
  weakened: the focused suite now runs serially and timeout measurements use a
  monotonic clock. The final two consecutive gates passed.
- The isolated PostgreSQL 17.12 server was verified by database name and system
  identifier (`7715504021401444386`). Both disposable databases were separate
  from `novaedge_m2_dev`; 29 migrations were current. Integration fixture
  residue checks were zero. Only the exact M13 container and its anonymous
  volume were removed after the gates; both were verified absent.
- M12/M12.1 remains HTTP-layer only: no L3/L4 protection or upstream network
  scrubbing; origin concurrency is process-local; representative customer
  traffic has not been validated; and DDoS policy activation remains pending
  without a verified eligible hostname. Local synthetic tests are functional
  evidence only.
- M9A external ACME verification remains pending and unchanged. M14 was not
  started.
