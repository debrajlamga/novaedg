# M11 — Advanced Rate Limiting

## Status: PASS — local rate limiting acceptance

M11 adds organization-owned policies, PostgreSQL-backed sliding-window and
token-bucket state, API and reverse-proxy enforcement, persisted exceeded
events, and an authenticated dashboard. Do not infer completion from the
presence of the endpoints or schema: the additive migration has not been
applied or exercised against a verified disposable database in this work
session. M9A ACME public verification remains pending and unchanged.

## Implemented locally

- `RateLimitStorage` separates the engine from its current PostgreSQL provider.
  Identity keys use HMAC-SHA-256 over tenant, policy/version and selected
  identity dimensions; raw IPs, user IDs and API-key IDs are not persisted.
- Sliding-window operations serialize by policy-derived key using a PostgreSQL
  transaction advisory lock, count timestamps within the configured window,
  and record each request. Token-bucket state uses an atomic PostgreSQL
  `INSERT ... ON CONFLICT DO UPDATE`, timestamp-based refill and one-token
  consumption. PostgreSQL is the shared source of truth for workers using the
  same database; this provides single-database atomic consistency, not a tested
  multi-node Redis/global consistency claim.
- Organizations can create at most 500 policies; each policy has at most
  5,000 active identity keys, and configured request limits/bucket capacities
  are capped at 10,000. Rejected sliding-window requests do not add another
  stored hit. Request-state and event-retention cleanup delete bounded batches. Rate-limit request
  processing uses database time. A database/storage error fails closed with a
  safe 503 rather than silently bypassing configured enforcement.
- Policy APIs require an authenticated session, organization membership and
  elevated roles for mutations. Application and hostname ownership are checked;
  configuration changes are audited. API application-level policies can be
  active directly. Proxy policies are delivered through immutable application
  snapshots and are marked ACTIVE/FAILED only from runtime synchronization
  acknowledgements.
- API policies run before route pre-handlers and only apply with an authenticated
  organization context (API-key organization, explicit organization parameter,
  or owned application). Existing sensitive-route limiters remain in place.
  Fastify `trustProxy` remains disabled, so client IP comes from the socket.
- Proxy policies execute before WAF, cache lookup and origin forwarding. An
  unavailable configured storage provider produces 503; BLOCK produces 429
  and does not forward the request. Runtime policy snapshots reject
  cross-organization/application/hostname associations and unsupported
  user/API-key proxy identities.
- BLOCK/LOG are implemented. CHALLENGE is not supported. Events contain
  tenant/application/host, policy/version, scope/action, exceeded limit,
  remaining count, correlation ID, method and normalized path; query strings
  are removed and likely credential, email and high-entropy path segments are
  redacted. Credentials, headers, source IP and request bodies are not stored.
- Authenticated APIs provide policy CRUD, explicit application activation,
  event pagination/filtering and bounded-period aggregate analytics. Dashboard
  values are fetched from these APIs; the dashboard offers policy creation,
  enable/disable, removal, activation and event history.

## Response headers

- `RateLimit-Limit`: configured request limit (sliding window) or bucket
  capacity (token bucket).
- `RateLimit-Remaining`: integer capacity available immediately after the
  current request; never below zero.
- `RateLimit-Reset`: seconds from the response until the sliding window expires
  or a token bucket is fully replenished.
- `Retry-After`: emitted for BLOCK responses, in seconds, rounded up and at
  least one second. For token buckets it is time until the next token is
  available; for sliding windows it matches the earliest active request's
  expiry.

The existing fixed-window API limiter also emits these headers. Policy IDs and
identity material are not included in responses.

## Verification and consistency limits

- Focused Proxy/WAF/rate-limit unit and runtime tests: 102 passed, 0 failed,
  0 skipped before the latest edits; new proxy tests prove blocked requests
  do not reach the origin and limits run before cached responses.
- Engine unit tests cover opaque stable key derivation, missing identity
  handling, storage delegation and event-path redaction. These are not a
  substitute for real PostgreSQL concurrency/algorithm tests.
- API, authorization, event, migration-application, worker acknowledgement,
  restart recovery and dashboard browser acceptance require database/runtime
  integration and remain unverified.
- The disposable PostgreSQL database identity was verified:
  `novaedge_test` at `127.0.0.1:55432`, PostgreSQL 17.12 and system identifier
  `7715324695005446178`; all 25 migrations applied/current. Real cross-process
  sliding-window/token-bucket, expiry/refill and bounded-cardinality tests
  passed. A separate guard database also existed only inside the same disposable
  container.
- Authenticated runtime/browser recovery passed: a local-only test hostname and
  origin were enabled only in disposable state, activation reached `ACTIVE v1`
  after runtime acknowledgement, the proxy returned 429 with standard
  `RateLimit-*` and `Retry-After` headers, and the dashboard showed a genuine
  persisted event. Six responsive widths had no document overflow.
- The original DNS/worker and origin-health assertion failures were diagnosed
  as isolation/environment-sensitive; neither remained reproducible after
  creating a fresh verified disposable PostgreSQL database. The exact DNS/worker
  and M8.3 origin-health subtests passed together, the full API suite passed
  185/185, and both consecutive complete gates passed with no source changes.
- The local hostname had no public DNS/ownership proof. M9A external ACME
  verification remains pending. No multi-node/shared-Redis, public deployment,
  load, DDoS or production-readiness claim is made.

## Future shared Redis-compatible provider

Implement another `RateLimitStorage` provider only with a server-side atomic
script/transaction that preserves sliding-window expiration and token-bucket
refill semantics, bounded identity cardinality, cleanup and clear fail-closed
behavior. Compare its conformance tests against PostgreSQL first. Multi-node
consistency must be independently tested before claiming distributed/global
enforcement.
