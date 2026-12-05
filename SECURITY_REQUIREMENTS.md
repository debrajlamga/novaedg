# Security Requirements and Threat Model

## Threat model
Protect customer accounts, domain control, provider credentials, origin systems, platform infrastructure, billing, telemetry and privileged administration from unauthorized access, misuse and accidental exposure.

## Required controls
- Password hashing using established library and modern parameters.
- Secure session cookies (HttpOnly, Secure in production, SameSite policy), session rotation and revocation.
- MFA for platform admins; encourage/require MFA for organization admins.
- Email verification and reset tokens: random, single-use, short expiry, hashed storage.
- Login, verification, password reset, API and sensitive action rate limits.
- Server-side RBAC and organization membership validation.
- Tenant isolation tests for every resource category.
- CSRF protection appropriate to auth model; CORS allowlist.
- Input schemas, output encoding, safe error responses.
- Parameterized database queries; no unsafe SQL without review.
- Secret management, encrypted provider credentials, key rotation plan.
- Audit log for auth, domain, DNS, proxy, security, billing and admin changes.
- Dependency and container scanning in CI.
- Security headers and CSP reviewed for actual app needs.
- Backups encrypted, access controlled, restore-tested.
- Data minimization, retention and deletion policy.
- Admin access restricted, MFA and least privilege.
- Incident response and vulnerability reporting process.

## DNS / proxy-specific controls
- Origin host validation and resolution on each connection.
- Reject internal/private/loopback/link-local/multicast/reserved addresses and cloud metadata endpoints by default, for both IPv4 and IPv6.
- Prevent DNS rebinding and unsafe redirects.
- Protect config-generation from injection; never execute customer-provided shell.
- Validate proxy config before applying.
- Reload atomically or with safe rollback.
- Protect proxy admin endpoints from public access.
- Limits for request size, timeouts, concurrency and connection count.
- Avoid claiming DDoS capacity without real capacity, upstream mitigation and testing.
- Encrypt ACME account keys, issued certificate PEM and private keys with
  authenticated encryption; keep plaintext out of API responses, logs, manifests
  and acknowledgements.
- Use versioned AES-256-GCM keys with cryptographically random nonces and
  authentication-tag validation. Inject keys through an approved secret
  mechanism; fail closed on missing/invalid keys and never fall back to
  plaintext. Keep old key versions available until re-encryption and full
  verification complete; retire them only through an approved recovery plan.
- Restrict ACME directories to operator-approved HTTPS providers, validate
  server certificates and hostnames against a maintained trusted CA set,
  reject redirects and unsafe DNS answers, and never permit tenant-controlled
  trust roots or production endpoints outside the production issuance gate.
- Decrypt certificate material only in the proxy runtime boundary, validate
  chain signatures and trust anchoring, validity, SAN coverage and key
  matching, then best-effort clear temporary key buffers after secure-context
  creation. Do not claim guaranteed runtime memory erasure.

## M10 Web Application Firewall

- Inspect real proxy requests before cache lookup and origin forwarding.
- Bound URL, header and body processing; never compile arbitrary tenant
  regular expressions or permit user patterns to bypass mandatory controls.
- `CHALLENGE` must remain unsupported until a real secure challenge and
  verification flow exists; never simulate it.
- Store only normalized paths, method, rule/category/action metadata,
  organization/application/hostname, request-correlation ID and justified
  source-IP hashes. Never persist passwords, cookies, authorization/API-key
  headers, private tokens or raw sensitive body content.
- Tenant isolation, RBAC, audit logging, activation acknowledgement,
  deterministic evaluation and fail-safe invalid-policy handling are mandatory.
- Activate certificates only after fresh runtime acknowledgement matches the
  desired generation/hash and certificate fingerprint; retain the last-known-
  good SNI contexts when replacement validation fails.
- Enforce tenant and role checks on certificate lifecycle APIs; require
  Certificate Authority confirmation before persisting revocation.

## M11 Advanced Rate Limiting

- Use database-backed atomic sliding-window and token-bucket operations; never
  rely on process-local production counters. Do not claim multi-node/global
  consistency without independent shared-storage multi-node testing.
- Derive counters from HMAC-protected tenant, policy/version and supported
  identity dimensions; do not persist raw IP addresses, user identifiers,
  API-key identifiers, credentials, cookies, authorization headers or request
  bodies. Do not trust forwarded client-IP headers unless explicit trusted-proxy
  configuration is separately validated.
- Bound policy sizes, active identity cardinality, state cleanup batches and
  event retention. Fail closed when configured enforcement storage is
  unavailable; do not silently bypass a policy.
- Apply API and proxy policies before origin forwarding and before proxy cache
  lookup; a cached response must not bypass enforcement. Proxy policy snapshots
  must be tenant/application/hostname-bound and become ACTIVE only after
  matching runtime acknowledgement. Preserve last-known-good runtime config on
  failed replacement.
- Expose only BLOCK and LOG. Do not claim challenge/CAPTCHA protection without
  a real secure challenge-verification flow. Return 429, Retry-After and
  standards-compatible RateLimit headers without revealing policy identifiers
  or identity data.
- Persist only actual exceeded decisions with redacted paths and bounded
  retention; analytics and event queries must be tenant-isolated. Audit policy
  mutations and enforce server-side organization RBAC.
- Current recovery evidence uses PostgreSQL-backed single-database atomic
  consistency only. Redis/shared-storage distributed/global consistency and
  public-capacity claims are not established.
- DNS/worker and origin-health behavior remains covered by the full disposable
  database API suite and passed in both consecutive acceptance gates.

## M12 DDoS Protection

- Treat the current detector as HTTP application-layer protection only.
  An HTTP reverse proxy must not claim SYN/UDP, packet, connection-establishment
  or upstream network filtering without real host/network telemetry and an
  independently verified enforcement provider.
- Count only requests actually observed by the proxy. Use bounded windows,
  baseline history, configurable thresholds and explicit sensitivity; do not
  create synthetic events, claim absent traffic, or turn a database policy write
  into an ACTIVE state.
- Run DDoS inspection before M11 rate limiting, WAF evaluation, cache lookup
  and origin forwarding. A cache hit must not bypass inspection. Fail safely
  when enabled protection storage or identity derivation is unavailable.
- Derive source identities with a keyed HMAC. Do not persist source IPs, raw
  headers, cookies, authorization/API-key values, passwords or request bodies.
  Keep event fields, cardinality, query sizes, retention and cleanup batches
  bounded.
- Limit per-source mitigations and give them explicit expiry. Emergency mode
  may force only the supported BLOCK action; do not add CHALLENGE without a
  genuine verification flow. Operator overrides must be authorized and audited.
- Enforce tenant and application ownership and server-side RBAC for policy,
  event and mitigation routes. Activate a policy only after the configured
  runtime reports the exact desired generation/hash; reject stale or absent
  acknowledgements and preserve pending/failed states.
- The origin concurrency guard is process-local. Do not describe it as a
  cluster-wide limit. Shared Redis, global rate enforcement, upstream scrubbing,
  Anycast/network firewall rules and protection capacity require separate
  implementations and independent tests.

## M13 Bot Management

- Base classifications on bounded, transparent combinations of request
  frequency/timing, method and endpoint behavior, header consistency, errors,
  and available session/cookie-presence signals. A User-Agent or browser-like
  header is not proof of bot or human identity; do not use invasive
  fingerprinting or collect unnecessary personal data.
- Verify claimed search crawlers using forward-confirmed reverse DNS or a
  documented equivalent, an explicit approved-domain policy, bounded DNS
  concurrency/rate/cache, and fail-safe behavior on lookup errors. Never trust
  User-Agent claims alone.
- Enforce tenant, application and hostname boundaries and server-side RBAC for
  policy, event, analytics and history APIs. Audit policy changes and rollback.
  Actions are limited to `ALLOW`, `LOG`, `RATE_LIMIT`, and `BLOCK`; do not
  simulate CAPTCHA or `CHALLENGE`.
- Run checks in this order: M12 DDoS → M13 Bot Management → M11 rate limiting
  → M10 WAF → cache → origin. Evaluate bot policy before cache lookup. A block
  must not reach cache or origin; delegate `RATE_LIMIT` only to a compatible
  active M11 source-IP policy.
- Persist only bounded, redacted observed events and aggregates. Use
  keyed-HMAC source/endpoint identifiers; do not store raw source IP, User-Agent,
  cookie values, authorization credentials, or request bodies. Bound behavior
  cardinality, DNS caches, query sizes, retention and cleanup.
- Activate policy only when an eligible enabled hostname is present and the
  runtime acknowledgement is fresh and matches tenant, policy generation and
  runtime configuration hash. Stale, empty or database-only state is not
  activation evidence; preserve pending/failed state and last-known-good
  runtime configuration.
- Keep M12.1 boundaries explicit: no global L3/L4 protection or upstream
  scrubbing, process-local origin concurrency, no representative
  customer-traffic validation, and no active DDoS policy without a verified
  eligible hostname. Local synthetic traffic proves functionality only.
- Keep provider integrations behind a narrow, authenticated contract for
  telemetry, expiring mitigation identifiers, reconciliation, expiry and
  removal. No provider implementation or host firewall mutation is authorized
  by this interface.
- Use only the observed socket peer for source identity unless a separately
  authenticated and explicitly trusted proxy chain is configured; never accept
  arbitrary forwarded-IP headers. Bound source cardinality with the fixed
  HMAC-keyed sketch, require adequate baseline/sample counts, and keep source
  concentration observational (LOG-only) except in explicit audited emergency
  mode.
- Slow-request detection currently covers incomplete bodies after headers are
  parsed, not slow/incomplete headers. Do not represent listener timeouts as
  tenant-attributed slow-request events. Keep detector thresholds, learning
  windows, pattern inputs and request inspection bounded; do not learn attack
  windows into the baseline.
- Treat local synthetic traffic as functional test evidence only, not a
  representative customer-traffic baseline or production false-positive
  validation. A policy remains pending until hostname eligibility and a
  matching tenant, generation and runtime-configuration-hash acknowledgement
  are verified.

## Security test cases
- User from organization A cannot access organization B's website, DNS, logs, billing, API keys or exports.
- Non-admin cannot invoke admin routes.
- Expired/revoked session and API key are rejected.
- CSRF/cross-origin behavior is tested.
- DNS record invalid inputs and conflicts are rejected.
- Origin resolver rejects forbidden IPs and re-checks after resolution.
- Redirects cannot escape approved origin policy.
- Provider secret never appears in response, log, error or audit payload.
- Webhooks reject invalid signatures and duplicate events safely.
- Rate-limit behavior is verified.
- Admin privileged action is audited.
