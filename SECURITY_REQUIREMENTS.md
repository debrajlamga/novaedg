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

## M14 Advanced Firewall

- Use only `request.socket.remoteAddress` as firewall source identity. Do not
  trust `X-Forwarded-For`, `Forwarded`, or similar headers unless a separate
  authenticated trusted-proxy configuration is verified.
- Validate IPv4/IPv6 addresses and CIDRs safely. Reject malformed, ambiguous,
  duplicate, conflicting or out-of-range rules and bound policy/rule counts.
- Evaluate in deterministic priority order. Expired rules are inactive;
  scheduled rules are inactive until their start time.
- Run DDoS → Bot Management → Advanced Firewall → rate limiting → WAF →
  cache → origin. A firewall block prevents cache lookup and origin forwarding.
- Persist HMAC-derived source hashes and redacted rule/network metadata only.
  Never store raw source IP addresses, forwarded headers, cookies or credentials.
- Require tenant isolation, server-side RBAC, audit logging, version history,
  rollback, eligible-hostname checks and matching runtime generation/hash
  acknowledgement for ACTIVE status.
- ASN and GeoIP enforcement remain unavailable until genuine, freshness-
  bounded, authoritative datasets/providers are integrated with safe updates
  and rollback. Never manufacture country, region or ASN values.

## M14.1 Database incident safeguards

- Never run Prisma migration or database-test commands without an explicit
  disposable `TEST_DATABASE_URL`, matching `TEST_DATABASE_NAME` ending in
  `_test`, and expected PostgreSQL `TEST_DATABASE_SYSTEM_IDENTIFIER`.
- Reject development/production/unknown names, non-loopback migration targets,
  missing identity values and a conflicting `DATABASE_URL`. Do not fall back
  to `DATABASE_URL`; pass only the explicitly verified test URL to Prisma.
- Immediately before migration, connect with server-enforced read-only mode
  and verify `current_database()`, PostgreSQL system identifier and
  `default_transaction_read_only`. Print only sanitized identity.
- The migration wrapper permits only `migrate deploy` and read-only
  `migrate status`. Do not restore, roll back, reset, truncate or otherwise
  modify the incident development database without explicit authorization.
- M14.1 confirmed 20 successful incident-window migrations through M14,
  schema changes, and six baseline WAF records inserted by the M10 migration.
  There is no before-state proving whether any other pre-existing data was
  affected. Preserve this limitation; do not claim the development database
  is safe or recovered.

## M14.2 backup discovery and recovery assessment

- Keep all original-database inspection read-only. Verify the database name
  and PostgreSQL system identifier and require
  `default_transaction_read_only=on` before querying it.
- The M14.2 inspection found no accessible PostgreSQL dump/archive, configured
  project backup provider, backup service or local WAL archive. The database
  reports `archive_mode=off`; `pg_stat_archiver` reports zero archived WAL.
- Two Coolify backup volumes could not be enumerated because their host data
  paths denied access. Do not infer their contents or provenance and do not
  inspect them through elevated privileges without explicit authorization.
- No verified backup was suitable for isolated restore or comparison. No
  clone or recovery operation was performed. The recommendation remains
  **INSUFFICIENT EVIDENCE** until authorized backup metadata or an authoritative
  source is available.
- Preserve the M14.1 migration wrapper and its mandatory explicit URL/name/
  system-identifier checks. Do not run any migration, rollback, reset, restore,
  truncate or other write against `novaedge_m2_dev`.

## M14.3 Coolify backup-volume evidence

- Inspect the Coolify backup volumes through a read-only mount only. Do not
  change volume contents, host permissions, ownership, Docker or Coolify
  configuration.
- M14.3 confirmed both named local volumes and their Coolify backup-storage
  mount paths. A non-root, network-isolated helper with read-only mounts found
  zero files, directories or bytes in each volume; no database backup or WAL
  candidate was present to validate or restore.
- No disposable PostgreSQL environment was created because there was no
  candidate backup. Do not infer that application data was preserved or lost
  from the empty volumes. The original development database was not accessed
  or modified during this volume inspection.
- Recovery is unavailable from the identified local sources. An unconfigured
  external or manual copy cannot be ruled out; verify any newly supplied
  candidate independently and restore only to a newly verified isolated
  database. Never restore to `novaedge_m2_dev` without separate explicit
  authorization.

## M14.4 External backup and incident disposition

- Do not access external backup accounts without an existing authorized
  read-only connector or configuration. Never guess credentials or create
  backup resources. Record when a Coolify destination or external account
  cannot be inspected.
- M14.4 found `BACKUP_ENABLED=false`, an unset provider/retention, no backup
  service in Compose, no repository backup job, no configured standard
  object-storage/backup client, no NAS mount, and PostgreSQL `archive_mode=off`.
  The system `dpkg-db-backup` timer is for OS package state, not NOVAEDGE.
- Coolify's authenticated backup-destination settings were not accessible
  through an authorized read-only path. Empty local backup volumes do not
  prove that no remote destination exists.
- The incident's application-data impact remains **UNKNOWN / INSUFFICIENT
  EVIDENCE**. Current row counts are not a pre-incident baseline. The M14.4
  recovery recommendation is **RECOVERY UNAVAILABLE from inspected/accessed
  sources**, not absolute impossibility. Keep the incident unresolved and do
  not claim data loss, data preservation, database safety or recovery.
- The M14.1 fail-closed migration wrapper remains mandatory. Missing explicit
  test-target configuration and a conflict with `DATABASE_URL` must stop
  before Prisma. Do not run any migration or write against
  `novaedge_m2_dev`; any restore candidate must first be verified and tested
  only in a uniquely identified disposable PostgreSQL environment.

## M14.5 Database target and migration safeguards

- Prisma config must not load `.env` to select a datasource. `TEST_DATABASE_URL`
  is never silently ignored; test operations require a unique disposable
  database name containing `TEST_DATABASE_RUN_ID`, explicit URL/name/host/port,
  PostgreSQL system identifier, `TEST_DATABASE_ENVIRONMENT=test` and
  `TEST_DATABASE_DISPOSABLE=true`. Conflicting application, development or
  production target configuration fails closed.
- The test migration and integration-test wrappers verify the actual database
  name, selected server address/port, PostgreSQL system identifier and read-only
  state before starting Prisma or test work. Only then is the validated URL
  pinned into a child environment. `.env` is not a fallback or override.
- `npm run db:deploy`, `db:migrate` and `db:status` use the test-only safety
  wrapper. `npm run db:diff` requires a separately verified run-specific
  disposable shadow database. Direct Prisma `migrate` commands without a
  matching wrapper marker and all direct `prisma db` commands are blocked.
  `migrate dev`, `reset`, `resolve`, `db push`, `db pull` and `db execute` are
  not supported through this workflow.
- Development and production migrations use separate wrappers and explicit
  target identities. They require a matching `NODE_ENV`/deployment environment
  and explicit authorization flags. Their target URL must match the application
  database identity; no `.env`-selected fallback is accepted.
- Database-backed test suites run through a preflight runner. Workers verify
  their own target before writes, and destructive fixture cleanup repeats the
  identity check immediately before deletion or truncation. Test and migration
  logs redact PostgreSQL URL credentials.
- TLS key rotation is treated as a database-writing maintenance operation:
  it requires an explicitly authorized matching database name, host, port,
  PostgreSQL system identifier and deployment environment. It rejects
  `novaedge_m2_dev` before opening a database connection.
- M14.5.1 verification used a fresh PostgreSQL 17.12 instance with a run-
  specific volume/network, unique test and shadow databases, and a loopback-
  only published port. Read-only preflight verified database name, host, port,
  server address, PostgreSQL system identifier, test environment and
  disposable designation before migrations and test execution. The guarded
  wrapper applied 30 migrations; API tests passed 218/218 with no skips.
  A cleanup regression confirmed destructive cleanup stops on a mismatched
  system identifier.
- The M14.5.1 guarded Prisma schema diff failed on actual schema/migration
  drift; do not treat successful migration status as proof that Prisma schema
  and migration history are equivalent. Gate #1 therefore failed and Gate #2
  was withheld. Docker builds and npm audit were additionally blocked by
  package/container registry network resolution or connection errors. These
  environmental failures were not bypassed.
- Safe local workflow: provision a unique disposable PostgreSQL test database
  per run; read its system identifier from a read-only identity query; export
  matching `TEST_DATABASE_*` metadata and set `DATABASE_URL` to the same test
  target or leave it unset; then use `npm run db:deploy`,
  `npm run test:database-safety`, or the guarded API test scripts. Do not run
  raw `prisma migrate` or `prisma db` commands.
- Preserve the M14 application-data impact as **UNKNOWN / INSUFFICIENT
  EVIDENCE**. These safeguards prevent future ambiguous selection; they do not
  recover or establish the pre-incident data state. M14.5.1 did not contact or
  modify `novaedge_m2_dev`; M15 remains unstarted.
