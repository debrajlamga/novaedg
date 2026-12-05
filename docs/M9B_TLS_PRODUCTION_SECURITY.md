# M9B — TLS Production Security & Reliability Hardening

## Status and scope

**PASS — Local Security Acceptance.** M9B hardening and both consecutive local
quality gates passed. M9 remains externally unverified. This
report records local implementation and test evidence only. M9A's missing public
domain, DNS/challenge infrastructure and proxy synchronization remain external
blockers. No staging certificate issuance, public TLS activation, production
ACME use, deployment or HSM/KMS integration is claimed.

## Security implementation

### ACME trust and endpoint policy

- ACME directories are restricted to supported staging provider URLs. Production
  and arbitrary tenant-controlled directories are rejected.
- ACME requests use HTTPS with Node's maintained trusted CA set and hostname
  verification, TLS 1.2 minimum, redirects disabled, and proxy-environment
  routing disabled.
- Requests are constrained to the approved provider host and port. DNS lookup
  rejects empty, private, loopback, link-local, reserved or mixed public/private
  address answers before connection.
- No custom root certificate or arbitrary trust configuration is exposed.
  Node's maintained CA set allows normal trust-store updates/rotation without
  pinning a single certificate.
- The ACME operations API reports `NOT_VERIFIED` until a real provider
  connection has been established.

### Encryption and key custody

- AES-256-GCM encrypts ACME account keys, certificate PEM/private-key material,
  and persisted HTTP-01/DNS-01 challenge secrets. Each encryption uses a
  cryptographically random 12-byte nonce and a 16-byte authentication tag;
  tampering and missing key versions fail closed.
- Encrypted records store a key-version number. Legacy `CERTIFICATE_MASTER_KEY`
  is version 1; `CERTIFICATE_KEYRING_JSON` plus
  `CERTIFICATE_ACTIVE_KEY_VERSION` supports multiple distinct 32-byte keys.
- Startup rejects malformed key configuration and requires an encryption key
  when ACME TLS is enabled. There is no plaintext fallback.
- A provider-independent key interface allows a future approved KMS/HSM
  adapter; the current provider is environment-injected and no KMS/HSM is
  connected or claimed.
- Key rotation is a bounded, paginated, transaction-per-batch workflow with
  source/target version progress, advisory-lock serialization in the CLI,
  explicit database-name confirmation, failure persistence, restart/resume,
  and a final decryptability verification pass. Failed verification cannot
  leave a rotation marked complete. The old key is not deleted automatically.
- Keep all old and new key versions configured through successful completion
  and verification. Retire an old key only after confirming the completed
  target matches the active key version and retaining a secure recovery copy.
  The CLI refuses `novaedge_m2_dev`.

### Proxy TLS runtime

- The proxy runtime decrypts only within its trusted process boundary and uses
  temporary in-memory Buffers. It validates certificate-chain signatures and
  trust anchoring against Node's maintained root set, validity dates, SAN
  coverage for all expected hostnames, fingerprint metadata and certificate/key
  matching.
- It creates the complete replacement SNI context map before swapping runtime
  state. Validation/reload errors preserve the last-known-good contexts.
- Runtime acknowledgement remains required for activation; a database status
  alone is not activation evidence. Existing generation/hash/fingerprint
  checks reject stale or mismatched runtime state.
- The HTTPS listener sets TLS 1.2 minimum, a bounded handshake timeout and
  HTTP/1.1 ALPN. HTTP/2 and HTTP/3 are not implemented or claimed.
- Buffer clearing is best effort. This project does not claim guaranteed
  JavaScript/runtime memory erasure.

### Lifecycle and diagnostics

- Rotation and worker status are persisted. Renewal worker state distinguishes
  disabled, unobserved, stale, degraded and healthy states; key rotation shows
  persisted progress and reports a target-version mismatch instead of presenting
  a historical completion as current.
- TLS operational diagnostics are authenticated and organization-scoped.
  Certificate counts and failures are filtered by organization. API responses
  omit account private keys, certificate private keys and ciphertext.
- Existing lifecycle work retains bounded retries, lease recovery, renewal
  concurrency protection, safe challenge expiration/cleanup and preservation
  of an active certificate until replacement activation.
- Lifecycle email hooks send only through configured SMTP and record success
  only after provider delivery succeeds. No SMTP provider was configured or
  delivery exercised in this verification. Staff-support metadata is
  compatibility-only; no support/ticketing system is claimed.

## Verification evidence

### Focused and integration tests

Latest local results:

| Check | Result |
|---|---:|
| Focused TLS/ACME/proxy suite | 92 passed, 0 failed, 0 skipped |
| Full API suite | 170 passed, 0 failed, 0 skipped |
| Web test suite | 10 passed, 0 failed, 0 skipped |
| API/Web typecheck | Passed |
| API/Web ESLint | Passed |
| Prisma schema validation | Passed |
| Compose configuration | Passed |
| `npm audit --audit-level=low` | 0 vulnerabilities |

Focused coverage includes AES-GCM tamper rejection and nonce variation, keyring
validation, fail-closed startup, ACME endpoint/redirect policy, public DNS
filtering, certificate chain trust/SAN/validity/key-match checks, SNI
replacement rollback, DNS-01 cleanup and HTTP-01 expiration/rate limiting.
The database-backed API suite includes tenant authorization and key rotation
failure/resume/re-verification. It does not create an external ACME order.

### Database safety

Tests ran against a fresh PostgreSQL 16 disposable container on loopback with
separate databases `novaedge_m9b_verification` and
`novaedge_m9b_verification_test`. Both `current_database()` results were
verified before use, both database names were distinct, and all 23 migrations
were applied and reported up to date. No migration/test was run against
`novaedge_m2_dev` or the configured development database.

### Authenticated dashboard

An authenticated local user created an organization, opened the real TLS
dashboard and queued an ACME account against the isolated database. The page
showed persisted `PENDING` account status, encryption configured with key
version 1, worker disabled, and provider connection `NOT_VERIFIED`. This was a
local account-record/API exercise only, not a live ACME registration.

Document/body widths were checked at 360, 390, 768, 1024, 1440 and 1920 pixels;
no horizontal overflow was observed. No public certificate, issuance/history,
runtime activation, replacement, revocation or live SMTP delivery was exercised
in the browser.

## Final quality gates

Gate #1 and Gate #2 both passed consecutively, with no source changes between
them. Each gate ran:

- Prisma schema validation and deploy/status checks against both identity-checked
  disposable databases; each reported the schema up to date.
- Complete `npm run check`: API typecheck/lint/tests and Web typecheck/lint/tests,
  followed by API/Web production builds. API tests passed 170/170, Web tests
  10/10, and the Web build generated all 78 routes.
- Explicit Proxy/TLS/ACME regression suite: 92/92.
- Docker Compose configuration validation.
- `npm audit --audit-level=low`: zero vulnerabilities.

No tests were skipped. Gate #1: **PASS**. Gate #2: **PASS**. The report's local
acceptance does not imply external ACME verification, public deployment or
production readiness.

## Remaining limitations

- M9A remains blocked: no controlled public domain/DNS ownership, public
  challenge reachability or proxy synchronization configuration is available.
- No ACME staging account registration, challenge validation, order, issued
  certificate, fingerprint, public TLS handshake or public runtime activation
  is claimed.
- No SMTP delivery, provider-managed DNS challenge adapter, KMS/HSM custody,
  HTTP/2, HTTP/3 or public deployment is claimed.
- Keep M9 overall externally unverified until M9A succeeds. Do not start M10.

## Final verdict

**PASS — Local Security Acceptance.** The implementation, focused regressions,
authenticated dashboard/responsive checks, and both complete local gates passed.
M9A external issuance/activation remains blocked and unverified; this verdict
does not claim public or production readiness.
