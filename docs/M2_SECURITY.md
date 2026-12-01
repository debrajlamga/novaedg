# M2 Security Controls

## Status

Controls below are implemented and exercised by local tests unless explicitly
marked unavailable. This is a development security foundation, not an
independent security audit or production-readiness claim.

## Implemented and tested controls

- Argon2id password hashing with bounded input lengths and a minimum password
  policy; password hashes are not returned.
- Short-lived access credentials and rotating, opaque refresh tokens; refresh
  secrets are stored only as hashes, and logout/reuse revokes server-side
  state. Integration tests cover invalid login, refresh rotation/reuse and
  logout.
- HttpOnly, SameSite=Lax cookies; Secure in production; explicit allowed
  origins and an Origin check on unsafe cookie-authenticated requests.
- Cryptographically random API-key secrets, digest-only storage, one-time
  display, explicit scopes, expiry and revocation.
- Zod request/environment validation; parameterized Prisma operations;
  centralized errors with no stack or credential disclosure.
- Authentication rate limiting backed by atomic PostgreSQL counters. Bucket
  keys are digests, not raw client IP addresses. Redis is not configured in
  this environment.
- Per-request IDs, structured logs with credential/header/body redaction,
  secure HTTP headers, and audit records that omit credentials and raw PII.
- CORS origins are explicit; production refuses missing or wildcard
  configuration.
- Server-side organization membership and role checks on every organization,
  project and API-key operation.
- The destructive test suite requires a local `TEST_DATABASE_URL` ending in
  `_test`, distinct from the database named by `DATABASE_URL`; only that
  dedicated test database is cleared by integration tests.

## Operational boundaries

No production secrets, database, mail service, DNS, payment provider or cloud
service is configured. `.env.example` contains placeholders only. Email
verification/password-reset delivery and MFA are unavailable; no endpoints
claim otherwise. Docker container execution and an independent security audit
were not performed. Production readiness, compliance certifications and live
infrastructure protection are not claimed. Browser sessions are intended to
be deployed same-site with the API so SameSite=Lax cookies work as designed.
