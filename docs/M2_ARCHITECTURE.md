# M2 Backend Architecture

## Status

M2 implementation and its stated acceptance criteria are tested locally.
PostgreSQL integration, authentication, authorization, API keys, the API-backed
dashboard and production builds are verified. Docker container startup and a
remote CI run remain unverified; this is not production-readiness evidence.
See [M2_TESTING.md](M2_TESTING.md) and
[DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md) for the evidence and limits.

## Scope and decisions

- Preserve the npm workspaces, public website, M0 health routes, CI and
  container configuration.
- Evolve the native HTTP API into a modular Fastify 5 application, with
  versioned routes under `/api/v1`.
- Use PostgreSQL as the system of record, Prisma for schema access and
  migrations, Zod for request/environment validation, and Argon2id for
  passwords.
- Keep authentication, authorization, organizations, projects, API keys,
  audit events and rate-limit state in the API/database boundary.
- Use the existing Node test runner for continuity with M0 unless a concrete
  integration need justifies a test-runner change.
- Redis is not available in the inspected environment. Authentication rate
  limits use atomic PostgreSQL buckets; Redis is not claimed or required by
  this milestone.
-   Email verification and password reset architecture is documented but no
  delivery endpoints are enabled until a provider is configured. The API must
  not report delivery or verification success without that provider.

## Runtime shape

The API is a modular monolith:

1. Fastify owns HTTP parsing, request IDs, CORS, security headers, logging,
   route registration, error normalization and OpenAPI output.
2. Route modules validate input and call focused auth, organization, project,
   API-key and audit services.
3. Prisma accesses PostgreSQL. Cross-tenant reads/writes first establish a
   membership and role in the database; identifiers from a client are never
   treated as authorization.
4. The web app uses the API over configured origins and receives only
   non-secret response data. Dashboard requests use HttpOnly cookies.

`GET /health/live` remains process liveness. `GET /health/ready` checks the
database and returns unavailable if required persistence is unreachable.

## Authentication and authorization

- Passwords use Argon2id; email addresses are normalized before uniqueness
  checks.
- Short-lived signed access tokens and opaque rotating refresh tokens are set
  as HttpOnly cookies. Refresh-token hashes and revocation state are stored in
  PostgreSQL. Cookies are Secure in production, HttpOnly and SameSite=Lax.
- Unsafe cookie-authenticated requests require an allowed `Origin`; CORS is
  configured from an explicit origin list. Browser clients do not store tokens
  in local storage.
- API keys contain a public identifier and a one-time random secret. Only a
  cryptographic hash is persisted; expiry, revocation and scopes are checked
  on every authenticated request.
- Organization roles are Owner, Admin, Developer and Viewer. Every operation
  checks the membership and the minimum role on the server.
- Organization creation, project/API-key lifecycle changes and security
  events are audited without recording passwords, tokens, API secrets, raw
  request bodies or email addresses.

## Explicitly out of scope

No DNS/CDN/security service, email delivery, MFA, social login, billing,
production deployment, managed Redis, or third-party cloud integration is
created by M2. A successful local API build is not production-readiness
evidence.
