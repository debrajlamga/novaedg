# M2 Testing and Verification

## Status

M2 verification completed locally on 2026-11-27. The commands and outcomes
below were actually run; the Docker daemon and remote CI remain unavailable.

## Required coverage

- Auth: registration, valid/invalid login, token refresh rotation, logout,
  current-user protection, password validation and rate limiting.
- Authorization: organization roles, project permissions, and denied
  cross-organization reads/writes.
- API keys: one-time secret response, hash-only persistence, scopes, expiry
  and revocation.
- Validation/error handling: invalid payloads, duplicate account, missing
  auth, safe error responses and request IDs.
- Runtime: PostgreSQL migrations, readiness dependency check, OpenAPI output,
  CORS/security headers, API/web builds and existing M0/M1 checks.
- Compose: `docker compose config`; container runtime checks only if Docker
  daemon permissions allow them.

## Environment notes at M2 start

- A dedicated local `novaedge_m2_dev` PostgreSQL database and role were
  provisioned for development. The migration and integration tests use this
  isolated database; no existing customer database was touched.
- Docker daemon access is denied by the socket permissions. Compose file
  validation is possible, but container startup/build was not verified.
- Redis is not installed.
- Integration tests require `TEST_DATABASE_URL`, a local PostgreSQL host and a
  dedicated database name ending in `_test`. The guard rejects `_dev` names
  and a database name matching `DATABASE_URL`. The suite clears its target
  before and after running; never point it at a shared or development database.

## Evidence log

- `npm run check` — passed:
  - API and web TypeScript checks — passed.
  - API and web ESLint — passed with zero warnings.
  - API tests — 11 passed, 0 failed (test-database safety guard, registration,
    password/input validation, login failures, refresh rotation/reuse, logout, protected profile,
    organization roles, project CRUD/archive and tenant isolation, API-key
    lifecycle, CORS/CSRF, throttling, OpenAPI and versioned 404).
  - Web tests — 6 passed, 0 failed.
  - API TypeScript production build — passed.
  - Web production build — passed; Next.js generated 72 static routes/pages,
    including the three dashboard routes.
- `npm audit --audit-level=low` — passed; 0 known vulnerabilities.
- `npm run db:deploy --workspace @novaedge/api` — passed; migration
  `20261127052430_init` is applied and no migration is pending.
- Local API smoke checks — `GET /health/live` returned `{"status":"ok"}`;
  `GET /health/ready` returned `{"status":"ready"}` with PostgreSQL connected.
- `docker compose config --quiet` — passed. Container runtime and remote
  GitHub Actions were not run because Docker socket access is denied and no
  remote run was started.
- Browser verification against the real local API — signup, login/logout,
  organization/project creation, API-key creation/one-time display/hide and
  revocation, and account settings succeeded. The dashboard overview and
  API-key inventory showed real API records and made no infrastructure-service
  claims.
- Responsive browser widths `360`, `390`, `768`, `1024`, `1440` and `1920` —
  dashboard overview, account settings and API-key inventory had no horizontal
  overflow. A mobile overflow caused by the API-key action header was fixed
  and the six-width check was rerun successfully.
- No accessibility audit with assistive technology or independent security
  audit is claimed. Manual browser testing is not a substitute for an automated
  end-to-end suite.
