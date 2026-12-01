# M2 Implementation Tasks

Statuses: **Planned**, **Partially implemented**, **Implemented**, **Tested**,
**Blocked**. "Tested" requires recorded execution evidence and does not imply
production readiness.

| Task | Status | Acceptance / evidence |
|---|---|---|
| Inspect M0/M1 and select the M2 architecture | Implemented | Existing workspace/API/web and blueprint inspected; decisions in `M2_ARCHITECTURE.md` and `DECISIONS.md`. |
| Record database, API, security and test plans | Implemented | `M2_DATABASE_SCHEMA.md`, `M2_API_REFERENCE.md`, `M2_SECURITY.md`, `M2_TESTING.md`. |
| PostgreSQL schema, migrations and readiness | Tested | `20261127052430_init` applied; no pending migrations; PostgreSQL integration tests and live readiness pass. |
| Auth, refresh rotation, logout and protected identity | Tested | Argon2id; registration/login/refresh/reuse/logout/me, validation and rate limits covered by API tests. |
| Organization roles and tenant isolation | Tested | Owner/Admin/Developer/Viewer authorization and cross-organization denial covered by API tests. |
| Project CRUD/archive | Tested | Create/list/read/update/archive and cross-organization access covered by API tests. |
| API-key lifecycle and authentication | Tested | One-time UI display, digest-only storage, `projects:read`, expiry/revocation and API-key reads tested. |
| Security foundation and OpenAPI | Tested | Zod validation, CORS/CSRF, headers, request IDs, safe errors, redacted logs, DB rate limits and OpenAPI tests pass. |
| Web login, signup and authenticated dashboard | Tested | Browser verified signup/login/logout, organization/project creation, key create/revoke, settings and six responsive widths; M1 routes remain. |
| Automated M2 tests and full repository checks | Tested | `npm run check`: API 11/11 tests, web 6/6; typechecks, lint and API/web production builds pass; `npm audit` has zero vulnerabilities. |
| Local API runtime, Compose config and final review | Tested | API liveness/readiness return `ok`/`ready`; Compose config validates. |
| Container runtime and remote CI evidence | Blocked | Docker daemon access is denied and remote GitHub Actions was not run. These are not required by the M2 completion gate; no container-startup or CI-pass claim is made. |

## Stop boundary

M2 only. No DNS/CDN/security service, billing, workers runtime, storage, AI
integration, production deployment or M3 work.
