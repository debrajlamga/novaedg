# M2 API Reference

## Status

The endpoints below are implemented and covered by API integration tests.
The live API is a local development service; no product infrastructure API is
implied. `GET /api/v1/openapi.json` returns the generated OpenAPI document.

Base path: `/api/v1`. JSON requests use `Content-Type: application/json`.
Authentication uses an HttpOnly access cookie for browser sessions or a
scoped API key in `Authorization: Bearer ...` where supported. Error responses
use a stable `{ "error": { "code": "...", "message": "...", "requestId":
"..." } }` shape and do not expose stack traces or secrets.

## Health and discovery

| Method | Path | Purpose |
|---|---|---|
| GET | `/health/live` | Process liveness. |
| GET | `/health/ready` | Database readiness. |
| GET | `/api/v1/openapi.json` | OpenAPI document for the versioned API. |

## Authentication

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/auth/register` | Validate input, hash the password and create a user. |
| POST | `/api/v1/auth/login` | Verify credentials and issue access/refresh cookies. |
| POST | `/api/v1/auth/refresh` | Rotate the refresh token and issue a new access cookie. |
| POST | `/api/v1/auth/logout` | Revoke the refresh-token family/session and clear cookies. |
| GET | `/api/v1/auth/me` | Return the authenticated user's safe profile. |

Email verification and password-reset delivery are unavailable until an email
provider is configured; requests must not be reported as delivered.

## Organizations, projects and API keys

| Method | Path | Minimum access |
|---|---|---|
| POST | `/api/v1/organizations` | Authenticated user; creator becomes Owner. |
| GET | `/api/v1/organizations` | Authenticated member. |
| GET | `/api/v1/organizations/:id` | Organization member. |
| PATCH | `/api/v1/organizations/:id` | Owner or Admin. |
| GET | `/api/v1/organizations/:id/members` | Organization member. |
| POST | `/api/v1/organizations/:id/projects` | Developer, Admin or Owner. |
| GET | `/api/v1/organizations/:id/projects` | Organization member. |
| GET | `/api/v1/projects/:id` | Organization member or scoped API key. |
| PATCH | `/api/v1/projects/:id` | Developer, Admin or Owner. |
| DELETE | `/api/v1/projects/:id` | Admin or Owner; archives the project. |
| POST | `/api/v1/organizations/:id/api-keys` | Admin or Owner. Secret returned once. |
| GET | `/api/v1/organizations/:id/api-keys` | Admin or Owner; secret never returned. |
| DELETE | `/api/v1/api-keys/:id` | Admin or Owner; revokes the key. |

Every mutation is validated by Zod and described by the generated OpenAPI
document. API keys currently support only the `projects:read` scope and are
accepted only by project-read operations within their own organization.
Email verification and password-reset endpoints are intentionally absent
because delivery is not configured.

## TLS and ACME (M9 — local implementation, external verification incomplete)

TLS routes require an authenticated organization member; mutating operations
also enforce organization roles. Reads never include certificate/private-key
PEM or stored ciphertext. Certificate activation is reported only after
matching runtime acknowledgement, not from issuance state alone. See
[M9_TLS_SSL_ACME.md](M9_TLS_SSL_ACME.md) for role details, security boundaries
and external limitations.

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/tls/acme/accounts` | Queue ACME account registration (Owner/Admin). |
| GET | `/api/v1/tls/acme/accounts?organizationId=...` | List safe account status and certificate counts. |
| GET | `/api/v1/tls/acme/accounts/:id` | Read tenant-authorized ACME account status. |
| POST | `/api/v1/tls/certificates` | Request issuance for verified organization hostnames. |
| GET | `/api/v1/tls/certificates?organizationId=...` | List certificates with lifecycle and activation fields. |
| GET | `/api/v1/tls/certificates/:id` | Get certificate, challenge, order and renewal status. |
| GET | `/api/v1/tls/certificates/:id/history` | Get bounded certificate history. |
| POST | `/api/v1/tls/certificates/:id/renew` | Queue renewal. |
| PATCH | `/api/v1/tls/certificates/:id/renewal` | Set renewal lead time from 7 to 60 days. |
| POST | `/api/v1/tls/certificates/:id/replace` | Queue a separate successor certificate. |
| POST | `/api/v1/tls/certificates/:id/revoke` | Request CA revocation; state changes only after confirmation (Owner/Admin). |
| DELETE | `/api/v1/tls/certificates/:id` | Soft-delete and clear encrypted material (Owner/Admin). |
