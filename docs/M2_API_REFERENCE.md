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
