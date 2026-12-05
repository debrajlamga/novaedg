# M2 Database Schema

## Status

Implemented and tested against the dedicated local PostgreSQL database. The
`20261127052430_init` migration is applied; `prisma migrate deploy` reports no
pending migrations. Integration tests connect through the PostgreSQL adapter.

## Models

All primary identifiers are UUIDs. Persistent entities have creation
timestamps; mutable entities also have `updatedAt`. PostgreSQL foreign keys,
unique constraints and indexes enforce referential and lookup invariants.

| Model | Purpose and constraints |
|---|---|
| `User` | Normalized unique email, Argon2id password hash, created/updated timestamps. The hash is never serialized into API responses. |
| `Organization` | Unique normalized slug, display name, timestamps. |
| `OrganizationMember` | User/organization join with Owner, Admin, Developer or Viewer role; unique `(organizationId, userId)`; user and organization indexes. |
| `Project` | Organization-owned name/slug/description and timestamps; unique `(organizationId, slug)`; organization index. |
| `ApiKey` | Organization and creator references, public identifier, SHA-256 digest of a random 256-bit secret, scopes, optional expiry, last-used and revoked timestamps. Secret is not recoverable. |
| `RefreshToken` | User reference, family identifier, unique digest, expiry, revocation and replacement references; indexes support rotation and revocation. |
| `AuditLog` | Nullable actor/organization, action and resource identifiers, request ID, JSON metadata and timestamp. Metadata excludes credentials and raw personal data. |
| `RateLimitBucket` | Hashed route/IP bucket key, count and reset time; atomic upsert supports bounded distributed throttling without storing raw IPs. |

## Referential behavior

- Deleting a user cascades memberships and refresh tokens. Created API keys
  retain audit attribution only when the database relation permits it; keys
  are revoked before any account deletion flow.
- Organization deletion is not exposed by the API. Its database relations
  cascade memberships, projects and API keys if a future authorized deletion
  flow is added; audit rows retain nullable organization attribution.
- Project and API-key access is always organization-scoped.
- Refresh-token rotation is performed in a transaction. A reused revoked token
  revokes the active token family.
- Audit entries are append-only from the application API.

## Migration policy

Prisma schema changes are paired with SQL migrations. Use `npm run db:deploy`
only with a verified disposable test database, `npm run db:dev-deploy` only
with explicit development identity and authorization, and the production
Compose migration wrapper only with explicit production identity and
authorization. Direct Prisma migration and `prisma db` commands are blocked.
The initial schema migration was historically applied to a local development
database; no production database operation was run for M2.
