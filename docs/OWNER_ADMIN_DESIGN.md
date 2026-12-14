# Owner / Super Admin — design (prompt 15, Roadmap Phase 8)

Status: approved design, implementation in prompt 15. Dashboard UI is
prompt 16. Emergency controls are phase 2 (explicitly out of scope here).

## Problem

There is no platform role today. Tenant `OrganizationRole.OWNER` scopes a
user to one organization; support `SupportAgentRole.ADMIN` scopes a user
to the support desk. Neither may be reused as platform ownership: a
tenant owner must never see other tenants, and a support agent must never
gain fleet/billing visibility by virtue of the support role.

## Role model — separate `PlatformAdmin` table

Decision: a dedicated table, **not** a column on `User`.

```prisma
enum PlatformRole {
  OWNER     // full platform control (phase-2 writes included)
  OPERATOR  // fleet/storage operations, read + operational actions
  AUDITOR   // read-only, including audit-log query
}

model PlatformAdmin {
  id        String       @id @default(uuid()) @db.Uuid
  userId    String       @unique @db.Uuid
  role      PlatformRole @default(OPERATOR)
  active    Boolean      @default(true)
  createdAt DateTime     @default(now()) @db.Timestamptz(6)
  updatedAt DateTime     @updatedAt @db.Timestamptz(6)
  user      User         @relation(fields: [userId], references: [id], onDelete: Cascade)
}
```

Justification:

- Tenant users must not self-elevate through profile fields. A column on
  `User` would be one careless profile-update endpoint away from a
  privilege-escalation bug; a separate table is only writable by the
  bootstrap CLI and by existing platform admins (phase 2).
- Revocation is a row delete / `active=false`, auditable and instant.
- The guard joins on `userId` exactly like `requireSupportAgent` joins
  `SupportAgent` — one pattern to review, not two.

## Authentication and guard

- Session auth only (`request.auth.kind === "session"`), same as every
  other staff surface. API keys never qualify.
- `requirePlatformAdmin(server, request, reply, minimumRoles)` mirrors
  `requireSupportAgent`: 401 without session, 403
  `platform_admin_required` without an active `PlatformAdmin` row, 403
  `platform_role_required` below the minimum role.
- **MFA required**: platform admins must have MFA enrolled
  (`security-mfa.ts`); a platform admin without MFA gets 403
  `platform_mfa_required`. Rationale: this surface sees every tenant.
- IP allowlist: phase 2, optional per-admin. Not in v1.

## API surface (v1, read-heavy)

All under `/api/v1/platform-admin/...`, all paginated/bounded, all
audited with `organizationId: null` and actor = platform admin user.

| Endpoint | Roles | Purpose |
|---|---|---|
| `GET /platform-admin/me` | any | caller's platform role (UI bootstrap) |
| `GET /platform-admin/organizations` | any | global customer list (bounded, searchable) |
| `GET /platform-admin/organizations/:id` | any | org detail + member counts + storage totals |
| `GET /platform-admin/users` | any | global user list (bounded; emails visible to OWNER/OPERATOR only) |
| `GET /platform-admin/storage-nodes` | OPERATOR+ | fleet inventory + latest health |
| `GET /platform-admin/edge-nodes` | OPERATOR+ | edge node inventory |
| `GET /platform-admin/billing/overview` | OWNER | read-only aggregates (no mutations) |
| `GET /platform-admin/audit-logs` | AUDITOR+ | global audit query (filter by actor/org/action, bounded) |
| `GET /platform-admin/settings` | OWNER | platform settings read (non-secret config summary) |

Phase 2 (explicitly deferred, needs owner blast-radius approval):
suspend/reactivate organization, emergency controls, platform-admin
management endpoints, IP allowlist.

## Tenant-isolation proof plan

Integration tests must prove:

1. Tenant `OrganizationRole.OWNER` session → 403 on every platform route.
2. Support `SupportAgentRole.ADMIN` session → 403 (support ≠ platform).
3. Platform admin without MFA → 403 `platform_mfa_required`.
4. Unauthenticated → 401; API-key auth → 401.
5. Platform admin → 200 with cross-tenant aggregates; every response
   writes an `AuditLog` row with `organizationId: null`.
6. Inactive `PlatformAdmin` row → 403.

## Bootstrap

First platform admin is created by CLI only, never via signup or API:

```
npm run platform:admin -- bootstrap <email> <role>
```

Pattern after `queue-worker-auth-cli.ts`: requires explicit
`PLATFORM_ADMIN_CREDENTIALS_AUTHORIZED=true` plus confirmed database
identity (name/host/port/system_identifier/environment) matching the
connected DB; runs in one transaction; writes an audit row
(`platform_admin.bootstrapped`, actor = the new admin, org null).
Subsequent admins: phase-2 API or direct CLI `grant`/`revoke` with the
same identity confirmation. The CLI refuses to run against a database
whose identity does not match the confirmation values.

## Rollout

1. Schema + additive migration (no backfill; zero admins until bootstrap).
2. Guard + CLI + read APIs + isolation tests (this prompt).
3. Dashboard UI under `/owner/*` (prompt 16).
