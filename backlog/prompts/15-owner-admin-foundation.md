# Prompt 15 — Owner/Super Admin foundation: platform role + global admin API (Roadmap Phase 8)

## Context

`NOVAEDGE_FUNCTIONAL_COMPLETION_ROADMAP.md` §"Owner / Super Admin control
center": **NOT_IMPLEMENTED** — no platform role, no global admin API, no
dashboard. Tenant `OrganizationRole.OWNER` and support `ADMIN` are separate
scopes and must never be reused as platform ownership. This is the largest
missing product surface. Design approval checkpoint before UI (prompt 16).

Read first: roadmap Phase 8 section, `apps/api/src/authorization.ts`,
`apps/api/src/support-routes.ts` (staff auth pattern to mirror, not reuse),
`apps/api/prisma/schema.prisma` (User, OrganizationMember, AuditLog),
`coding-rules.md`.

## Step 1 — Design doc (deliverable before code)

Write `docs/OWNER_ADMIN_DESIGN.md`:

- Role model: new `PlatformRole` (e.g. OWNER/OPERATOR/AUDITOR) on User or a
  separate `PlatformAdmin` table — decide and justify (separate table
  preferred: tenant users must not self-elevate via profile fields).
- Auth: session + platform-role guard middleware; MFA required for platform
  admins (reuse `security-mfa.ts`); IP allowlist optional phase 2.
- API surface (v1, read-heavy): global customers/orgs list+detail, fleet
  (edge nodes, storage nodes) inventory/health, billing overview (read-only),
  global audit-log query, platform settings read. Writes (suspend org,
  emergency controls) as explicitly listed phase-2 items with audit.
- Tenant-isolation proof plan: platform guard rejects tenant OWNER and
  support ADMIN tokens; every endpoint audited (`recordAudit` with
  `organizationId: null`, actor = platform admin).
- Bootstrap: how the first platform admin is created (CLI/env-gated,
  one-time, audited) — never via public signup.

## Step 2 — Implementation (after design review)

1. Schema + additive migration; Prisma generate; backfill none (no admins
   until bootstrap).
2. Guard + bootstrap CLI (`apps/api/src/platform-admin-cli.ts`, pattern after
   `queue-worker-auth-cli.ts`).
3. Read-only global APIs with pagination/bounds; integration tests:
   tenant OWNER → 403, support ADMIN → 403, platform admin → 200,
   unauthenticated → 401, cross-tenant data visible only via platform scope.
4. Update roadmap status + `../worklog.md`.

## Acceptance criteria

- Design doc exists and reviewed; implementation matches it.
- Isolation tests prove tenant/support roles cannot reach platform APIs.
- Typecheck/lint PASS; suites PASS on disposable DBs.

## Out of scope

- Dashboard UI (prompt 16). Emergency kill-switches (phase 2, needs owner
  blast-radius approval). Billing mutations.
