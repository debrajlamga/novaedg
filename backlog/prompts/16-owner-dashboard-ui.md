# Prompt 16 — Owner dashboard UI (after prompt 15)

## Context

Prompt 15 delivers the platform-role guard + global admin APIs. This prompt
builds the separate Owner control-center UI. It must be a **separate surface**
from customer dashboard (`/dashboard/*`) and staff support desk
(`/dashboard/internal-support`) — different auth, different navigation,
no shared session assumptions.

Read first: prompt 15 design doc, `apps/web/src/components/dashboard-shell.tsx`,
`apps/web/src/components/support-dashboard.tsx` (staff UI patterns),
`apps/web/src/lib/api.ts`, `design-system.md`.

## Task

1. Routes: `/owner` (guard page → platform login/MFA if not platform admin),
   `/owner/customers`, `/owner/customers/[organizationId]`, `/owner/fleet`,
   `/owner/billing`, `/owner/audit`, `/owner/settings` (read-only v1).
   Non-platform sessions see a clear denied state (no redirect loops).
2. Components: tables with search/filter/pagination (bounded page sizes),
   detail views from prompt-15 APIs only — no client-side aggregation of
   tenant APIs, no fake metrics. Loading/empty/error/permission states for
   every view (project rule).
3. Fleet view: edge nodes + storage nodes health/capacity from platform APIs;
   unavailable sources labeled unavailable.
4. Billing overview: read-only aggregates from billing APIs (plans,
   subscriptions, recent transactions); no charge/refund actions in v1.
5. Audit viewer: filter by actor/action/resource/date; export disabled with
   reason tooltip if not implemented (no dead buttons).
6. Tests: web unit tests for API mapping helpers (existing
   `*.test.ts` pattern); browser acceptance per prompt 12 checklist
   (platform admin happy path + tenant OWNER denied + responsive widths).
7. Update roadmap Phase 8 status + `../worklog.md`.

## Acceptance criteria

- Platform admin can operate every v1 view with real data; tenant/support
  sessions are denied everywhere under `/owner`.
- No dead controls; every disabled control explains why.
- Typecheck/lint/web tests PASS; browser evidence recorded.

## Out of scope

- Write actions (suspend, kill-switches, settings edits) — phase 2 with
  separate owner approval. Mobile app.
