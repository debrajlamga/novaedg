# Prompt 12 — Browser acceptance for storage/replication/Phase 6 dashboards (R-05)

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

`NOVAEDGE_PHASE6_RISK_REGISTER.md` R-05 (OPEN, Medium): "Browser acceptance
NOT_TESTED (all dashboards incl. Phase 5 storage)." Step 6/7/8 reports repeat
V-01 NOT_TESTED for the storage-replication dashboard. API/integration tests
pass, but no human/agent has driven these UIs in a real browser against a
running stack.

Dashboards in scope (`apps/web/src/app/dashboard/`):
`storage`, `storage-health`, `storage-replication`, `alerts`,
`platform-alerts`, `host-metrics`, `analytics`, `organization`.

## Task

1. Bring up the full local stack the documented way (disposable DB):
   `docker compose up` (or native processes per `docs/M20_DEPLOYMENT_GUIDE.md`),
   migrate, seed via real API flows (register → org → bucket → upload object).
2. In a real browser (Playwright if available, else manual with screenshots
   saved under `docs/evidence/`), for each dashboard:
   - Loads without console errors; shows real data (not fixtures).
   - Primary actions work: storage upload/download/delete; replication
     status visible; alerts list + acknowledge; host metrics values present
     or honestly "Unavailable".
   - Permission denial: customer token on staff pages → denied view;
     outsider org → no cross-tenant data.
   - Responsive: 360/390/768/1024/1440/1920px, no horizontal overflow.
   - Empty/loading/error states render (stop API mid-session for one check).
3. Fix defects found (small, surgical). Record every defect + fix in WORKLOG.
4. Update R-05 status in `NOVAEDGE_PHASE6_RISK_REGISTER.md` with evidence
   links (screenshots/test log), or keep OPEN with precise remaining gaps.

## Acceptance criteria

- Each listed dashboard exercised end-to-end in a browser; evidence saved.
- Defects fixed or logged as new backlog items with prompts.
- No fake-data shortcuts introduced to make screens look alive.

## Out of scope

- Automated E2E suite creation (separate decision; note cost/benefit in log).
- Production deployment.
