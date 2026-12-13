# Prompt 30 — M30 Phase 6: deployment rehearsal + rollback drill 🔒 BLOCKED (after prompts 25–29)

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

Roadmap: "M30 Phase 6 deployment rehearsal/acceptance — NOT_IMPLEMENTED. No
full scratch deploy, rollback to previous approved digests, redeploy, HA
recovery, off-site restore, delivered alerts/email, and root-gate evidence."
This is the final pre-production gate; it proves the whole chain together.

Read first: `docs/M30_ACCEPTANCE_CRITERIA.md`, `docs/M25_DEPLOYMENT_RUNBOOK.md`,
prompts 25–29 outputs.

## Task

1. Scratch deploy: clean host(s) → production Compose from approved digests
   (prompt 25) → migrations → seed (prompt 21) → smoke suite (auth, DNS,
   proxy, storage, billing sandbox) → browser acceptance (prompt 12 list).
2. Rollback drill: deploy previous approved digests + forward-fix migrations
   per runbook; verify data intact; redeploy current digests.
3. Failure drills in rehearsal: kill api/worker/proxy mid-traffic (synthetic
   load from M16 harness), DB primary loss (prompt 27 path), restore from
   off-site backup (prompt 29 path) — each timed, each with alert evidence
   (prompt 28).
4. Root gate: `npm run check` (prompt 13) on the exact deployed commit;
   record counts.
5. Acceptance report `docs/M30_PHASE6_ACCEPTANCE_REPORT.md`: per-criterion
   PASS/FAIL with evidence links; explicit go/no-go recommendation. **No
   production cutover in this prompt** — cutover needs separate owner
   approval after reviewing the report.

## Acceptance criteria

- Every M30 acceptance criterion has linked evidence or an honest FAIL with
  a follow-up prompt.
- Rollback demonstrated end-to-end within documented time.
- WORKLOG + dev-status updated; backlog Batch 8 items closed or re-scoped.

## Out of scope

- Production launch itself. Capacity claims beyond measured rehearsal load.
