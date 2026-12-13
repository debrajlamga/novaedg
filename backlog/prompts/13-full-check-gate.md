# Prompt 13 — Full `npm run check` gate on fresh disposable DBs

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

Historical gates (M29: API 326 PASS/0 FAIL/9 SKIPPED; Phase 6 suites green)
predate prompts 01/02/04. Before any release claim, re-run the whole gate
exactly as CI would, on fresh identity-verified disposable databases.

Read first: root `package.json` scripts (`check`), `apps/api/scripts/safe-test-runner.mjs`,
`apps/api/scripts/database-safety.mjs`, `.github/workflows/ci.yml`.

## Task

1. Provision fresh disposable primary + shadow PostgreSQL pair (project
   safety pattern; `_test` names + identity verification). Apply all
   migrations including `20261228090000` and `20261229090000`; verify
   `prisma migrate status` clean and shadow diff clean (or record pre-existing
   drift precisely — do not silently accept new drift).
2. Run from repo root:
   ```sh
   npm run check
   ```
   (typecheck → lint → database-safety → m25-preflight → api tests → web
   tests → build, per root script). Capture full output to a log file under
   `docs/evidence/` (git-ignored `.m16-local/` also acceptable — note path).
3. Classify every failure/skip: new regression vs pre-existing (compare with
   baselines in `docs/status.md`). Fix new regressions in code;
   never loosen assertions/security. Env-gated skips (S3 `M29_S3_*`) must be
   listed explicitly with reason.
4. Re-run until green or until remaining failures are proven pre-existing
   with evidence. Record exact counts (API x/y, web, skips) in WORKLOG and
   `docs/status.md`.
5. Tear down disposable DBs; confirm dev DB untouched.

## Acceptance criteria

- `npm run check` exit 0, or every non-zero item proven pre-existing with
  linked evidence and a follow-up backlog prompt.
- Migration status + schema diff recorded.
- WORKLOG + dev-status updated with date and counts.

## Out of scope

- Remote CI (prompt 14). Performance/soak campaigns (M16 harness exists;
  separate task if capacity evidence is needed).
