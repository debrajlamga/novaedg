# Prompt 14 — Remote CI evidence (GitHub Actions green run)

## Context

M0's last open task and M2's caveat: "remote CI remains unverified."
`.github/workflows/ci.yml` exists (PostgreSQL 17 primary+shadow services,
full check). The working tree currently holds ~90 modified + 240+ untracked
files of uncommitted work (M24→Phase 6→final-product pass) — CI cannot see
any of it until the owner approves a commit/push.

## Task (requires explicit owner approval to commit/push)

1. Owner checkpoint: present `git status` summary + diff stat; get explicit
   approval for commit scope (suggest: logical commits — docs sync, webhook,
   escalation, storage scan, backlog folder — or one milestone commit).
   **Never commit `.env`, secrets, `node_modules`, `.next*`, `.test-dist`,
   `.m16-local`** (verify `.gitignore` covers them; `git status` must be clean
   of secrets before staging).
2. Push branch (prefer a feature branch over direct `main` push if owner
   agrees) and watch the Actions run: `gh run watch` via `gh` CLI.
3. If CI fails where local passed: diagnose environment differences
   (Node version matrix, DB service timing, env vars in workflow) — fix
   workflow or code honestly; record root cause.
4. On green: record run URL/ID + date in `docs/status.md` and
   WORKLOG; close M0's last task in `docs/tasks.md`.

## Acceptance criteria

- One green remote CI run on the pushed commit, linked in docs.
- No secrets in git history (`git log -p` spot-check + `gitleaks`-style scan
  if available).

## Out of scope

- Deployment from CI (no auto-deploy without separate approval).
- Branch protection settings (owner decision; suggest as follow-up).
