# Prompt 03 — Re-run DB-backed alerting + storage-health integration suites ⏳ NEXT

## Context

Prompts 01, 02 and 04 changed alerting and storage-scan code with unit tests
passing, but the PostgreSQL-backed integration suites have not been re-run
since (this environment had no disposable test database during implementation).
Do not build further features on unverified code — run this first.

## Task

1. Provision disposable PostgreSQL test databases using the project's own
   safety machinery (never a dev/prod DB):
   - Read `apps/api/scripts/safe-test-runner.mjs` and
     `apps/api/src/test-database-safety.ts` first.
   - Use the documented `_test` disposable primary + shadow pair pattern
     (see `docs/status.md` gate descriptions and `.env.example`
     `TEST_DATABASE_*` / `TEST_SHADOW_DATABASE_*` variables).
2. Compile and run, in order:
   ```sh
   cd apps/api
   npx prisma generate
   npx tsc -p tsconfig.test.json
   node scripts/safe-test-runner.mjs alerting
   node scripts/safe-test-runner.mjs storage-health
   ```
3. Expected results:
   - `alerting.integration.test.ts`: all subtests PASS, including
     "escalation fires once after the configured age" (default levels=1).
   - `storage-health.integration.test.ts`: all subtests PASS, including the
     new "superseded generations are verified and tombstoned rows counted
     (L5-03)" subtest from prompt 04.
4. If failures appear: fix the **code**, never weaken assertions or security
   checks to go green. Record root cause in `../worklog.md`.
5. While the alerting suite is up, add one subtest proving prompt 02 tiers
   end-to-end: rule with `escalationLevels: 3`,
   `escalationIntervalMinutes: 30`, `escalationAfterMinutes: 60`, `notify:
   false`; backdate `firstSeenAt` progressively (60m → level 1, 90m → level
   2, 120m → level 3, 10000m → still 3) calling `escalateDueIncidents`
   between steps.
6. Clean up disposable databases afterwards (drop them; verify dev DB
   fingerprint untouched if your harness reports one).

## Acceptance criteria

- Both suites PASS with 0 failures (skips only if a documented env-gated
  suite, e.g. S3, is involved — alerting/storage-health must not skip).
- Tiered escalation subtest added and passing.
- `../worklog.md` updated with exact commands, counts, and date.
- `docs/status.md` progress note appended.

## Out of scope

- Full `npm run check` (prompt 13), browser acceptance (prompt 12).
- Any production/dev database access.
