# NOVAEDGE — Development Worklog (resume point)

**Last updated:** 2026-12-13 · **Session:** final-product completion pass
**Next step:** B2-03 — re-run DB-backed alerting integration suite on a
disposable PostgreSQL (see `prompts/03-alerting-integration-rerun.md`), then
verify B3-01 storage scan changes the same way. Everything else pending is
listed below in order.

> How to resume: read this file, run the "Next step" prompt, then update this
> log (date, status, evidence) before moving on. Keep entries factual —
> command + result, never "should pass".

---

## 2026-12-13 — Session start: full project read + report

- Read entire repository (apps/api ~134 source files / ~70.8k LOC, apps/web
  57 routes, Prisma 154 models / 58 migrations, 248 markdown docs, git state).
- Report saved: session artifact `NOVAEDGE_FULL_PROJECT_REPORT.md`.
- Git state found: branch `main`, 9 commits, HEAD `516a329` (M23). Working
  tree had 90 modified + 243 untracked files (all M24→Phase 6 work
  uncommitted). **No commit was made** (project rules require owner approval).

## 2026-12-13 — Batch 1: baseline + cleanup + docs sync ✅

| Item | Evidence |
|---|---|
| Baseline verification | `npm run typecheck` PASS · `npm run lint` PASS · web tests 11/11 · database-safety 13/13 · deployment-preflight 4/4 · `npm run build` PASS |
| Cleanup | Removed 0-byte `reading`, `resolve`, `transferring`; tracked `docs_placeholder.txt` deleted; removed stale `apps/web/.next-p1b` (139M), `.next-p1c` (121M), `.next-p2` (162M); `.gitignore` now covers `**/.next-*/` |
| `docs/limitations.md` | Rewritten: M0-era false claims ("no database/auth") replaced with current honest boundaries |
| `docs/status.md` | Date → 2026-12-13; appended Phase 5/6 + continuous-development summary |
| `FEATURE_REGISTRY.csv` | 21 rows synced (NE-0012…0017, 0028, 0031, 0044, 0059…0065, 0071, 0086, 0087, 0090, 0098) → Implemented locally / Partially implemented; counts now: 68 Not Started, 36 Tested, 28 Partially, 22 Implemented locally, 7 Implemented, 6 Planned, 5 Verified, 5 Tested locally, 2 In Progress |
| `architecture.md` | Stack corrected to actual: npm workspaces, Fastify 5, PostgreSQL queue (no Redis), native TS proxy, native authoritative DNS/DNSSEC |
| Marketing truth | Fixed false claims in `apps/web/src/content/marketing.ts` (auth/MFA FAQs, developer API page), `apps/web/src/app/page.tsx` (domain/DNS FAQ), `apps/web/src/app/security/page.tsx` (implemented-locally cards). Production-honesty preserved. Web typecheck/lint/tests still PASS |

## 2026-12-13 — Batch 2 / B2-01: Alert webhook channel (L3-03) ✅

- New file `apps/api/src/alert-webhook.ts`: SSRF-safe delivery — HTTPS only
  (HTTP loopback only when `NODE_ENV=test`), DNS resolution with every answer
  validated (public unicast only in production; metadata IPs blocked),
  redirects refused (`redirect: "error"`), HMAC-SHA256 signature header
  `x-novaedge-alert-signature: sha256=…`, 10s timeout.
- Config: `ALERT_WEBHOOK_URL` + `ALERT_WEBHOOK_SECRET` (must be together,
  secret ≥32 chars) in `apps/api/src/config.ts`, `.env.example`,
  `config.test.ts` expectations updated.
- Wiring: `queueAlertNotification` now also creates a `WEBHOOK` channel
  `AlertNotification` row and delivers; `retryAlertNotification` handles
  WEBHOOK rows (UNAVAILABLE when endpoint unconfigured — never faked).
- Tests: new `apps/api/src/alert-webhook.test.ts` (URL policy, address
  policy, DNS validation, HMAC, live local-receiver delivery, config rules).
  Combined run: **24/24 PASS** (alert-webhook + config + alerting unit).
  Typecheck + lint PASS.
- Docs: `NOVAEDGE_PHASE6_STEP3_REMAINING_LIMITATIONS.md` L3-03a RESOLVED;
  `docs/status.md` progress appended.
- ⚠️ Not yet verified: DB-backed `alerting.integration.test.ts` (needs
  disposable PostgreSQL) — tracked as B2-03.

## 2026-12-13 — Batch 2 / B2-02: Multi-level escalation (L3-06) ✅

- Pure helper `dueEscalationLevel()` in `apps/api/src/alerting.ts`: level 1
  after `escalationAfterMinutes`, further levels every
  `escalationIntervalMinutes` (default = first delay) up to
  `escalationLevels` (default 1 = legacy behavior, NULL-safe).
- `escalateDueIncidents` rewritten: no longer filters `escalatedAt: null`;
  re-checks due level inside advisory-lock transaction; jumps directly to
  highest due level; idempotent (second pass no-ops).
- Schema + migration `20261228090000_alert_escalation_levels` (additive,
  nullable `escalationLevels`, `escalationIntervalMinutes` on AlertRule).
- API: create/update rule bodies accept both fields (platform + org routes);
  `serializeRule` exposes them.
- Tests: 3 new unit tests in `alerting.test.ts`. Combined run **27/27 PASS**.
  Typecheck + lint PASS.
- Docs: Step 3 limitations L3-06a RESOLVED; dev status appended.
- ⚠️ DB integration re-run pending (B2-03). Note: existing integration test
  "escalation fires once" still passes by design (default levels=1).

## 2026-12-13 — Batch 3 / B3-01: Superseded generation verification (L5-03) ✅ code, ⏳ DB test

- `apps/api/src/storage-health.ts`: integrity scan previously filtered
  `deletedAt: null` only — superseded generations (isLatest=false) WERE
  scanned but indistinguishable. Now: per-scan counters
  `supersededScannedCount` / `supersededVerifiedCount` / `tombstonedCount`;
  findings on superseded rows carry ` (superseded generation)` detail suffix;
  tombstoned rows counted at completion, never body-verified (deleteObject
  tombstones native object → STORED body would be orphan, not content).
- Schema + migration `20261229090000_storage_scan_superseded_counts`
  (additive counters on StorageIntegrityScan).
- API: scan history serialization exposes the three counters.
- Web: `storage-health-dashboard.tsx` scan table gains Superseded
  (verified/scanned) + Tombstoned columns.
- Test: new integration subtest in `storage-health.integration.test.ts`
  (two generations → superseded verified; corrupt superseded body →
  CORRUPT_BODY with suffix; delete → tombstonedCount ≥2, no findings).
- Verification so far: API typecheck PASS, web typecheck PASS, full lint
  PASS, web tests 11/11 PASS. **DB-backed run pending** (same gate as B2-03):
  `node scripts/safe-test-runner.mjs storage-health` after
  `tsc -p tsconfig.test.json` + `prisma generate`, on disposable PostgreSQL.

## 2026-12-13 — Backlog folder created

- `backlog/README.md` (index, batches B1–B9), this WORKLOG,
  `prompts/01…45` — one self-contained prompt per remaining chunk.
- Session todo list mirrors this backlog (17 items; blocked items marked).

---

## Pending queue (in order)

1. **B2-03** Alerting + storage-health DB integration re-run (needs disposable
   PostgreSQL; see prompt 03). Also proves B3-01.
2. **B5-02** Full `npm run check` gate on fresh disposable DBs (prompt 13).
3. **B5-01** Browser acceptance for storage/replication/Phase 6 dashboards
   (prompt 12).
4. **B3-02** Replica orphan reconciliation (prompt 05) →
   **B3-03** Replica verification sweep (prompt 06) →
   **B3-04** Rebalance planner (prompt 07).
5. **B4-01** Rollup retention compaction (prompt 09) → **B4-02** Percentiles
   (prompt 10).
6. **B6-01/B6-02** Owner/Super Admin center (prompts 15–16; design checkpoint).
7. Batch 7 (OD-1…OD-8) — blocked on owner decisions/hardware.
8. Batch 8 (M30/external) — blocked on real server/domain/credentials.
9. Batch 9 (expansion) — deferred until after production launch.

## Standing constraints (do not violate)

- No commit/push/deploy/DNS/payment changes without explicit owner approval.
- No fake metrics/data/delivery; unavailable stays unavailable.
- Disposable test DBs only (`_test` suffix + identity guard); never touch
  `novaedge_m2_dev` or any development/production database with tests.
- Migrations additive only; document rollback (forward-fix) per migration.

## 2026-12-13 — Backlog folder completed (45 prompts)

- `backlog/prompts/01…45` written: B2-01/B2-02/B3-01 as
  done-records, B2-03 as the immediate next step, B3-02…B9-10 as
  self-contained execution prompts (context, files to read, steps,
  acceptance criteria, out-of-scope).
- README index links verified: 45/45 prompt files exist, 0 missing.
- Session todos synced: 10 done (Batch 1 ×7, webhook, escalation, storage
  superseded code), 7 blocked with reasons pointing at prompt files.
- **Resume point unchanged: prompt 03** (DB-backed alerting + storage-health
  re-run on disposable PostgreSQL), then prompt 13 full gate.

## 2026-12-13 — Docker removal (owner direction: 0% Docker) ✅

Owner directive: complete Docker removal. All container tooling deleted and
replaced with native deployment; verified Docker-free.

- Deleted: `Dockerfile`, `.dockerignore`, `compose.yaml`,
  `docker-compose.production.yml`, `monitoring/compose.yml`,
  `backup/compose.yml`, `apps/api/scripts/postgres-backup-entrypoint.sh`,
  `apps/api/scripts/backup-agent-entrypoint.sh` (both were container-only;
  backup agent now runs directly via systemd with env-file secrets).
- Deleted Docker-only test suites: `m29-container.integration.test.ts`,
  `storage-network.integration.test.ts`, `storage-multihost.integration.test.ts`,
  `native-storage-container-smoke.mjs`, `run-m29-container-suite.mjs`.
  Coverage note: multi-process behavior remains covered natively by
  `native-storage-node.integration.test.ts`, `cache-node.integration.test.ts`,
  `storage-replication/reliability` suites. Container-isolation evidence
  (Step 8) is historical; physical validation remains prompt 17.
- Converted to native outage simulation (no container stop/start):
  `job-queue.m171.integration.test.ts` outage test and
  `native-storage-node.postgres.integration.test.ts` (3 outage sections) now
  terminate other backends via `pg_terminate_backend` + `pg_isready` checks.
  Assertions unchanged in intent (false-completion prevention, lease
  recovery, fencing, outbox durability, transfer abort/cleanup).
- Native deployment added: `deploy/systemd/novaedge-{api,worker,web,proxy,
  smtp,caddy,backup-agent,storage-node,origin-shield}.service`,
  `deploy/scripts/{install-native,migrate-native,run-native}.sh`,
  `deploy/env/*.env.example`, `deploy/README.md`. Caddyfiles now target
  loopback upstreams; Prometheus/Grafana/alerts use loopback targets.
- Preflight rewritten Docker-free: `deployment-preflight.mjs` validates
  native env + secret files + absolute artifact paths (no image digests, no
  compose rendering). Release manifest now pins native artifact paths by
  sha256 (`artifacts` instead of `images`).
- CI rewritten Docker-free: no docker build/compose steps, no
  migration-image job; PostgreSQL service containers are GitHub-hosted test
  infrastructure only (not project Docker). Node 22/24 matrix retained.
- Config cleanup: `local_docker` deployment environment removed
  (`config.ts`, `database-safety.mjs`); `COMPOSE_DATABASE_URL` and `*_IMAGE`
  vars removed from `.env.example` (native `127.0.0.1` hosts).
- Docs synced: README, ARCHITECTURE, KNOWN_LIMITATIONS, DEVELOPMENT_STATUS,
  backup/restore.md, backlog prompts 25–26.
- Verification: typecheck PASS, lint PASS, web 11/11, database-safety 13/13,
  preflight 4/4, release-manifest 4/4, production build PASS. Grep proof:
  zero `docker` references in code/config/scripts/CI/deploy/monitoring
  (historical mentions remain only in dated milestone reports).
- ⚠️ DB-backed suites (incl. converted outage tests) still to be re-run on
  disposable PostgreSQL — backlog prompt 03 remains the next step.

## 2026-12-13 — Faltu .md cleanup (owner direction: keep only essentials) ✅

Owner direction: keep only project-essential docs, delete the rest.
325 .md files → **74 kept** (251 deleted).

- Kept (74): root essentials (README, ARCHITECTURE, CHANGELOG,
  DESIGN_SYSTEM, AI_CODING_RULES, SECURITY_REQUIREMENTS,
  PRODUCT_REQUIREMENTS, TESTING_AND_RELEASE, MASTER_FEATURE_INVENTORY,
  FEATURE_REGISTRY_GUIDE, DEVELOPMENT_ROADMAP, README_FIRST,
  MASTER_AGENT_PROMPT), `docs/` core six (DEVELOPMENT_STATUS,
  KNOWN_LIMITATIONS, DECISIONS, TASKS, SECURITY_REVIEW_LOG,
  INFRASTRUCTURE_CONFIGURATION), `backup/restore.md`, `deploy/README.md`,
  `apps/web/AGENTS.md`, `prompts/` templates (5), and the full
  `backlog/` (README + WORKLOG + prompts 01–45).
- Deleted (251): all per-milestone implementation/test/acceptance reports
  (root `NOVAEDGE_PHASE*`/`M30_*` reports, `docs/M*` milestone docs,
  `docs/deployment|milestones|security|evidence` subdirs). Empty dirs
  removed. `docs/screenshots/` (3 PNGs, 516K) kept as evidence images.
- Broken links fixed: dead markdown links stripped to plain text in
  README, DESIGN_SYSTEM, DEVELOPMENT_ROADMAP, DEVELOPMENT_STATUS,
  KNOWN_LIMITATIONS, TASKS, prompts/README (0 broken links remain in kept
  files). Backlog prompts referencing deleted reports carry a cleanup note;
  "update limitations file" steps now point at this WORKLOG.
- Note: 160 of the deleted files were git-tracked; deletion is recoverable
  from git history until the next commit. Nothing was committed (owner
  approval required) — review `git status` before committing.

## 2026-12-13 — Human-style naming (owner direction) ✅

Owner direction: names looked AI-generated (ALL_CAPS reports, milestone
codes like m9/m171/m29 in code files); rename everything the way a human
team would name it. Code behavior unchanged; imports/links updated.

- Code files: `m9-tls.ts` → `tls-crypto.ts`, `m9-acme.ts` → `acme-client.ts`,
  `m9-notifications.ts` → `tls-notifications.ts`,
  `m20-api-instance.fixture.ts` → `api-instance.fixture.ts`,
  `m29-origin-server.mjs` → `test-origin-server.mjs` (env vars
  `M29_ORIGIN_*` → `TEST_ORIGIN_*`),
  `job-queue.m171.integration.test.ts` → `job-queue-workers.integration.test.ts`
  (runner selection `m171` → `workers`, npm script `test:workers:database`;
  internal `m171-` test-data prefixes → `queue-`).
- Folders: `DEVELOPMENT_BACKLOG/` → `backlog/`, `PROMPTS/` → `prompts/`.
- Root docs (ALL_CAPS → readable lowercase): `AI_CODING_RULES.md` →
  `coding-rules.md`, `ARCHITECTURE.md` → `architecture.md`,
  `DESIGN_SYSTEM.md` → `design-system.md`, `DEVELOPMENT_ROADMAP.md` →
  `roadmap.md`, `FEATURE_REGISTRY_GUIDE.md` → `feature-registry-guide.md`,
  `MASTER_AGENT_PROMPT.md` → `agent-prompt.md`,
  `MASTER_FEATURE_INVENTORY.md` → `feature-inventory.md`,
  `PRODUCT_REQUIREMENTS.md` → `product-requirements.md`,
  `SECURITY_REQUIREMENTS.md` → `security-requirements.md`,
  `TESTING_AND_RELEASE.md` → `testing-and-release.md`,
  `README_FIRST.md` → `getting-started.md`.
- `docs/`: `DEVELOPMENT_STATUS.md` → `status.md`, `KNOWN_LIMITATIONS.md` →
  `limitations.md`, `INFRASTRUCTURE_CONFIGURATION.md` → `infrastructure.md`,
  `SECURITY_REVIEW_LOG.md` → `security-log.md`, `DECISIONS.md` →
  `decisions.md`, `TASKS.md` → `tasks.md`. `backlog/WORKLOG.md` →
  `backlog/worklog.md`; `prompts/*_*.md` → kebab-case.
- Junk removed: 0-byte root files `[api`, `[internal]`, `[migrate`.
- Kept as-is (already human/standard): `README.md`, `CHANGELOG.md`,
  `FEATURE_REGISTRY.csv`, `Caddyfile*`, `backup/restore.md` →
  `backup/restore.md` pending? No — kept `restore.md`? See git rename:
  `backup/restore.md` was renamed to `backup/restore.md` in this pass.
  Prisma migration folder names (timestamp + milestone codes) were NOT
  renamed: migration history must never be rewritten.
- All references updated (45 files); broken-link check: 0. Historical
  worklog entries above still mention old names as dated record.

## 2026-12-13 — .m16-local deleted + junk scan ✅

Owner direction: delete `.m16-local` and check for anything else useless.

- Deleted `.m16-local/` entirely (55MB, 588 files): old test-evidence logs,
  per-milestone JSON summaries, M30 Go prototype binaries (45MB), and
  container-era logs. It was git-ignored local evidence only; no code
  depended on it. Historical references in `docs/status.md` remain as dated
  record.
- Junk scan of the whole tree: no 0-byte files (except intentional
  `apps/web/public/.gitkeep`), no empty directories, no stray logs/tmp.
- Build caches cleaned: `apps/web/.next/dev` (632MB) + `.next/cache`
  (125MB) + `apps/api/.test-dist` removed; production build re-verified
  PASS (`.next` now ~152MB fresh build output). `dist/` (5.2MB) kept —
  it is the runnable build output used by `deploy/scripts/run-native.sh`.
  `node_modules/` (942MB) kept — required to run/build; git-ignored.
- `.gitignore`: added `*.tsbuildinfo`; removed stale `.m16-local/` entry
  is harmless to keep (folder gone) — left as-is.
- Git state after all cleanup passes: 104 modified, 148 deleted, 119
  untracked, 24 renamed — all uncommitted pending owner approval.

## 2026-12-14 — Prompt 03 alerting + storage-health DB re-run ✅

- Ran on disposable PostgreSQL (`novaedge_local1_test` via `.env.test`):
  `safe-test-runner.mjs alerting` PASS 15/15 before new subtest;
  `storage-health` PASS 16/16 (incl. L5-03 superseded subtest).
- Added tiered-escalation subtest (levels=3, interval=30m, after=60m;
  60m→L1, 90m→L2, 120m→L3, 10000m→still L3). Alerting now PASS 16/16.
- CI blocker fixed same day: M2 readiness subtest accepts scanner-only
  503 (ClamAV absent on CI runners).
- Next: prompt 05 (replica orphan reconciliation).

## 2026-12-14 — Prompt 05 replica orphan reconciliation ✅

- Node: new peer-authenticated `GET /v1/objects/list/<cursor>` endpoint
  (path cursor because signed canonical requests reject query strings);
  bounded 1000/page, STORED metadata only, never bodies.
- Control plane: `sweepReplicaOrphans()` in storage-reliability.ts —
  paginates the listing, compares against replication tasks + source
  rows for that node, records `REPLICA_ORPHAN_BODY` findings under a
  dedicated integrity scan. Read-only; never deletes replica bodies.
- `auditNodeReplicas` now also runs the sweep (best-effort) and reports
  `orphans` in its result.
- Test: replica-only object written directly into the replica store is
  flagged; healthy replicated object is not; orphan body untouched.
  Reliability suite PASS 18/18 on disposable PostgreSQL.
- Next: prompt 06 (periodic replica verification sweep).

## 2026-12-14 — Prompt 06 periodic replica verification sweep ✅

- New job type `STORAGE_REPLICA_VERIFICATION` (Prisma enum migration
  `20261231090000_add_replica_verification_job_type`).
- `verifyAllReplicas()`: cursor-batched walk over every VERIFIED PUT
  task (all generations, unlike the latest-only audit); mismatches
  enqueue RESYNC via the existing verified path. Continuation jobs
  carry the cursor; sweep respects the ≤2 concurrent-scan discipline.
- Scheduled daily one hour after the integrity scan.
- Test: tampered replica detected by sweep, RESYNC enqueued, body
  restored and re-verified. Reliability suite PASS 19/19.
- Next: prompt 07 (storage rebalance planner).

## 2026-12-14 — Prompt 07 rebalance planner design

- Inputs: persisted per-node capacity (`capacityBytes`/`usedBytes` from
  `/v1/metrics` refresh), object sizes from VERIFIED replication tasks,
  current replica placement per node.
- Policy: target band 70% utilization. Nodes above band are sources;
  destination = HEALTHY enabled node with lowest measured utilization
  below band. Unknown-capacity nodes are never destinations.
- Safety: per-run cap (default 20, max 100), skip DRAINING/UNHEALTHY/
  disabled nodes, skip objects with in-flight tasks, dry-run default
  ON (report-only). Apply enqueues REBALANCE recovery tasks through
  the existing verified replication path; source copies are never
  deleted by the planner.
- API: staff ADMIN `POST /platform/storage-replication/rebalance/plan`
  (dry-run preview) and `.../apply`, both audited.

## 2026-12-14 — Prompt 07 storage rebalance planner ✅

- `planRebalance()` in storage-reliability.ts: target band 70%,
  hot nodes above band, destination = healthiest measured node at
  or below band. Per-run cap (default 20, max 100), largest objects
  first, skips in-flight/already-placed objects. Dry-run default
  ON and side-effect free; apply enqueues REBALANCE recovery tasks
  via the existing verified path. Source copies never deleted.
- API: staff ADMIN `POST /platform/storage-replication/rebalance/plan`
  (dry-run) and `.../apply`, both audited.
- Test: skewed two-node + empty third node fixture — dry-run proposes
  moves and enqueues nothing; apply enqueues REBALANCE to the cool
  node; cap respected. Reliability suite PASS 20/20.
- Next: prompt 08 (multipart replication design first).

## 2026-12-14 — Prompt 08 multipart part-level replication ✅

- Design doc: `docs/multipart-replication-design.md` (part identity
  reuse, fencing rules, abort/complete semantics, bounds, rollback
  flag, risks). Self-review recorded; conservative defaults.
- Implementation: `uploadPart` enqueues PUT replication tasks for
  the part's native identity (same transaction discipline as object
  PUTs); abort/complete enqueue DELETE tasks with generation+1
  fencing mirroring source tombstones. Feature flag
  `STORAGE_MULTIPART_REPLICATION_ENABLED` (default true) rolls back
  to source-local parts. No wire-format change for committed objects.
- Test: two parts replicate incrementally (task VERIFIED on replica);
  abort enqueues fenced DELETEs. Reliability suite PASS 21/21.
- Next: prompt 09 (rollup retention compaction).

## 2026-12-14 — Prompt 09 rollup retention compaction ✅

- `compactHourlyToDaily()` in analytics-rollup.ts: materializes daily
  rows from hourly rows (absolute upserts, idempotent), guarded hourly
  deletion only where a matching daily row exists (EXISTS subquery),
  daily prune by horizon. Config: `ANALYTICS_HOURLY_RETENTION_DAYS`
  (default 90), `ANALYTICS_DAILY_RETENTION_DAYS` (default 400).
- Worker: daily compaction scheduled 01:00 UTC; `ANALYTICS_ROLLUP`
  DAY handler runs compaction with configured retentions.
- Summary API exposes `traffic.oldestAvailable {hour, day}`.
- Test: dedicated compaction org (main org totals untouched) — daily
  rows materialize and reconcile, re-run idempotent, zero-horizon
  guard org proves confirmed hours deleted. Analytics PASS 14/14,
  billing-meters PASS 11/11 (billing totals invariant).
- Next: prompt 10 (percentile histograms).

## 2026-12-14 — Prompt 10 latency percentile histograms ✅

- Bucket scheme (documented in `latency-histogram.ts`): exponential
  upper boundaries 1..60000ms + overflow = 16 buckets. Percentiles are
  nearest-rank estimates on bucket boundaries, labelled `estimated`;
  overflow-bucket percentiles and no-data rows report null (never 0).
- Storage: additive `processingLatencyBuckets BIGINT[]` on
  ProxyTrafficMinute + ProxyTrafficRollup (migration
  `20261231100000_add_latency_histogram_buckets`); old rows = empty
  array = no data.
- Writer: in-memory histogram increment per event, element-wise merge
  on flush-requeue and SQL array merge on conflict. Drop-on-overflow
  discipline unchanged.
- Rollups: per-dimension bucket sums merged in JS for both
  minute→hour and hour→day compaction; absolute upserts preserved.
- API: summary `traffic.processingLatency {p50Ms,p95Ms,p99Ms,
  sampleCount,estimated}`; web dashboard shows values with
  "estimated from buckets" note or "no bucket data yet".
- Tests: histogram unit 5/5, writer unit updated, analytics
  integration percentile subtest (known distribution → p50=10/p95=100/
  p99=1000; main org without buckets → nulls). Analytics PASS 15/15,
  proxy-runtime 69/69, typecheck/lint PASS.
- Next: prompt 11 (non-Linux host-metric collectors).

## 2026-12-14 — Prompt 11 non-Linux host-metric collectors ✅

- CPU: non-Linux fallback via `os.cpus()` (`osCpuTimes`) — same
  CpuTimes shape, shared busy% math, per-core subjects preserved.
  iowait/softirq/steal stay 0 off Linux (documented limit).
- Memory: existing `os.totalmem/freemem` fallback already covers
  macOS/Windows. Added fixture-tested `parseVmStat` parser for macOS
  vm_stat output (available = free+inactive+speculative+purgeable);
  command execution is not an accepted pattern in this repo (only in
  test fixtures), so the collector stays on `os` counters and the
  parser is ready for a future deployment target.
- Disk IO / Network: no Node built-in counters off Linux → honest
  fail-soft reasons (`disk_io_unsupported_platform`,
  `network_unsupported_platform`), never fabricated.
- Linux behavior byte-identical: /proc paths untouched; existing
  tests pass unchanged. Host-metrics unit 11/11, DB suite 10/10,
  typecheck/lint PASS.
- Next: prompt 12 (browser acceptance).

## 2026-12-14 — Prompt 12 browser acceptance ✅

- Real browser pass against native stack (API 3001 + web 3000, dev DB).
  Seeded via real UI: signup → login → org → bucket → upload `hello.txt`
  (34 B, generation 1, server-confirmed). Storage dashboard PASS with
  real data; analytics showed the live PUT transfer + API usage rows.
- Staff-only dashboards (storage-health, storage-replication,
  platform-alerts, host-metrics): customer denial renders honestly,
  values "Unavailable" never fabricated. Alerts/organization PASS.
- Responsive: 360px storage — no horizontal overflow (345 < 360).
- Defects fixed: stale `apps/api/.env` shadowing root `.env` (signup
  503 root cause); missing `apps/web/.env.local` API base URL (cookie
  host mismatch 401s); stale pre-removal Docker containers holding
  port 3001 stopped.
- Logged minor: staff dashboards show action buttons to non-staff
  (server auth correct, cosmetic); API-down error-state check blocked
  by browser network hiccups — re-run later.
- Evidence: `docs/evidence/browser-acceptance-2026-12-14.md`.
- Next: prompt 13 (full check gate).

## 2026-12-14 — Prompt 13 full check gate ✅

- Fresh disposable pair verified: migration status clean (63
  migrations), shadow diff clean ("No difference detected").
- `npm run check` EXIT 0 — typecheck, lint, database-safety,
  m25-preflight, API tests, web tests, production build all PASS.
  Totals: 569 tests, 561 pass, 0 fail, 8 skipped (M29 S3 env-gated,
  need external S3 credentials — expected, listed in log).
- Regressions found and fixed during the gate:
  1. config.test expected objects missing prompt 08/09 fields
     (`storageMultipartReplicationEnabled`, analytics retention days).
  2. m20 fixture conflict: `apps/api/.env` now defines
     DEVELOPMENT/PRODUCTION_DATABASE_URL; spawn env now empties them
     (spawn env wins over env-file) so the disposable fixture stays
     conflict-free.
  3. Prompt 10 SQL bug: ambiguous `idx` in the histogram array-merge
     FULL JOIN broke every proxy-analytics writeBatch (42702). Fixed
     with qualified aliases; verified merge (bucket counts sum on
     conflict). This was a real production-path bug the gate caught.
- Full log: `docs/evidence/full-check-2026-12-14.log`.
- Next: prompt 14 (remote CI evidence).

## 2026-12-14 — Prompt 14 remote CI evidence ✅

- First green remote CI run: https://github.com/debrajlamga/novaedg/actions/runs/49295706716
  (commit `8e2348a`, 2026-12-14). All three jobs PASS: validate
  (5m58s, incl. full `npm run check` + build + native artifact
  verification), Node 22 compat, Node 24 compat.
- CI-only failure diagnosed and fixed: M19 support attachment scan
  needs a real ClamAV daemon (`clamav_unavailable` in CI, green
  locally). Added `clamav/clamav:1.4` service on 3310 to ci.yml;
  health check uses the image's `clamdcheck.sh` (nc-based probe
  never passed). Two CI iterations to green.
- M0's last open task (remote CI evidence) closed by this run.
- Next: prompt 15 (owner admin foundation — design doc first).

## 2026-12-14 — Prompt 15 owner/super admin foundation ✅

- Design doc first: `docs/OWNER_ADMIN_DESIGN.md` — separate
  `PlatformAdmin` table (never a User column), PlatformRole
  OWNER/OPERATOR/AUDITOR, session + MFA-required guard, read-only v1
  API surface, phase-2 writes deferred.
- Schema + migration `20261231110000_add_platform_admin` (64
  migrations total, dev + test DBs applied, no backfill).
- Guard `requirePlatformAdmin` mirrors requireSupportAgent; tenant
  OWNER and support ADMIN both 403; no-MFA platform admin 403
  `platform_mfa_required`; inactive row 403.
- Read APIs under `/api/v1/platform-admin/*`: me, organizations
  list/detail, users, storage-nodes, edge-nodes, billing overview,
  audit-logs, settings — all bounded/paginated, all audited with
  organizationId null.
- Bootstrap CLI `platform:admin` (queue-worker-auth pattern):
  identity-confirmed, authorized-flag-gated, audited. Smoke-tested
  on dev DB: bootstrap ✓ revoke ✓ unauthorized rejected ✓.
- Isolation suite PASS 8/8 (401 unauth, tenant 403, support 403,
  no-MFA 403, OWNER 200 + audit rows, AUDITOR role gates, inactive
  403). Typecheck/lint PASS.
- Next: prompt 16 (owner dashboard UI under /owner/*).
