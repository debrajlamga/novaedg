# M17 Persistent Job Queue and Background Workers

**Status: M17.1 local acceptance PASS; external deployment and global capacity
remain unverified.**

## Architecture

M17 adds an additive PostgreSQL queue alongside the existing operational
records. `PersistentJob` stores an organization-owned, versioned job envelope,
bounded JSON payload/result, priority, availability, idempotency key, retry
budget and fenced worker lease. `PersistentJobAttempt` stores a per-attempt
execution history. `QueueWorkerHeartbeat` stores worker status, capacity and
heartbeat timestamps.

Claiming occurs in a short transaction with `SELECT ... FOR UPDATE SKIP
LOCKED`, then a unique lease token fences renewals/completion after a worker
restart or stale lease. Expired attempts are closed and requeued or moved to
dead letter after the maximum attempts. Retry scheduling uses capped
exponential backoff and jitter. Tenant queue depth is capped at 10,000 pending
jobs under an organization-scoped PostgreSQL advisory lock. Worker concurrency
is configurable from 1 to 8 per process; payloads are capped at 16 KiB, results
at 8 KiB, and terminal jobs are retained for 90 days.

The existing worker service runs the queue worker independently of the API
server. M17.1 verified two independent worker processes against one disposable
PostgreSQL instance, including distinct atomic claims, worker-specific
heartbeats, lease ownership, bounded job distribution and graceful shutdown.
This is a two-process local check, not evidence of unlimited or global scaling.
Graceful shutdown drains currently running queue jobs. The existing DNSSEC
signing worker and TLS certificate issuance worker remain in place.
The Compose worker container is bounded to one CPU, 1 GiB memory and 128
processes; queue concurrency is independently bounded to 1–8.

## Integrated job types

- `DOMAIN_MONITOR`: the queue scheduler creates jobs from persisted due domain
  monitoring records, and the handler performs the configured bounded NS
  lookup and records the existing monitoring attempt/state.
- `DOMAIN_VERIFICATION`: due ownership verification records are scheduled with
  identifier-only payloads. The worker uses the existing TXT/CNAME/HTTP(S)
  challenge verifiers and existing challenge expiry/retry state. The API's
  current synchronous verification check remains available.
- `TLS_RENEWAL_DISPATCH`: authenticated renewal requests enter the shared
  queue, which writes the existing `TlsRenewalJob` for the TLS worker. Queue
  completion means only that the renewal request was handed off; it does not
  mean ACME issuance, certificate activation or external delivery succeeded.

No analytics-processing job, SMTP delivery, provider DNS mutation, SMS, or
arbitrary payload-driven code execution is implemented.

## API and dashboard

Authenticated organization-scoped APIs provide queue overview, status/type
filters, job details and attempt history. Creating/cancelling jobs requires a
write-capable organization role. Reprocessing failed/dead-letter jobs requires
Owner/Admin and is bounded to 20 total attempts. Only queued jobs may be
cancelled. Every lookup is scoped to the authorized organization. Queue payloads
contain identifiers only; API responses omit lease tokens and idempotency keys.

The dashboard displays persisted queue counts (including zero counts), worker
heartbeats, job filters, details and attempts, with role-gated reprocess/cancel
controls. An authenticated browser check verified the persisted empty queue
state for a disposable local organization.

Each worker is provisioned with a distinct worker identity and 256-bit
random credential. The database stores only a SHA-256 token digest; credential
rotation allows a bounded overlap, while identity or credential revocation
rejects subsequent privileged operations. Worker processes require both
`QUEUE_WORKER_ID` and `QUEUE_WORKER_TOKEN` and authenticate against persisted
credentials before queue operations. Heartbeats remain operational liveness
records, not authentication. Credentials are not returned by queue APIs or
written to logs. These identities authorize queue operations at the shared
service database; they are not per-worker PostgreSQL roles.

## Current verification

### Focused checks completed

- Queue unit tests: **3/3 pass**, no skips.
- Guarded PostgreSQL integration: **1/1 pass**, no skips. It verifies
  idempotency/conflict handling, 16 jobs claimed concurrently by two Prisma
  clients without duplicate claims, retry/dead-letter transitions, expired
  lease recovery, tenant-scoped listing/detail reads, non-member 404, Viewer
  denial, Owner reprocessing, cancellation, and an actual worker processing a
  safe missing target followed by a persisted STOPPED heartbeat with zero
  active jobs.
- The integration test initially caught Prisma failing to deserialize the
  PostgreSQL advisory lock's `void` result. The lock query now selects a text
  result; the complete guarded integration test passes.
- Disposable PostgreSQL 17 run `b075f75c310b`: loopback port `55458`, primary
  `m17_b075f75c310b_test`, shadow
  `m17_b075f75c310b_shadow_test`, system identifier
  `7716033145707180067`. Guarded deploy applied all **32 migrations**; guarded
  status is up to date and guarded schema diff reports **No difference
  detected**. After final guarded identity rechecks, the exact disposable
  container was removed; no volume was attached and port `55458` is free.
- Authenticated browser check reached `/dashboard/jobs`; all seven persisted
  queue status counts displayed `0`, the worker-health section rendered, and
  the empty job state was shown without error.
- `docker compose config --quiet`, API lint and Git-ignored evidence JSON
  validation passed.
- Historical M0–M15.2 results remain in `historical.json`; they were not
  overwritten or represented as new M17 results.

### Bounded queue benchmark

The repeatable guarded `test:m17:performance` workload processed 100 jobs with
two concurrent consumers (configurable to at most 250 jobs and four consumers):

The run completed all jobs with zero pending backlog. Detailed local latency,
throughput, CPU/RSS and database measurements are preserved only in the
Git-ignored `.m16-local/current-m17.json` evidence record, not in the production
image or release artifacts.

This is one local database and a small bounded workload. The benchmark process
CPU/RSS are not an isolated production-worker measurement. Backoff waiting was
skipped for the bounded retry timing; lease recovery was measured, but a real
worker-process crash/restart was not simulated. These results do not prove
horizontal scaling, distributed throughput or global customer capacity.

### M17.1 worker reliability and authentication

- Worker authentication regressions: configuration **10/10**, queue unit
  tests **5/5**, guarded M17 queue integration **1/1**, and database-safety
  tests **12/12**; no failures or skips.
- Real-process crash/recovery: two independently started Node processes claimed
  distinct jobs. Worker A received `SIGKILL`; its lease expired, a different
  worker recovered the job, and the stale worker's completion was rejected by
  the fencing token. The measured recovery-to-reclaim interval was
  **1,725 ms** in the focused run.
- Database outage: the test stopped and restarted only the named primary
  disposable PostgreSQL container. The worker did not report false completion,
  made five bounded completion attempts while unavailable, and a second worker
  recovered the expired job to `SUCCEEDED`. Recovery after database restoration
  took **1,833 ms** in the focused run.
- Two-process bounded benchmark: **4 fixture jobs**, two workers, a controlled
  1,500 ms handler hold, **2 jobs per worker**, no errors/retries, and two
  lease renewals per worker. Per-worker throughput was **0.596 jobs/s**;
  claim p50/p95/p99 was **9.207/45.834/45.834 ms** and
  **9.203/34.980/34.980 ms**. Lease-renewal p50/p95/p99 was
  **11.809/21.681/21.681 ms** and **12.037/25.886/25.886 ms**. Measured
  worker CPU was **30.72%/31.57%**, maximum RSS **223.73/226.16 MiB**, and
  PostgreSQL connections **2 per worker**. These measurements are isolated
  per process; the one-second crash-fixture CPU sample rounded to zero and is
  not used as the benchmark CPU result.
- These are controlled queue-mechanics fixtures, not production job-handler
  throughput. They do not measure multiple database nodes, production traffic,
  or global capacity.
- The final two actual workspace gates each passed with API **238/238**, Web
  **11/11**, and database-safety **12/12**, zero skips; typechecks, lint and
  API/Web production builds passed. Gate #2 followed Gate #1 immediately with
  no source changes between them.
- The guarded M17.1 PostgreSQL run `8c2df7aa` applied **33 migrations**;
  status was current and the guarded primary/shadow schema diff reported
  **No difference detected**. Primary: `127.0.0.1:55459`,
  `m171_8c2df7aa_primary_test`, system identifier
  `7716049928397889570`. Shadow: `127.0.0.1:55460`,
  `m171_8c2df7aa_shadow_test`, system identifier
  `7716049928930557985`.

## Evidence and safety boundaries

Historical and current local test records are stored under the Git-ignored
`.m16-local/` development evidence directory, with historical results separate
from `current-m17.json`. M17.1 results and worker measurements are recorded in
that current registry; M0–M16 historical results were not rewritten.
`.m16-local/` is excluded by both
`.gitignore` and `.dockerignore`; the production image copies only explicit
build/runtime paths and does not copy this directory. Raw logs and benchmark
artifacts must remain local and contain no secrets or customer data.

M16 results are historical single-runtime loopback evidence only. They are not
distributed-worker evidence or 50–70 million customer capacity evidence. The
M17 disposable PostgreSQL instance was used only through the guarded migration
and test wrappers. `novaedge_m2_dev` was not contacted or modified. The
disposable database is removed only after final identity rechecks.

## Acceptance status and limits

The actual workspace gate is the root `npm run check` script: typecheck, lint,
database-safety tests, complete API/Web tests and production builds. M17's
earlier gates passed API **233/233**, Web **11/11**, and database-safety
**12/12**. M17.1 then passed two consecutive complete gates: each reported API
**238/238**, Web **11/11**, and database-safety **12/12**, with zero skips;
typechecks, lint and production builds passed. Gate #2 immediately followed
Gate #1 without source changes. The M17.1 guarded PostgreSQL migration status
and schema diff, real-process crash and outage tests, worker-auth regressions,
resource benchmark and Compose validation also passed.

M17.1 is **PASS for local acceptance**. It does not imply a deployed worker,
production availability, multi-node database operation, distributed queue
consistency, or 50–70 million customer capacity. The M17.1 run used two worker
processes and one local PostgreSQL instance; the benchmark uses controlled
fixture handlers and is not representative business-job throughput.

External DNS verification, ACME issuance, email delivery, analytics processing,
multi-region operation and public runtime activation are not evidenced here.
TLS queue completion records dispatch only; it does not claim certificate
issuance.
