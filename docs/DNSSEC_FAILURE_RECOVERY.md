# DNSSEC Signing Failure and Recovery

## Signing-job guarantees

A zone has one durable signing job. Mutations enqueue or reset it in the same
database transaction as the zone change. The worker claims a due job with a
conditional update, increments its attempt, and holds a renewable lease.
Renewal, completion and failure updates are guarded by job status and attempt,
so a worker that lost ownership cannot complete a later attempt.

The worker signs current persisted zone/key state. Before signing and before
activation, source version, key identity and SOA state are checked. Candidate
signatures are verified before the authoritative manager atomically switches
to the new snapshot. A mutation to a signed zone blocks queries until a valid
current snapshot is activated; DNSSEC queries do not get stale signatures
presented as current data.

Failures are recorded with bounded exponential retry delay, capped at one
hour, and become terminal after the configured maximum attempts. A later
authorized mutation can enqueue a fresh attempt. There is no success-shaped
fallback for signing or activation errors.

## Verified failure and recovery cases

The API integration tests exercise the real database-backed mutation and
worker path for:

- Active signing paused before activation while two record mutations arrive.
- Duplicate worker claims and an expired lease recovered by a subsequent
  worker run.
- A failed signing caused by unavailable/retired key state.
- Encrypted private-key corruption and decryption failure.
- Injected snapshot reload/activation failure.
- Retry scheduling, terminal failure, SERVFAIL while no safe snapshot exists,
  and recovery after a later authorized mutation.
- Stale signing candidate rejection and eventual signing of the latest zone
  version/serial.
- Lease renewal while work is in progress.
- Lease-renewal Prisma delegate failure: the error is logged and a failed
  renewal does not move the persisted lease forward.
- During ZSK rollover, deterministic key-decryption, key-retirement delegate
  and snapshot activation failures. Each leaves a retryable persisted state;
  the still-valid dual snapshot remains independently verifiable.
- A real worker process stopped gracefully while the job is in persisted
  `WAITING_ROLLOVER`; a later worker process recovers and completes the
  rollover.
- Abrupt worker termination during active signing. A test preload blocks the
  child process at entry to its first `crypto.sign` call, confirms the
  persisted claim and lease, then sends `SIGKILL`. After deterministic lease
  expiry, two worker processes race to recover; one claim wins and dual/final
  snapshots pass independent BIND validation.
- Signed-snapshot construction failure during the real persistence
  transaction. Failure on the second signature insert rolls back the
  transaction, leaves prior rows and active snapshot intact, records a
  bounded retry, and recovers after the injected failure is removed.
- Retry-state persistence failure after a rollover operation fails. The
  Prisma job-update delegate throws; the job remains `RUNNING` under its
  existing lease, the worker logs and rethrows the persistence error, and
  polling does not start an unbounded retry loop. A newly started worker
  recovers after lease expiry and independently validates the final snapshot.

Expected log entries from deliberate failure injection are part of the test
output; they are not successful signing results.

## Failure-injection boundaries and limitations

Retry-state persistence failure is injected at the Prisma delegate boundary.
This models a failed database write while preserving the committed job claim,
but does not stop PostgreSQL or sever its network connection. A real
PostgreSQL disconnect/reconnect is **NOT TESTED**. The test verifies the
application behavior on a failed persistence operation: the row remains
`RUNNING` with a lease, retry metadata cannot be persisted while the write
fails, and lease expiry enables a new worker process to recover it. The
worker emits an explicit log because the failure details cannot be written to
the unavailable database.

The crash test terminates the worker while execution is paused at the first
cryptographic signing call and before snapshot persistence starts. It verifies
crash recovery without partial candidate writes; it does not simulate a crash
mid-transaction. The snapshot test separately injects failure during
transactional candidate persistence.

The original intermittent signing failure's historical root cause remains
**UNKNOWN** because the original log is unavailable. Repeated successful
runs do not prove the ECDSA padding fix caused that historical failure to
stop.

## Operator-facing status

Inspect the zone's signing job status, phase, attempt count, scheduled retry,
last error and active signed snapshot through the DNSSEC operational API and
dashboard. A terminal failure must remain visible as failure; do not infer
success from an old active snapshot. For a changed signed zone, unavailable
DNS answers are safer than serving stale signatures.

See [M7.4_IMPLEMENTATION_REPORT.md](M7.4_IMPLEMENTATION_REPORT.md) and
[M7.4_ACCEPTANCE_CHECKLIST.md](M7.4_ACCEPTANCE_CHECKLIST.md) for current
acceptance results and [M7_LOCAL_TESTING.md](M7_LOCAL_TESTING.md) for commands.
