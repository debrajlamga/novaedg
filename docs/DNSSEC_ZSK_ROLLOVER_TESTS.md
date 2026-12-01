# Local ZSK Rollover Test Guide

## Local staged workflow

The rollover API creates a replacement ZSK in rollover state. The signing
worker publishes the replacement DNSKEY and signs the zone with both the
existing and replacement ZSK. It then persists a `WAITING_ROLLOVER` phase for
at least `max(default TTL, 300 seconds)`. After the wait, it retires the old
rollover key, signs with the replacement, validates the candidate and activates
the final snapshot.

The API integration test initiates rollover through the real application and
starts `src/worker.ts` as a separate process connected to the test database.
It verifies persisted job phases, worker-produced snapshots, DNSKEY/A/RRSIG
responses, and old-key retirement. It advances the job's due time in the
fixture rather than sleeping for a production TTL.

The BIND `delv` integration test independently validates real loopback
responses for dual-signing and final replacement-only snapshots produced by
the database-backed worker lifecycle. It also verifies that old-key signatures
combined with a replacement-only DNSKEY set are rejected. Direct RRSIG queries
are checked over TCP; UDP must return a complete answer or set truncation.

The worker is gracefully stopped while the job remains in persisted
`WAITING_ROLLOVER`; a later process completes the final signing/retirement
phase. Recovery tests also inject replacement-key decryption, lease-renewal,
old-key retirement delegate and snapshot activation failures. They verify
retry/API state and that the retained dual snapshot remains BIND-valid.

The M7.4 crash test additionally pauses a separate worker process at entry to
its first `crypto.sign` call, confirms the durable claim/lease, and terminates
it with `SIGKILL`. After test-controlled lease expiry, two workers race to
recover; only one claim succeeds. The test verifies the previous active
snapshot remains safe, then independently validates the recovered dual and
replacement-only snapshots with BIND and checks served DNSKEY/A/RRSIG records.

The rollover recovery matrix also fails signed-snapshot persistence during
the second signature-row insert and fails retry-state persistence after a
rollover operation error. In each case the prior active snapshot remains
intact and BIND-valid; a bounded retry or lease-expiry reclaim completes
recovery. The retry-state persistence failure is injected at the Prisma
delegate boundary, not by interrupting PostgreSQL.

## Execute

```sh
npm run test --workspace @novaedge/api
```

## Coverage limits

The crash is synchronized at entry to the signing call, before snapshot
transaction writes; it does not simulate a crash midway through a database
transaction. The snapshot-construction test separately injects a failure
inside that transaction. A real PostgreSQL network outage is not tested.
Production TTL and external parent-side DS coordination are not exercised.

This is ZSK rollover only. Production KSK rollover requires parent DS
coordination and is not claimed complete.

See [M7.4_IMPLEMENTATION_REPORT.md](M7.4_IMPLEMENTATION_REPORT.md) and
[M7.4_ACCEPTANCE_CHECKLIST.md](M7.4_ACCEPTANCE_CHECKLIST.md) for current
acceptance results.
