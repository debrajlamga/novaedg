# M7 DNSSEC Integration Stabilization Progress

## Status

**M7.4 LOCAL ACCEPTANCE PASS / DOCKER BUILDS BLOCKED /
PUBLIC DNSSEC BLOCKED**

## Implemented and locally verified

- Durable per-zone signing job with uniqueness, leases, bounded exponential
  retries, terminal failure status, expired-lease recovery, and lease renewal
  during long signing work.
- Zone record create/update/delete/import/default-TTL mutations enqueue or reset
  signing work. A changed signed zone is unavailable to DNS queries until a
  newly verified snapshot activates.
- Signing reads the current zone/key state, checks candidate source and key
  identity, advances the signed SOA serial, verifies signatures, and only then
  atomically activates the new snapshot. A stale job cannot overwrite newer
  job state because completion is guarded by status and attempt number.
- ZSK rollover publishes signatures for both old rollover and replacement
  active ZSKs, waits at least `max(default TTL, 300 seconds)`, then retires the
  old key and signs/activates the replacement-only snapshot.
- Fixed DER-to-DNSSEC ECDSA conversion when an integer component is shorter
  than 32 bytes; added deterministic regression coverage.
- API integration tests pause signing while concurrent mutations arrive,
  assert stale candidates cannot activate, verify latest-version activation,
  exercise duplicate claims and retry recovery, and simulate key/decryption/
  activation failures.
- BIND `delv` independently validates signed loopback UDP responses, NODATA,
  NXDOMAIN, valid dual-signing and replacement-only ZSK snapshots. Direct
  packet tests also verify TCP DNSKEY/RRSIG responses. The validator rejects
  wrong DS/DNSKEY, missing DNSKEY, modified data/signatures and invalid NSEC
  proof fixtures.
- Controlled local fixtures now serve cryptographically valid-but-expired and
  future-inception RRSIGs, plus a missing-RRSIG answer, directly to BIND
  `delv`. BIND reports expiration, not-yet-valid inception, and failure of the
  expected secure chain respectively; these are independent-validator results,
  distinct from NOVAEDGE's SERVFAIL behavior.
- The database-backed rollover integration launches the actual worker as a
  child process, validates its dual and final snapshots over loopback with
  BIND, verifies DNSKEY/A/RRSIG responses, and resumes persisted rollover
  state in a later worker process. It covers mutation during rollover,
  deterministic lease-renewal/retirement/activation failures, retry state,
  safe prior-snapshot service, and final old-key retirement.
- A deterministic active-signing crash test pauses a child worker at entry to
  `crypto.sign`, confirms its claimed job and lease, terminates it with
  `SIGKILL`, and starts two recovery workers after test-controlled lease
  expiry. A single worker claims the job; the recovered dual and final
  snapshots pass independent BIND validation.
- An injected failure during signature-row persistence rolls back the
  snapshot transaction. The old active snapshot and rows remain intact; a
  bounded retry later activates a complete BIND-valid snapshot.
- A retry-state write failure leaves the already-claimed job `RUNNING` under
  its lease. The worker logs and rethrows the persistence error, does not
  spin or mark success, and a newly started worker recovers after lease
  expiry.
- Local Docker Compose now includes a worker service so queued jobs can execute
  in the local Compose architecture.

## Remaining limitations

- The retry scheduling outage is injected at the Prisma delegate boundary;
  PostgreSQL itself was not stopped and a real network disconnect/reconnect
  remains **NOT TESTED**.
- The original intermittent signing failure's log is unavailable. The fixed
  ECDSA padding defect has regression coverage, but historical causality
  remains **UNKNOWN**.
- Docker daemon access was rechecked and remains denied at
  `/var/run/docker.sock`; no permissions were changed.
- Public DNSSEC and production KSK rollover require authorized external
  infrastructure and parent DS coordination.

## Quality gate

- Two consecutive final `npm run check` executions passed: each reported 68
  API tests and 6 Web tests passing, with zero failures or skips; TypeScript,
  lint and production builds passed.
- Twice: `npm audit` reported zero vulnerabilities; Prisma schema validation
  passed; all 10 migrations were applied and the schema was up to date; local
  Compose configuration parsed successfully.
- Docker API/worker/Web image builds remain **BLOCKED** and are not implied
  by Compose parsing.

See [M7_FINAL_REPORT.md](M7_FINAL_REPORT.md),
[M7.4_IMPLEMENTATION_REPORT.md](M7.4_IMPLEMENTATION_REPORT.md),
[M7.4_ACCEPTANCE_CHECKLIST.md](M7.4_ACCEPTANCE_CHECKLIST.md),
[M7.3_IMPLEMENTATION_REPORT.md](M7.3_IMPLEMENTATION_REPORT.md),
[M7.2_IMPLEMENTATION_REPORT.md](M7.2_IMPLEMENTATION_REPORT.md), and
[M7.1_IMPLEMENTATION_PLAN.md](M7.1_IMPLEMENTATION_PLAN.md) for closure evidence.
