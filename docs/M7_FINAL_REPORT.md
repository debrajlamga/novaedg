# M7 DNSSEC Integration — Current Closure Status

> **Current M7.4 status supersedes the historical M7.3 and M7.1 reports below.**
> The latest acceptance evidence and exact quality-gate results are maintained
> in [M7.4_IMPLEMENTATION_REPORT.md](M7.4_IMPLEMENTATION_REPORT.md) and
> [M7.4_ACCEPTANCE_CHECKLIST.md](M7.4_ACCEPTANCE_CHECKLIST.md).

## Current verdict

**M7 LOCAL ACCEPTANCE: PASS** for the locally testable implementation and
verification criteria. M7.4 adds deterministic active-signing worker
termination/recovery, atomic snapshot-construction failure/recovery, and
retry-state persistence-failure/recovery coverage. The database outage is
injected at the Prisma delegate boundary; an actual PostgreSQL network
disconnect was not performed.

**Docker image builds: BLOCKED** because access to `/var/run/docker.sock` is
denied. **Public DNSSEC: BLOCKED** until authorized external infrastructure
and parent DS coordination exist. No public changes were made and M8 was not
started. The historical intermittent signing failure's root cause remains
**UNKNOWN** because its original log is unavailable.

The detailed report is authoritative for M7.4:
[M7.4_IMPLEMENTATION_REPORT.md](M7.4_IMPLEMENTATION_REPORT.md).

---

# Historical M7.1 DNSSEC Integration Stabilization Report

## Verdict

**M7.1: INCOMPLETE for full local acceptance.** The signing/activation
automation, locally testable ZSK rollover, local validation path and full
software quality gate passed. The broader failure/recovery and independent
validator matrix remain incomplete.

**Public DNSSEC: BLOCKED.** No public domain, VPS, delegation or production
credentials were used. M8 was not started.

## Audit findings

The M5 authoritative listener and M6 DNSSEC signer/snapshot machinery were
already integrated for DNSKEY, DO-aware RRSIG, NSEC proofs, EDNS, UDP/TCP, and
independent fixture validation. The missing operational link was that record
mutations did not automatically trigger signing. There was an existing
background monitor worker but the local Compose setup did not run a worker
service. ZSK rollover had no complete overlap/wait/retirement orchestration.
The previously intermittent signing failure had no proven cause until the
ECDSA conversion path was examined.

## Implementation

### Automatic signing and snapshot activation

- Added one durable signing job per zone, upserted transactionally with DNS
  record changes, imports and default-TTL changes.
- Added conditional job claiming, leases, crash recovery, bounded exponential
  retries, maximum attempts and terminal failure status.
- Worker calls the existing signer through an internal HMAC-authenticated
  request bound to zone and actor identifiers.
- The signing operation uses current persisted zone/key state. Source/key
  identity and SOA serial are checked before activation. A candidate is
  verified before the active in-memory snapshot switches atomically.
- Mutation marks the signed zone unavailable from inside its database
  transaction before commit, closing the stale-answer timing window.
  Authoritative DNS queries return SERVFAIL rather than presenting signatures
  for outdated zone data. If commit fails after invalidation, persisted state
  is reloaded to restore the prior snapshot if still valid.
- Serial calculation follows the prior signed serial so key/data changes
  advance the activated signed serial.
- Competing worker claims are exercised concurrently in an API integration
  test; one job claim wins. Candidate/job completion updates are guarded so a
  reset job is not marked complete by an earlier attempt.
- The local Compose stack now includes a worker service, allowing queued jobs
  to be processed when the stack can be run.

### ZSK rollover

The first signing stage publishes the old rollover ZSK and replacement active
ZSK and signs the zone with both. A persisted wait stage lasts at least
`max(default TTL, 300 seconds)`. The later stage retires rollover keys, signs
with the replacement key and activates the replacement-only snapshot.
Integration tests cover both stages and confirm the rollover key is retired.
The test advances the job's due time rather than waiting for the real TTL.

This is not a production KSK rollover protocol. Parent DS coordination,
external validation and production rollout/rollback are unavailable.

### Intermittent signing failure

Found a concrete defect in DER ECDSA to DNSSEC signature conversion: when an
ECDSA integer was less than 32 bytes, a negative-index buffer slice could
truncate that component. The converter now left-pads each integer to exactly
32 bytes. A deterministic regression test asserts the 64-byte raw signature
encoding. The original transient failure log was not available, so causality
cannot be proven, but this bug is a strong likely cause. The full check passed
twice after the fix; this does not prove the transient can never recur.

### Independent DNSSEC validation

BIND `delv` is used as an independent validator against real loopback UDP/TCP
authoritative responses. It reports successful fixture A/AAAA and negative
response validation with a local DS trust anchor, and rejects a mismatched DS
trust anchor (`broken trust chain`). The validator's output is checked, not
only its process exit code.

Independent validation now also rejects modified A data served with the
unchanged original RRSIG. Still missing are expired and not-yet-valid
signatures, missing RRSIG/DNSKEY, DNSKEY mismatch separate from DS mismatch,
and rollover response validation. Current evidence must not be interpreted as
a complete validator failure matrix or public validation.

## API, dashboard, and database

- Existing DNSSEC API and dashboard remain in use; the dashboard now exposes
  signing job/retry/error and rollover-wait state without claiming public
  validation.
- Added `DnssecSigningJob` schema and two additive migrations for job/rollover
  phase state. Prisma reports 10 migrations applied and the local database up
  to date.
- Private keys are not returned. HMAC internal signing authorization is
  server-generated and uses timing-safe comparison.
- Local AES-GCM key encryption still does not provide HSM/KMS-grade custody.
  Production use requires external key custody, access policy, recovery and
  operational security review.

## Verification results

| Check | Result | Evidence |
| --- | --- | --- |
| Focused DNSSEC/API suite | **PASS** | 65 API tests, including `delv`, tampered data, auto-signing, parallel job claims and rollover stages |
| Full API tests | **PASS** | Latest run: 65 passed, 0 failed (prior full runs: 64 passed) |
| Web tests | **PASS** | 6 passed in all four full-check runs |
| TypeScript | **PASS** | API and Web in each `npm run check` |
| ESLint | **PASS** | API and Web in each `npm run check` |
| API/Web production builds | **PASS** | Both completed in each `npm run check` |
| Full quality gate | **PASS** | Four successful `npm run check` runs; the latest included independent tampered-data rejection |
| Dependency audit | **PASS** | `npm audit`: zero known vulnerabilities |
| Prisma validation | **PASS** | Schema valid |
| Migration status | **PASS** | 10 migrations found; database up to date |
| Local Compose config | **PASS** | Parsed with `--env-file .env.example` |
| Production Compose config | **PASS** | Interpolation validated with non-secret placeholder values; no production environment or credentials were used |
| Docker API/worker/Web image builds | **BLOCKED** | Docker daemon denied access to `/var/run/docker.sock`; current account is not in Docker group |
| Public DNSSEC | **BLOCKED** | No authorized public domain, delegation, nameserver or external infrastructure |

No system permissions were modified and no sudo command was used. To unblock
Docker builds, an administrator or the user with appropriate authority should
grant Docker daemon access through the host's approved policy, then run the
three image targets. Do not change the socket mode/ownership as a workaround.

## Remaining acceptance gaps

1. Add an in-flight zone-update race test that pauses signing while another
   mutation commits, then verifies latest-version eventual activation and
   stale-signature rejection.
2. Add injected integration failures for database outage, worker termination
   and restart, key decryption configuration loss, signer failure and snapshot
   activation failure; verify API/dashboard state and recovery.
3. Expand independent `delv` failure fixtures to cover expiration/inception,
   missing RRSIG/DNSKEY and rollover responses.
4. Build API, worker and Web images after authorized Docker access is available.
5. Production KSK rollover, parent DS coordination, external KMS/HSM, NSEC3,
   public deployment and public validation remain future, separately
   authorized work.

Four full `npm run check` executions passed. The latest run includes both the
transaction-scoped invalidation fix and independent tampered-data rejection.
Because independent failure/recovery acceptance remains incomplete, milestone
status is **INCOMPLETE**, not PASS. Public DNSSEC remains **BLOCKED**.
