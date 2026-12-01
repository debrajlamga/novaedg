# Independent DNSSEC Validation

## Validator and test boundary

The integration tests use BIND `delv` as an independent validator. Test
fixtures generate ephemeral P-256 KSK/ZSK keys, serve real DNS responses from
the authoritative implementation on loopback, and provide `delv` a temporary
static DS trust anchor derived from the KSK. No public delegation or production
trust anchor is involved.

The test captures BIND stdout/stderr, asserts validation/rejection outcomes,
and emits validator diagnostics in the test report. These results validate
only the served local fixtures.

## Verified outcomes

BIND `delv` reports `fully validated` for:

- Signed A responses.
- An AAAA NODATA response at an existing owner.
- NXDOMAIN with the fixture's NSEC proof.
- Responses served over the local UDP authority.
- A dual-signing ZSK snapshot.
- A final replacement-only ZSK snapshot after old-key retirement.
- Dual and final snapshots produced by the actual database-backed worker
  rollover lifecycle, queried over loopback UDP and checked with BIND `delv`.
- Dual and final snapshots recovered after an abrupt active-signing worker
  termination; BIND validates both snapshots after competing workers race to
  reclaim the expired lease.
- The pre-existing active snapshot retained after signed-snapshot transaction
  failure, followed by the complete recovered snapshot after retry.

Direct packet integration checks separately verify TCP DNSKEY/RRSIG answers;
the BIND `delv` validation calls use UDP and are not represented as TCP
validator runs.

It rejects the following fixtures, with observed diagnostic categories:

| Fixture | BIND result |
| --- | --- |
| Wrong DS trust anchor | `broken trust chain` |
| Wrong or missing DNSKEY | `no valid RRSIG` / `broken trust chain` |
| Modified A data with unchanged RRSIG | `RRSIG failed to verify` |
| Modified RRSIG bytes | `RRSIG failed to verify` |
| Invalid NSEC content with stale signature | `RRSIG failed to verify` / broken trust chain |
| Old-key signatures after publishing a replacement-only keyset | `no valid RRSIG` |
| Expired, cryptographically valid RRSIG | `RRSIG has expired` |
| Future-inception, cryptographically valid RRSIG | `RRSIG validity period has not begun` |
| Missing RRSIG with secure trust anchor | `got insecure response; parent indicates it should be secure` / `insecurity proof failed` |

The test fixtures construct the expired and future-inception RRSIGs with real
P-256 DNSSEC keys and corresponding signatures; the time fields are the
intentionally invalid part. The missing-signature case omits the A RRSIG while
retaining the DNSKEY chain and A answer. The independent test server is
loopback-only and separate from NOVAEDGE's signer/verifier.

Captured BIND output is emitted as test diagnostics. Representative lines:

```text
;; validating example.test/A: verify failure: RRSIG has expired
;; validating example.test/A: verify failure: RRSIG validity period has not begun
;; validating example.test/A: got insecure response; parent indicates it should be secure
; fully validated
```

## Fail-closed behavior and limitations

The NOVAEDGE authoritative server independently has tests that return SERVFAIL
for missing or expired signatures. The controlled fixtures above intentionally
bypass that application path so BIND can inspect the invalid material; they
are separate oracles and do not weaken production query behavior.

The DB-worker rollover test validates A/DNSKEY/RRSIG responses. Large direct
RRSIG RRsets may be truncated over UDP; the test verifies the UDP response is
complete or marked truncated and then checks the complete direct RRSIG answer
over TCP. BIND `delv` validation in this fixture uses UDP; TCP response
handling is separately asserted by the integration test.

These are local fixtures, not a public delegation, recursive-resolver survey,
or parent DS coordination test.

The retry-state persistence failure test preserves the already active
dual-signing snapshot while the worker waits for lease expiry; the final
replacement-only snapshot is independently validated after recovery. The
database write failure is injected at the Prisma delegate boundary rather
than by interrupting PostgreSQL itself.

## Run

```sh
npm run test --workspace @novaedge/api
```

The validator tests skip when `delv` is not installed. A skipped test is not a
validation pass. Test details and current gaps are summarized in
[M7.4_IMPLEMENTATION_REPORT.md](M7.4_IMPLEMENTATION_REPORT.md) and
[M7.4_ACCEPTANCE_CHECKLIST.md](M7.4_ACCEPTANCE_CHECKLIST.md).
