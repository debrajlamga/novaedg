# M7 Local DNSSEC Integration Testing

## Prerequisites

- Node.js 22 and npm dependencies installed.
- BIND `delv` for the independent-validator test. The test is skipped when
  `delv` is unavailable.
- No public domain, VPS, external DNS credentials or production key is needed.

## Targeted tests

```sh
npm run test --workspace @novaedge/api -- --test-name-pattern='DNSSEC DO|DO=0|fail closed|BIND delv|DNS zone, record, import/export'
```

The tests create ephemeral P-256 KSK/ZSK material and start the authoritative
service on loopback UDP and TCP. Direct packet checks exercise UDP A and TCP
DNSKEY/RRSIG responses. BIND `delv` independently validates fixture A/AAAA,
NODATA and NXDOMAIN responses over UDP with a DS trust anchor, plus dual-key
and replacement-only rollover snapshots. Negative fixtures verify rejection
of a wrong DS/DNSKEY, missing DNSKEY, modified data/signature, invalid NSEC
proof and inconsistent key retirement. The test fixture and trust anchor are
temporary and do not represent a production delegation. Packet-level checks
also cover DO=0, negative NSEC proofs, UDP truncation and TCP response
behavior.

## Full local checks

```sh
npm run check
npm audit
npm exec --workspace @novaedge/api -- prisma validate
npm run db:status --workspace @novaedge/api
docker compose --env-file .env.example -f compose.yaml config --quiet
```

These are local code/schema/configuration checks. A successful Compose config
parse does not mean Docker containers were built or started. Migration status
uses the explicitly verified disposable target, not the API's `.env` database.

The local Compose definition has a dedicated `worker` service which polls for
DNSSEC signing work as well as domain verification/monitoring. The API service
does not run duplicate worker polling. `docker compose up` requires Docker
daemon access; image builds cannot be validated when the caller is denied
access to `/var/run/docker.sock`.

Set `DNSSEC_MASTER_KEY` only in the local environment when enabling DNSSEC;
Compose passes it to both API and worker processes but does not print or store
its value in source control.

## Validation scope

`delv` independently follows the test trust anchor to DNSKEY and verifies the
fixture's signed A/AAAA and negative responses. It does not validate public
delegation, the production dashboard's zones, NSEC3, key rollover across
parent DS publication, or every EDNS/large-packet behavior. Per-zone API status
therefore remains `NOT_TESTED` for independent validation.

The API integration test exercises record mutation -> signing job -> signed
activation, mutation during signing, competing mutations/worker claims,
expired-lease recovery, lease renewal, bounded signing failure and recovery.
It moves the rollover job's due time into the past in the test fixture rather
than waiting for a real TTL interval. Database outages, process termination
during active signing, every rollover interruption and independent inspection
of invalid-time/missing-RRSIG records remain untested. Those invalid-time and
missing-signature cases currently receive SERVFAIL before `delv` can observe
their RRSIG data.

See [M7.2_IMPLEMENTATION_REPORT.md](M7.2_IMPLEMENTATION_REPORT.md),
[DNSSEC_FAILURE_RECOVERY.md](DNSSEC_FAILURE_RECOVERY.md),
[DNSSEC_INDEPENDENT_VALIDATION.md](DNSSEC_INDEPENDENT_VALIDATION.md), and
[DNSSEC_ZSK_ROLLOVER_TESTS.md](DNSSEC_ZSK_ROLLOVER_TESTS.md) for exact evidence
and remaining limits.
