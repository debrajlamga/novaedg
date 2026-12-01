# M7 DNSSEC Authoritative Integration

## Status boundary

M7 integrates local DNSSEC signing with the M5 authoritative UDP/TCP server.
The listener is locally testable; public delegation, Internet reachability and
public DNSSEC validation are not available or claimed.

## Snapshot lifecycle

1. The authoritative loader reads a zone, SOA, active public keys, signatures,
   NSEC records and signing state from the existing M3/M6 data models.
2. The zone source hash covers normalized zone data and SOA values. A second
   snapshot hash combines that value with the active key tags.
3. Before activation, the loader checks snapshot identity and serial, rebuilds
   every RRset (including SOA, DNSKEY and NSEC), and verifies every RRSIG using
   the corresponding public key.
4. Only a complete valid snapshot replaces the active in-memory snapshot.
   Reload failures preserve a previously active signed snapshot; a new invalid
   signed zone is not exposed as unsigned data.
5. Signing persists candidate signatures/NSEC data and state transactionally.
   It asks the loader to activate the candidate and restores the previous
   signing state if activation fails. Candidate data is removed only after a
   successful activation.

After a DNSSEC-enabled zone mutation, the query manager marks that zone
unavailable so stale signatures are not served as if they authenticate
modified data. DNSSEC queries return SERVFAIL until a complete current snapshot
has been signed, verified, and activated. An unchanged prior snapshot is
preserved through signing/activation failures; it is not served for a changed
source version.

## Query path

- DNSKEY returns active public KSK/ZSK records. The DNSKEY RRset carries its
  KSK-generated RRSIG.
- With EDNS DO set, answers include signatures covering each returned RRset.
  DNSKEY, SOA and NSEC signatures are handled alongside ordinary supported
  record types.
- DNSSEC negative answers include signed SOA and NSEC proofs for NODATA and
  NXDOMAIN. NSEC3 is not implemented.
- DNSSEC-enabled queries fail with SERVFAIL if the active snapshot has expired
  or future signatures, or if an answer/proof lacks a currently valid RRSIG.
- DO=0 clients do not receive unsolicited RRSIG records.
- EDNS version errors and malformed options are rejected safely. UDP responses
  are bounded to 1232 bytes; oversized replies set TC and clients can retry on
  TCP.
- Out-of-zone queries are refused; in-zone nonexistent owners return NXDOMAIN,
  while existing owners without the requested type return NODATA.

## Algorithms and key custody

- DNSKEY algorithm 13: ECDSAP256SHA256, implemented with Node.js/OpenSSL crypto.
- DS digest type 2: SHA-256 over canonical owner wire name and DNSKEY RDATA.
- KSK signs DNSKEY; ZSK signs zone RRsets and NSEC.
- NSEC supplies authenticated denial of existence. NSEC3 is not supported.
- Private key material remains encrypted in the existing M6 storage design and
  is never returned by DNSSEC APIs or query responses.
- The local AES-256-GCM master-key model is not an HSM/KMS and is not a
  production key-custody claim.

## Zone updates and rollover

The API persists one signing job per zone. Record mutations upsert that job in
the same database transaction as the mutation, resetting retry/lease state so
the latest requested data wins. The worker claims due work using guarded
database updates and a lease, then invokes the existing authorized signing
implementation using a zone/actor-bound HMAC token. Duplicate workers cannot
claim the same pending job.

Signing computes from current persisted zone data and current key state. A
candidate whose source/key identity changes before activation is rejected.
The signed serial advances from the last active signed serial. A complete
candidate is cryptographically checked before atomic activation. Worker
failures are logged and surfaced in job status with bounded retries,
exponential backoff capped at one hour, and a terminal `FAILED` state after
the configured maximum. A leased `RUNNING` job can be reclaimed after worker
restart/lease expiry.

The mutation path marks a signed zone unavailable from inside the database
transaction, before the commit becomes visible, closing the stale-answer
window between DB commit and API response. If the transaction/commit fails
after invalidation, the manager reloads persisted state to restore the previous
snapshot when it still matches; reload failures are logged and the zone stays
unavailable.

The first queued rollover signing stage publishes the rollover and replacement
active ZSKs together, signs RRsets with both, and activates only after
verification. The second stage becomes eligible after
`max(zone default TTL, 300 seconds)`; it retires rollover key records, re-signs
with the replacement active key and activates the replacement-only snapshot.
The local API integration test exercises both stages and competing worker
claims. Production KSK rollover, parent DS coordination, and failure injection
for every stage are not implemented.

The local Compose file includes a distinct worker service; API and worker
processes use the same local database and configured signing encryption secret.
The worker runs the existing domain monitor sweep, which also processes due
DNSSEC jobs.

## Status and APIs

DNSSEC status distinguishes local activation from public operation. The API
returns `publicOperational: false` and `independentValidationStatus:
NOT_TESTED` for a configured zone; local fixture validation is not represented
as validation of every zone. The dashboard shows snapshot activation, version,
serial, signature/NSEC counts, expiry, DS output and public-validation
boundaries without exposing private keys.

Existing API routes remain under `/api/v1`:

- `GET /dns/zones/:id/dnssec`
- `POST /dns/zones/:id/dnssec/enable`
- `POST /dns/zones/:id/dnssec/disable`
- `POST /dns/zones/:id/dnssec/keys`
- `POST /dns/zones/:id/dnssec/sign`
- `GET /dns/zones/:id/dnssec/validate`
- `POST /dns/zones/:id/dnssec/rollover`

Routes apply organization membership checks; signing/key mutations require
Owner/Admin access.

## Deferred and blocked work

- NSEC3.
- Broader failure recovery tests and independent-validator negative cases for
  tampered data, expired/future signatures, missing DNSKEY/RRSIG and rollover.
- Production KSK rollover with parent DS coordination.
- Persisted independent validation evidence per zone.
- Public nameservers, parent DS publication and public resolver checks.
- Production KMS/HSM integration, key backup/recovery drills and deployment
  security review.
