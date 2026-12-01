# M6 DNSSEC Progress

## Status

**LOCAL FOUNDATION PASS / PUBLIC DNSSEC BLOCKED**

## Implemented

- ECDSAP256SHA256 key generation.
- AES-256-GCM private-key encryption.
- KSK/ZSK public metadata.
- SHA-256 DS generation.
- RRSIG generation and independent verification.
- Signature expiration/inception checks.
- NSEC chain generation.
- DNSSEC database state, keys, signatures and NSEC models.
- Enable/disable/key/sign/validate/rollover APIs.
- Zone dashboard DNSSEC controls.

## Deferred to M7 or blocked

- Authoritative DNSKEY/RRSIG packet integration was completed as M7 local work.
- Public DS publication.
- Public resolver validation.
- KSK full rollover procedure.
- NSEC3.
- Production HSM/KMS key custody.
- Public authoritative packet publication.

See [M7_ARCHITECTURE.md](M7_ARCHITECTURE.md) for the integration boundary and
remaining local limitations.
