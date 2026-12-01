# M6 DNSSEC Technical Design

## Signing flow

1. Enable DNSSEC for a zone.
2. Generate KSK and ZSK.
3. Store encrypted private keys and public metadata.
4. Load zone RRsets.
5. Sign ZSK-covered RRsets.
6. Sign DNSKEY RRset with KSK.
7. Generate NSEC owner chain.
8. Store signatures atomically.
9. Validate signatures and time windows.
10. Activate only valid local signing state.

## Validation

Validation checks:

- Key tag and algorithm.
- Signature inception and expiration.
- DNSKEY RRset consistency.
- RRSIG signature over stored RRset.
- Missing DNSKEY or RRSIG detection.
- Mismatched zone data detection.

## M6 scope and M7 integration

- NSEC3 is not implemented.
- M6 established signing/storage APIs; authoritative DNS packet integration is
  documented and tested in [M7_ARCHITECTURE.md](M7_ARCHITECTURE.md).
- Public DS publication is not implemented.
