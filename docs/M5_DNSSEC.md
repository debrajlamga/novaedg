# M5 DNSSEC Architecture

DNSSEC is **NOT IMPLEMENTED** in M5. The system has no signing keys or fake
signatures.

Future implementation requirements:

- KSK/ZSK design or provider-managed signing.
- Secure HSM/KMS private-key storage.
- DNSKEY publication.
- DS parent delegation.
- RRSIG signing with validity windows.
- NSEC or NSEC3 denial of existence.
- Key rollover and emergency revoke procedures.
- Independent public resolver validation.

Do not claim public DNSSEC until key material and the authoritative provider
are deployed and independently validated.
