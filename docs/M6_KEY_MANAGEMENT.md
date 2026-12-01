# M6 DNSSEC Key Management

## Storage

Private keys are encrypted with AES-256-GCM using `DNSSEC_MASTER_KEY`.
The database stores only ciphertext, IV and authentication tag. The PEM private
key is decrypted only transiently during signing.

## Key separation

KSK and ZSK are distinct P-256 key pairs. KSK signs DNSKEY; ZSK signs zone data.

## Master key

`DNSSEC_MASTER_KEY` must be a 32-byte random value, represented as 64 hex
characters or 43 base64url characters. It must be provided through secret
storage and never committed or logged.

## Rollover

ZSK rollover creates a replacement active ZSK and marks old active ZSK records
as ROLLOVER. Old signatures are refreshed when the zone is re-signed.

## Recovery

Encrypted key data requires both the database and master key. Backup procedures
must protect master-key access separately. Lost master keys make existing
private key ciphertext unrecoverable.
