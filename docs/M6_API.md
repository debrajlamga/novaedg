# M6 DNSSEC API

All routes require an authenticated organization member. Key and signing
mutations require Owner/Admin zone access.

| Method | Path | Purpose |
|---|---|---|
| GET | `/dns/zones/:id/dnssec` | Public-safe status, key metadata, DS and signature state |
| POST | `/dns/zones/:id/dnssec/enable` | Enable local DNSSEC state |
| POST | `/dns/zones/:id/dnssec/disable` | Disable DNSSEC and remove signatures/NSEC locally |
| POST | `/dns/zones/:id/dnssec/keys` | Generate active KSK and ZSK |
| POST | `/dns/zones/:id/dnssec/sign` | Create and atomically store local signatures/NSEC |
| GET | `/dns/zones/:id/dnssec/validate` | Independently verify stored signatures and time windows |
| POST | `/dns/zones/:id/dnssec/rollover` | Mark active ZSK rollover and create replacement ZSK |

Private PEM/DER key material is never returned or included in audit metadata.
