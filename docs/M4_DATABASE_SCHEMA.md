# M4 Domain Database Schema

Migration: `20261128070000_m4_domain_management`.

| Model | Purpose |
|---|---|
| `ManagedDomain` | Organization/project/DNS-zone linkage and normalized unique domain name. |
| `DomainVerification` | Method, hashed token, expiry, attempt count and verification outcome. |
| `DomainNameserver` | Expected and observed nameserver hostnames. |
| `DomainSettings` | Optional label and notes. |
| `DomainEvent` | Append-only removed-domain-safe activity history. |

UUID primary keys, organization/project/DNS composite foreign keys, uniqueness,
indexes, timestamps and database format/count constraints are used. Deleting a
domain cascades verification/nameserver/settings and detaches event rows while
retaining `domainIdSnapshot` and request IDs.
