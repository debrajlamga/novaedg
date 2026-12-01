# M3 DNS Security

## Authentication and authorization

- DNS routes require the existing authenticated user session.
- Membership is checked against the zone's organization on every read/write;
  zone project assignment is constrained to that same organization in the
  database.
- Owner/Admin roles create, update, delete, pause, or request zone activation.
  Developer/Admin/Owner roles write records and import zone files. All
  organization members can read permitted zone data and history.
- API-key DNS access is not enabled.

## Mutation safety and audit

Zod request schemas reject unknown fields and bound import sizes, pagination,
and record inputs. Mutation endpoints have route-specific rate limits.
Multi-record import, SOA changes, record writes, DNS history, and general audit
events are transactionally grouped. Same-owner record operations use
transaction-scoped advisory locks. History has no public mutation endpoint;
privileged database access remains outside this API security boundary.

Zone-file import parses data without shell execution, rejects unsupported
directives/types, records only a source SHA-256 digest, and never stores the
raw file. Preview is non-mutating; apply rechecks current conflicts within the
write transaction.

## DNS diagnostics and SSRF boundary

Diagnostics accept only a validated domain and supported query type. Resolver
addresses are configured by the operator as unique IP literals; client
requests cannot select a resolver, URL, port, or arbitrary DNS server.
Queries are authenticated, rate-limited, timeout-bounded, cancellable, and
fall back only across the configured resolver list. This prevents the endpoint
from becoming a general URL fetcher; it is still an externally observable
recursive DNS query service and requires operational abuse monitoring before
public exposure.

## Limitations

No independent security audit or production penetration test is claimed.
Resolver privacy/retention, query analytics, DNSSEC key management, provider
credentials, authoritative service deployment, and public abuse controls
remain operational work. Keep secrets in deployment configuration, never
allow a user-controlled resolver, and do not claim a paused zone is removed
from public DNS.
