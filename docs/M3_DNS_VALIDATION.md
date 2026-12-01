# M3 DNS Validation

Validation is server-side in `apps/api/src/dns-validation.ts`; the dashboard
only improves data entry and never replaces API checks. Domain names are
converted to lower-case ASCII with IDNA handling, and trailing dots are
normalized.

## Names and common fields

- Zone domains must be valid DNS names, not IP literals.
- Record names are stored relative to a zone. `@` denotes the apex; absolute
  names must be within the zone. Wildcards are accepted only as the first
  label.
- TTL is an integer from 0 through 2,147,483,647 seconds.
- Record content is bounded to 4096 characters; type-specific byte and control
  character checks apply.
- Exact duplicate identities are rejected by application checks and a
  PostgreSQL unique constraint. Multiple same-owner records remain possible
  where their type/content/parameters differ.

## Supported record data

| Type | Validation |
|---|---|
| A | Strict IPv4 address validation. |
| AAAA | Strict IPv6 address validation; normalized lower-case. |
| CNAME | Target must be a hostname; disallowed at the zone apex; cannot coexist with another record type at the same owner. |
| MX | Target hostname plus required priority in 0–65535. |
| TXT | Control-character checks, UTF-8 byte limit and BIND quoted-string handling. |
| NS | Target must be a hostname. |
| SRV | `_service._tcp`, `_udp`, or `_sctp` owner form; target hostname; required priority, weight and port, each 0–65535. |
| CAA | Required flags 0–255; tag is `issue`, `issuewild`, or `iodef`; content byte/control checks; `iodef` URI schemes are limited to HTTP, HTTPS, or mailto. |
| PTR | Target must be a hostname. |

Fields that do not apply to a record type are rejected rather than silently
accepted. Database checks provide a second boundary for numeric ranges and
type-specific fields.

## Conflict and import checks

Record mutations acquire a transaction-scoped advisory lock for the zone and
owner name before checking exact duplicates and CNAME exclusivity, preventing
concurrent requests from bypassing application checks. Apex CNAMEs are always
rejected.

The BIND parser accepts the supported record subset, validates origins and
SOA, rejects unsupported record types/directives, enforces input/record
limits, and returns all validation issues before applying. TXT and CAA strings
are decoded/re-escaped; unsupported encodings are rejected. Imports are
additive and transaction-safe; existing conflicting records reject the batch
instead of producing partial state.

This is not a complete general-purpose DNS master-file implementation. Review
`dns-zonefile.ts` and tests before importing unusual BIND extensions.
