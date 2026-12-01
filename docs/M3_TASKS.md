# M3 DNS Control Plane Tasks

Statuses: **Planned**, **Partially implemented**, **Implemented**, **Tested**,
**Blocked**. "Tested" refers only to the named local automated evidence; it
does not imply public authoritative service or production readiness.

| Task | Status | Acceptance / evidence |
|---|---|---|
| Inspect existing M0–M2 architecture and preserve the application | Tested | Existing Fastify/PostgreSQL/Prisma and Next.js workspaces reused; no public M1 routes replaced. |
| DNS relational schema and migration | Tested | Additive M3 migration applied locally; UUIDs, relationships, indexes, uniqueness and SQL range checks defined. |
| Zone lifecycle and organization/project authorization | Tested | API integration tests cover create/read/update/delete, membership roles, project ownership, pending activation and pause semantics. |
| Nine DNS record types and server-side validation | Tested | Unit/integration coverage includes all types, address/TTL/type fields, CNAME apex/conflicts, duplicates and filtering. |
| DNS change history and general audit integration | Tested | Mutations write history in transactions; role/tenant checks and deleted-zone history behavior tested. |
| BIND import preview, atomic apply and export | Tested | Unit/API tests cover parsing, invalid/conflicting batch rejection, SOA/TXT preservation and export. |
| Recursive DNS diagnostics API and resolver safety | Tested | Query types, configured-IP validation, timeout/fallback and request restrictions pass tests; a live `example.com` A query returned `NOERROR` through `9.9.9.9`. |
| Dashboard zone inventory, summary, search and creation | Tested | Real API browser check created a zone and confirmed Pending state; production build and responsive checks passed. |
| Dashboard record editor, filters and history | Partially implemented | Browser check created an A record and displayed history; edit/delete/filter interactions were not all manually browser-tested. API coverage is automated. |
| Dashboard import/export and recursive diagnostics | Partially implemented | Live lookup UI is browser-verified; import/export UI code uses real endpoints but was not manually browser-tested. API import/export tests pass. |
| OpenAPI and M3 documentation/status tracking | Implemented | API route schemas and M3 architecture/API/security/schema/testing/DNSSEC/task documents recorded; OpenAPI integration tests pass. |
| Authoritative provider-backed activation/public DNS | Blocked | No provider, delegation, nameserver deployment or independent public-authority test is configured. Activation intentionally returns unavailable; zones are not falsely marked Active. |
| DNSSEC key custody/signing | Planned | Architecture only; no key generation or signing is implemented. |
| Full repository check, migration/Compose verification and browser review | Tested | `npm run check`, migration deploy/status, Compose config with example environment, dependency audit, live recursive query, and browser/responsive checks passed as recorded in `M3_DNS_TESTING.md`. |

## Current gate recommendation

**FAIL / M3 remains in progress.** Database-backed zone and record management,
validation, authorization, history, import/export, recursive diagnostics,
documentation, automated checks and production builds are verified. The
requested activation lifecycle is not complete: no authoritative provider is
configured, so activation correctly remains unavailable and zones stay
Pending. Several dashboard editor/import/export actions also lack direct
browser verification. Do not treat this control plane as public authoritative
DNS, and do not begin M4 without explicit approval.

## Stop boundary

M3 only. Do not begin domain verification, provider-backed authoritative DNS,
DNSSEC signing, or M4 without explicit approval.
