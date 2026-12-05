# M3 DNS Database Schema

Migration: `apps/api/prisma/migrations/20261127070000_m3_dns_control_plane`.
The migration is additive to the M2 schema and is deployed with the existing
Prisma migration workflow.

## Models

| Model | Purpose | Important constraints and relationships |
|---|---|---|
| `DnsZone` | Organization-owned zone, optional project, status and default TTL. | UUID PK; unique normalized domain; organization FK cascades; composite organization/project FK restricts cross-organization links and project deletion; indexes organization/status/creation and project. |
| `DnsRecord` | Zone-relative owner, type, content, TTL and optional type-specific data. | UUID PK; zone FK cascades; exact identity unique across zone/name/type/content/priority/weight/port/CAA fields; indexes zone/name/type and zone/creation. |
| `DnsZoneSoa` | One SOA per zone, preserving numeric SOA fields. | UUID PK; unique zone FK cascades; unsigned 32-bit checks for serial/refresh/retry/expire/minimum. |
| `DnsChangeLog` | Append-only API history with before/after snapshots and request ID. | UUID PK; organization FK restricts deletion; zone/record/actor references become null on deletion; `zoneIdSnapshot` retains history grouping; indexes organization, zone and snapshot by creation time. |
| `DnsImportJob` | Import preview/apply outcome without persisting raw source files. | UUID PK; SHA-256 source digest; status and record counts; organization deletion restricted, zone/user references set null; indexes organization and zone by creation time. |

DNS statuses are `PENDING`, `ACTIVE`, `PAUSED`, and `ERROR`. Import statuses
are `PREVIEWED`, `SUCCEEDED`, and `FAILED`. Supported record types are
`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SRV`, `CAA`, and `PTR`.

## Database-level checks

The migration enforces lower-case zone and owner names; default and record TTL
within signed 32-bit seconds; priority/weight/port in 0–65535; CAA flags in
0–255; type-specific unused fields at defaults; legal CAA tags; SOA timer
values in unsigned 32-bit range; and import counts between 0 and 1000.
Domain syntax, address parsing, hostname rules, and CNAME coexistence require
the application validation service and are rechecked on every write.

## Deletion and audit retention

Deleting an organization cascades its zones and records, but is restricted
while retained change/import records still reference it. Deleting a zone
cascades its configuration and records; change history and import jobs retain
the zone UUID snapshot and become detached from the deleted row. Audit
snapshots are write-only through the public API; database administrators remain
trusted operators and can alter database contents.

## Migration verification

For an isolated test database, use:

```sh
npm run db:deploy --workspace @novaedge/api
npm run db:status --workspace @novaedge/api
```

Development migrations require the separate explicitly authorized
`db:dev-deploy` wrapper. Raw Prisma migration commands are blocked. The M3
migration was historically applied to the configured local database during
development.
