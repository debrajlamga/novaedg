# M3 DNS Control Plane Architecture

## Status and scope

M3 adds a database-backed DNS control plane to the existing NOVAEDGE Fastify,
PostgreSQL/Prisma, Zod and Next.js workspaces. It manages zone and record
configuration, not public authoritative DNS service. Creating a zone leaves it
`PENDING`; activation returns `503 dns_provider_unavailable` until a provider
can publish and verify that zone. A control-plane pause does not stop any
external DNS service.

## Request and data flow

1. The dashboard reads and mutates `/api/v1/dns/*` with the existing
   HttpOnly-cookie API client.
2. Fastify validates request shape with Zod, requires a session, looks up the
   user's organization membership, and applies role checks server-side.
3. The DNS validation service normalizes domains and owner names, validates
   type-specific data, and checks duplicate/CNAME conflicts.
4. Prisma persists zone, record, import, and history changes in PostgreSQL.
   Multi-record imports and record updates use transactions; concurrent
   same-owner mutations take transaction-scoped PostgreSQL advisory locks.
5. Authenticated diagnostics call configured recursive DNS resolvers. The
   caller supplies a domain and record type, but cannot select a resolver.

## Modules

- `apps/api/src/dns-routes.ts`: versioned zone, record, import/export, history,
  operation, overview, and diagnostics routes.
- `apps/api/src/dns-validation.ts`: reusable record/domain validation and
  conflict/identity checks.
- `apps/api/src/dns-zonefile.ts`: bounded BIND-style parsing and validation.
- `apps/api/src/dns-lookup.ts`: bounded recursive DNS lookup and failover.
- `apps/api/prisma/schema.prisma`: DNS persistence models and relationships.
- `apps/web/src/components/dns-overview.tsx`: API-backed zone inventory and
  organization-scoped creation.
- `apps/web/src/components/dns-zone-details.tsx`: API-backed records, settings,
  import/export, history and recursive lookup UI.

## State and consistency

- New zones start `PENDING`; only an integrated/verified provider may later
  transition a zone to `ACTIVE`.
- `PAUSED` currently means paused in NOVAEDGE's control plane; it is not a
  claim that published DNS has been disabled.
- DNS record owners are stored relative to their zone. SOA is a separate
  one-per-zone model so imported SOA fields are not flattened into generic
  record content.
- Every meaningful mutation writes DNS history and the existing general audit
  log in the same database transaction.
- Imports are preview-first and additive. An invalid or conflicting batch
  writes no records; applying a valid import is atomic.

## Operational boundary

The local API and database can manage configuration. No authoritative DNS
provider, nameserver delegation, global propagation, DNSSEC signing, or public
availability is implemented. Resolver diagnostics use recursive lookups and
must not be presented as evidence that NOVAEDGE is authoritative.
