# M4 Domain Management Architecture

M4 adds organization-scoped managed domains to the existing Fastify,
PostgreSQL/Prisma, Zod and Next.js applications.

Managed domains are separate from domain registration and DNS hosting. Adding
or verifying a domain does not register a domain, change registrar records or
activate public authoritative DNS.

## Runtime flow

1. Fastify validates IDNA-compatible names and performs organization membership
   and role checks.
2. Prisma stores domains, verification attempts, nameserver records, settings
   and append-only events.
3. Verification uses a 256-bit random token hashed at rest. TXT, CNAME and HTTP
   challenges are checked with bounded real DNS/HTTP requests.
4. Nameserver checks use the existing configured recursive resolvers.
5. DNS integration only links an organization-owned zone that matches the domain
   or a parent zone. The M3 zone activation boundary remains unchanged.
6. The dashboard uses `/api/v1/domains/*` and `/api/v1/dns/*` with no
   client-side status mutation.

Monitoring is manual/check-on-request. No persistent 24/7 worker is claimed.
