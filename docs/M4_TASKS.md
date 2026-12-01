# M4 Domain Management Tasks

Statuses are evidence-based and do not imply domain registration or
authoritative DNS availability.

| Task | Status | Evidence |
|---|---|---|
| Inspect M0–M3 and preserve architecture | Tested | Existing Fastify, Prisma, Zod, Next.js and M3 DNS boundaries reused. |
| Domain relational schema/migration | Tested | M4 migration applied; UUID, organization/project/DNS foreign keys and indexes added. |
| Domain CRUD and tenant isolation | Tested | PostgreSQL integration test covers create/list/read/update/delete and cross-org denial. |
| IDNA and domain validation | Tested | Unit/API tests cover subdomains, IDNs and malformed/IP/localhost rejection. |
| DNS TXT/CNAME/HTTP ownership verification | Implemented | Real verification primitives, expiry, retry and bounded SSRF-safe HTTP checks implemented. |
| Verification state and status transitions | Tested | Status unit tests and API integration tests cover pending/verified/failed/expired boundaries. |
| Nameserver NS/SOA diagnostics | Implemented | API performs configured-resolver checks and stores expected/observed values. |
| M3 DNS integration | Tested | Verified-only zone association tested; DNS activation remains unavailable. |
| Domain dashboard | Tested | Overview/detail real-API components and routes added; browser verified account/org/domain creation and TXT challenge instructions. |
| Audit and history | Tested | Domain events and general audit are written transactionally. |
| Documentation/status/registry | Tested | M4 documents and status/roadmap/route/changelog/registry updates are synchronized. |
| Production build/browser verification | Tested | Full `npm run check` passed; browser verified domain creation/details and challenge UI. Six-width sweep remains pending. |

No registrar integration, renewal/transfer, public authoritative DNS or
persistent monitoring worker is implemented.
