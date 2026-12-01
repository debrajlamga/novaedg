# Changelog

## 2026-12-01 — M8.5 Cache Engine & Purge (incomplete local implementation)

- Added bounded filesystem cache storage, conservative GET/HEAD caching,
  cache settings in immutable runtime snapshots, tenant-scoped purge commands,
  real runtime purge acknowledgements and dashboard configuration/status UI.
- Focused proxy/cache/runtime tests passed 74/74; Web tests passed 10/10.
  Typechecks, lint, API/Web builds, Prisma validation and all 76 Web routes
  passed.
- Database-backed API/migration acceptance and authenticated browser checks
  remain blocked because the configured test database is not isolated from
  the application database and the local role cannot create a disposable DB.
  No full workspace gates or production deployment are claimed.

## 2026-12-01 — M8.4 Load Balancing & Failover (incomplete local implementation)

- Added multi-origin round robin, smooth weighted round robin and priority
  selection, synchronized health/hostname eligibility, bounded failover and
  conservative request replay safety.
- Focused proxy suite passed 59/59; Web suite passed 10/10. API/Web typechecks,
  lint, production builds and Prisma schema validation passed.
- API/database integration, disposable migration execution and API-backed
  dashboard browser verification remain blocked/unverified. The browser shell
  returned `Failed to fetch`; six viewport checks found no document overflow.
- M8.4 remains incomplete; M8.5 has not started.

## 2026-11-30 — M8.1.1 acceptance gap closure (incomplete)

- Added temporary test-only CA/signed HTTPS origin tests for trusted success,
  certificate hostname mismatch, and untrusted certificate rejection.
- Ran DB-backed API tests against a disposable PostgreSQL `_test` database;
  tightened the destructive test guard to reject development DB targets.
- Two complete workspace gates passed (API 94/94, Web 6/6 each). The actual
  kernel-level TCP connect-stall case remains unverified, so M8.1 is incomplete.
- No M8.2, M9, or public deployment started.

## 2026-11-30 — M8.0 architecture audit and plan

- Audited existing application and deployment patterns for a local reverse
  proxy foundation.
- Added a staged implementation/acceptance plan covering streaming HTTP,
  tenant-scoped routes and origins, health checks, bounded failover/cache,
  privacy-minimized analytics, dashboard controls and SSRF prevention.
- No M8 runtime or M9 implementation started; no external infrastructure
  configured.

## 2026-11-30 — M8.1 local proxy runtime (in progress)

- Implemented the separate local HTTP listener, validated explicit route-file
  configuration, hostname routing, streaming, SSRF checks and safe headers.
- Added controlled loopback configuration/runtime tests and an operational
  guide. Focused tests pass; full twice-run quality gate remains outstanding.
- M8.1 is incomplete; no customer control-plane APIs, migrations, UI, public
  deployment, M8.2, or M9 work was started.

## 2026-11-27 — M6 DNSSEC Signing & Validation (local foundation)

### Added
- Real P-256 ECDSAP256SHA256 KSK/ZSK key generation.
- AES-256-GCM encrypted private-key storage.
- SHA-256 DS generation and key mismatch detection.
- RRSIG signing, verification, expiration and inception checks.
- NSEC chain generation and database-backed signed snapshots.
- DNSSEC enable/disable/key/sign/validate/rollover API routes.
- Zone dashboard DNSSEC status and controls.

### Boundaries
- Public DNSKEY/RRSIG publication and parent DS integration remain blocked.
- Production HSM/KMS custody, public resolver validation and KSK rollover remain blocked.
- Public DNSSEC is never represented as operational.

## 2026-11-27 — M5 Authoritative DNS Core (local)

### Added
- PostgreSQL runtime state and transfer history for authoritative zones.
- Local UDP/TCP authoritative DNS server using existing DNS zone/record/SOA data.
- A, AAAA, CNAME, MX, TXT, NS, SOA, SRV, CAA and PTR answer handling.
- NXDOMAIN, NODATA, malformed packet, rate-limit and authority-answer handling.
- Atomic zone reload snapshots, source hash, version and SOA serial tracking.
- Authorization-gated AXFR/IXFR simulation and primary/secondary state architecture.
- Authoritative status/reload/transfer API routes and dashboard status display.
- M5 architecture, query-flow, replication, DNSSEC, security and testing docs.

### Boundaries
- Public listener/delegation, internet replication and DNSSEC signing remain blocked.
- `publicOperational` is always false.

## 2026-11-27 — M4.4 Infrastructure Configuration and Readiness

### Added

- Environment separation for local development, local Docker, test, staging
  and production.
- Sanitized infrastructure configuration variables for VPS, public IP/SSH,
  domains, DNS, nameservers, TLS, GitHub, database, worker, backup and monitoring.
- Deployment disabled and remote deployment disabled defaults.
- Authenticated infrastructure configuration/readiness API.
- `/dashboard/infrastructure` readiness view with explicit evidence states.
- M4.4 infrastructure documentation and final local PASS report.

### Deferred

- VPS provisioning and public deployment.
- Public DNS, authoritative nameservers and DNSSEC.
- Public TLS and live TXT/CNAME/HTTP/HTTPS tests.
- Remote GitHub Actions.

## 2026-11-27 — M4 Domain Management (in progress)

### Added
- PostgreSQL models and migration for managed domains, verification attempts,
  nameserver records, settings and domain activity history.
- Organization-scoped domain CRUD, IDNA normalization, server-derived status,
  TXT/CNAME/HTTP verification challenges, nameserver NS/SOA diagnostics and
  M3 DNS-zone association APIs.
- `/dashboard/domains` and `/dashboard/domains/[domainId]` real-API dashboards
  with verification instructions, DNS integration and honest limitations.
- M4 architecture, schema, API, verification, nameserver, security, testing and
  task documentation.

### Boundaries
- No registrar registration, transfer, renewal or WHOIS/registrar integration.
- No public authoritative DNS activation or persistent 24/7 monitoring worker.
- M3 remains In Progress/FAIL; M4 does not falsely alter that status.

## 2026-11-27 — M3 DNS Management Control Plane (in progress)

### Added

- PostgreSQL-backed DNS zones, supported record types, SOA, import jobs and
  retained change history, with organization/project integrity constraints.
- Authenticated DNS zone/record APIs, server-side DNS validation, atomic
  BIND-style import/export, generated OpenAPI metadata and recursive resolver
  diagnostics with bounded timeouts.
- API-backed DNS overview and zone details dashboard for record CRUD,
  filtering, import/export, history and DNS lookup.
- M3 architecture, database, API, validation, security, testing, DNSSEC and
  task documentation.

### Limitations and verification

- Zones start Pending. Activation remains unavailable without an authoritative
  DNS provider; pause is a control-plane state only. Recursive diagnostics do
  not establish authoritative service.
- DNSSEC signing/key management and public authoritative DNS are not
  implemented. Full repository checks passed; remote CI and container startup
  remain unverified. Browser verification did not cover every UI action.

See [M3_TASKS.md](M3_TASKS.md) and [M3_DNS_TESTING.md](M3_DNS_TESTING.md).

## 2026-11-27 — M2 Backend & Cloud Platform Foundation

### Added

- Fastify REST API versioned at `/api/v1` with PostgreSQL/Prisma schema and
  initial migration.
- Argon2id account registration/login, HttpOnly access/refresh cookies,
  refresh-token rotation/revocation and protected user profile.
- Organization membership and server-side Owner/Admin/Developer/Viewer
  authorization; organization-scoped project lifecycle and API keys.
- Audit events, input/environment validation, PostgreSQL-backed authentication
  rate limits, CORS/CSRF checks, security headers, request IDs, structured
  redacted logging and generated OpenAPI.
- API-backed login/signup and dashboard pages for organization/project
  selection, project inventory, API-key management and account settings.

### Verification and limitations

- `npm run check`: API 11/11 and web 6/6 tests passed; typechecks, lint and
  production builds passed. `npm audit` reported zero vulnerabilities.
- Local PostgreSQL migration/readiness and browser account/project/key flows
  passed. Docker Compose configuration validates.
- Container execution and remote CI are unverified. Email delivery, MFA and
  infrastructure services are not enabled. M2 does not claim production
  readiness.

See [M2_TESTING.md](M2_TESTING.md) for detailed evidence and caveats.
