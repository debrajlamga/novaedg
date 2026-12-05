# Development Status

Last updated: 2026-12-05

## Overall milestone status

| Milestone | Status | Progress |
|---|---|---|
| M0 — Foundation | In Progress | 8/9 tasks (89%); Docker runtime and remote CI evidence remain outstanding. |
| M1 — Public Website & Design System | Verified | 9/9 tasks (100%); 64 public routes, responsive design system and browser checks. |
| M2 — Backend & Cloud Platform Foundation | PASS by stated completion criteria | 11/12 task groups (92%); implementation, tests and builds pass. Container runtime and remote CI remain unverified. |
| M3 — DNS Management Control Plane | In Progress | 10/14 task groups (71%); backend checks and core browser/resolver flows passed. Some UI operations remain unverified. Authoritative DNS/DNSSEC are implemented in later M5–M7 local milestones, not by M3 itself. |
| M4 — Domain Management System | In Progress / 12/13 task groups (92%) | Domain schema, API, verification, nameserver diagnostics and dashboard routes are implemented and the full workspace check passes. Registrar, live public challenge success and authoritative DNS remain blocked. |
| M4.1 — Live Verification & Quality Gate | In Progress / 9/12 task groups (75%) | Independent resolver and HTTP-pinning implementation, persistent monitoring, security tests and six-width browser checks are implemented. Public TXT/CNAME/HTTP success is blocked without a controlled public domain and HTTPS endpoint. |
| M4.2 — Public Verification Environment & Deployment | FAIL / BLOCKED / 8/12 implementation groups | Production env, Docker/worker targets, migration lifecycle, worker leases and CI scaffolding are implemented locally. Public TXT/CNAME/HTTP/HTTPS, Docker runtime deployment and remote CI remain blocked. |
| M4.3 — External Deployment & Live Verification | BLOCKED / 6/12 locally complete | Production Caddy/API/web/worker topology and deployment docs are prepared. External server, domain/DNS, public TLS, public verification and remote CI require authorization. |
| M4.4 — Infrastructure Configuration & Readiness | PASS / local-only | Environment separation, infrastructure variables, fail-safe deployment guards and a sanitized readiness API/dashboard are implemented and tested. M5 and external infrastructure remain gated. |
| M5 — Authoritative DNS Core | LOCAL PASS / PUBLIC BLOCKED | Loopback UDP/TCP authoritative answers, zone reload/version/serial state, AXFR/IXFR simulation and dashboard status are implemented. Public nameservers and replication remain blocked; DNSSEC was added by later M6–M7 local work. |
| M6 — DNSSEC Signing & Validation | LOCAL FOUNDATION PASS / PUBLIC DNSSEC BLOCKED | Real P-256 KSK/ZSK keys, AES-GCM private-key encryption, SHA-256 DS, RRSIG signing/validation and NSEC foundation are implemented. Public delegation and HSM/KMS custody remain blocked. |
| M7 — DNSSEC Authoritative Integration | LOCAL ACCEPTANCE PASS / PUBLIC DNSSEC BLOCKED | M7.4 local recovery gaps, independent validation and database-backed ZSK rollover are documented as passed. Docker image builds and public DNSSEC remain blocked. See [M7.4 report](M7.4_IMPLEMENTATION_REPORT.md). |
| M8.0 — Architecture Audit & Plan | PASS | Repository audit, selected local proxy/data-plane boundary, staged milestones, security risks, dependencies and gates are documented in [M8_IMPLEMENTATION_PLAN.md](M8_IMPLEMENTATION_PLAN.md). |
| M8.1 — Secure Local Reverse Proxy | PASS (local acceptance) | Separate local runtime, strict JSON configuration and SSRF protections pass two full quality gates (API 95/95 including DB integration and 27 proxy tests; Web 6/6). HTTPS trusted success, hostname mismatch and untrusted-certificate tests pass. A real TCP SYN stall is confirmed in an ephemeral network namespace with bounded 504 and cleanup evidence. See [acceptance report](M8.1_ACCEPTANCE_REPORT.md), [M8.1.2 report](M8.1.2_IMPLEMENTATION_REPORT.md) and [runtime guide](M8.1_PROXY_RUNTIME_GUIDE.md). M8.2.0–M8.2.3 are now complete; M9 is tracked separately. |
| M8.2.0 — Hostname Routing & Origin Management Audit | PASS (audit only) | Repository, API, Prisma, domain verification, workers, dashboard and M8.1 runtime integration points audited. Database/API/UI/snapshot/testing/milestone proposals are in [M8.2.0 report](M8.2.0_ARCHITECTURE_AUDIT.md). No implementation, migrations or deployment occurred. |
| M8.2.1 — Proxy Application Database Foundation | PASS | Prisma foundation adds `ProxyApplication`, `ProxyHostname` and `ProxyOrigin` with composite tenant relations, global lowercased hostname uniqueness, secure origin defaults and additive migration `20261130180000_m821_proxy_application_foundation`. Two isolated gates passed: API 96/96, proxy 27/27, Web 6/6, builds/types/lint/Prisma/Compose/audit pass. No APIs, UI or runtime changes. |
| M8.2.2 — Versioned Proxy Configuration and Activation | PASS | Immutable `ProxyConfigurationVersion` and `ProxyActivation` models, deterministic runtime-compatible snapshots, SHA-256 hashes, monotonic sequencing, active pointers, rollback/deactivation history and control-plane API routes were added. Two isolated gates passed: API 97/97, proxy 27/27, Web 6/6. Runtime synchronization and UI remain unimplemented. |
| M8.2.3 — Proxy Runtime Synchronization | PASS (local, opt-in) | The API worker publishes all active applications as a verified aggregate manifest over a private shared directory; the separate M8.1 runtime validates and atomically swaps in-memory route snapshots, then acknowledges active generation/hash. Desired and actual state are distinct; persisted status, bounded retry, reconciliation, status/retry APIs and audit are implemented. Two final full gates passed: API 104/104, proxy 33/33, Web 6/6, no skips. Disabled unless `PROXY_SYNC_DIR` is configured for both processes; not deployed. See [M8.2.3 report](M8.2.3_IMPLEMENTATION_REPORT.md). |
| M8.2.4 — Proxy Dashboard Integration | PASS | `/dashboard/proxy` and application detail pages connect existing preview/version/activation/synchronization APIs. Tenant-safe application, hostname and origin CRUD APIs were added; secret-safe origin DTOs, hostname verification policy, runtime mismatch, retry and bounded polling are implemented. Two full gates passed: API 105/105, proxy 33/33, Web 8/8. No Playwright suite exists; real-browser navigation and six responsive widths passed. No M8.2.5 or later milestone started. |
| M8.2.5 — Proxy Integration & Security Acceptance | PASS (local acceptance) | Existing proxy, control plane, synchronization, dashboard and security boundaries passed two final isolated gates: API 105/105, proxy 33/33, Web 8/8, builds/types/lint/Prisma/Compose/audit pass. Removed resources are excluded from counts/lists after an acceptance fix. Cross-tenant, SSRF/DNS, TLS, timeout, sync recovery and rollback coverage remain local-only. No critical/high unresolved finding. Browser E2E is unavailable and public deployment remains untested/out of scope. |
| M8.2.6 — Proxy Dashboard Edit Controls | PASS | Application, hostname and origin edit forms now use existing tenant-safe PATCH APIs. Hostname changes reset verification and cannot enable immediately. HTTPS origin edits retain TLS verification. Browser application editing and six-width responsive checks passed. Two gates passed: API 105/105, proxy 33/33, Web 10/10. The M8.2.5 Medium edit-control finding is closed. |

| M8.3 — Origin Health Monitoring | PASS (local acceptance) | PostgreSQL-backed monitoring configuration/state, leased/reconciling worker, SSRF-safe HTTP(S) checks, bounded retries/history, tenant/RBAC APIs and real dashboard controls. Two final workspace gates passed (API 115/115, Web 10/10); focused proxy/security tests 42/42; builds, Prisma/migrations, Compose and audit pass. Disposable PostgreSQL only; no public production monitoring. Browser verified six widths without document overflow. See [M8.3 report](M8.3_ORIGIN_HEALTH_MONITORING.md). |
| M8.4 — Load Balancing & Failover | PASS (local acceptance) | Multi-origin RR, smooth weighted RR, priority routing, health/hostname eligibility, bounded failover and conservative replay controls are implemented. Focused proxy tests 59/59; API tests 132/132 and Web tests 10/10 passed in each of two consecutive complete `npm run check` gates with no skips. Both gates built all 76 Web routes with one worker. Separate loopback disposable databases each applied all 15 migrations and reported up to date; the development database was not contacted. Previously verified real runtime acknowledgement matched desired/actual application version and hash, with dashboard status SYNCHRONIZED; authenticated browser workflow and six-width responsive checks passed. The earlier M8.4 prerender symptom remains unverified; a similar `/_global-error` failure during M8.5 Gate #1 was traced to the gate wrapper leaking `apps/api/.env`'s `NODE_ENV=development` into the root production build. With the wrapper corrected, both M8.5 gates generated all routes. M8.5 has since started; see [M8.5 report](M8.5_CACHE_ENGINE_PURGE.md). See [M8.4 report](M8.4_LOAD_BALANCING_FAILOVER.md), [remediation report](M8.4_ACCEPTANCE_REMEDIATION.md), and [runtime/build closure report](M8.4_RUNTIME_BUILD_CLOSURE.md). |
| M8.5 — Cache Engine & Purge | PASS (local acceptance) | Bounded filesystem cache, tenant-scoped GET/HEAD keys, conservative eligibility, persistent settings, runtime-acknowledged URL/hostname/application purges, metrics and dashboard controls are verified. Focused proxy/cache/runtime suite 74/74, API suite 148/148, Web 10/10, all with no skips. Two consecutive complete workspace gates passed: TypeScript, ESLint, all tests, production builds (all 76 Web routes, one worker), Prisma validation, disposable DB migration status (16/16 up to date), Compose validation and npm audit (0 vulnerabilities). Real runtime acknowledgements matched enabled v1 and disabled v2 desired/actual hashes; authenticated browser verified genuine MISS/HIT/EXPIRED/BYPASS, HEAD, all purge scopes, and six widths. The local hostname's verification state was seeded directly in the disposable DB, so public ownership proof is not claimed. Disposable DB was isolated on port 55432 from the configured app DB on 5432; development DB was not reset, truncated, migrated or modified. Local single-runtime storage only; no public deployment. See [M8.5 report](M8.5_CACHE_ENGINE_PURGE.md) and [runtime guide](M8.1_PROXY_RUNTIME_GUIDE.md). |
| M8.6 — Real Traffic Analytics | PASS (local acceptance) | Real proxy requests produce persisted minute aggregates for tenant/app, hostname, method, status, cache state, payload bytes and latency; bounded batching/retention and tenant-protected date-filtered APIs feed the analytics dashboard. Focused proxy suite 80/80; two consecutive `npm run check` gates each passed API 156/156, Web 10/10, no skips; each build generated 77 routes with one worker. Prisma valid, 17 migrations up to date, Compose valid, audit 0 vulnerabilities. Authenticated browser verified 8 real requests, 332 B outbound, 3 HIT/2 MISS/3 BYPASS, custom and preset date ranges, persistence across API restart, matching runtime generation/hash, and six responsive widths without overflow. The local hostname was enabled in the disposable DB only as an activation fixture; no DNS ownership or public deployment is claimed. Development DB was not contacted or modified. See [M8.6 acceptance report](M8.6_ACCEPTANCE_REPORT.md). |
| M8.7 — Proxy & CDN Security Hardening | PASS (local acceptance) | API body/resource limits, explicit proxy request-framing rejection, cache-target canonicalization, tenant-aware rate-limit keys and existing SSRF/TLS isolation protections were verified with adversarial tests. Focused proxy suite 81/81 and Web tests 10/10 passed; database-backed API suite passed with no skips. Authenticated browser verified cache/bypass/purge behavior and six responsive widths. A fresh loopback PostgreSQL 17 container on port 55433 applied all 17 migrations; the development DB was not modified. External penetration, public Internet fuzzing and production certification remain separate requirements. See [M8.7 report](M8.7_SECURITY_HARDENING.md). |
| M9 — TLS/SSL & ACME | INCOMPLETE — M9B local security acceptance passed; M9A external verification blocked | M9 lifecycle APIs, tenant/RBAC checks, versioned AES-GCM storage/rotation, challenge cleanup, linked replacements, trusted-chain validation, atomic SNI reload/acknowledgement and API-backed dashboard are implemented. Two consecutive complete gates passed with no skips: each API 170/170, Web 10/10, focused Proxy/TLS/ACME 92/92, all 78 Web routes built, Prisma validation/migration status, Compose and audit (0 vulnerabilities). Both disposable PostgreSQL databases applied all 23 migrations and were current. Authenticated dashboard checks loaded persisted account state and passed six viewport widths. No external ACME account, challenge, order, certificate, public TLS activation or live handshake is claimed; controlled domain/DNS and public challenge infrastructure remain unavailable. See [M9B_TLS_PRODUCTION_SECURITY.md](M9B_TLS_PRODUCTION_SECURITY.md), [M9_TLS_SSL_ACME.md](M9_TLS_SSL_ACME.md) and [M9A_EXTERNAL_ACME_VERIFICATION.md](M9A_EXTERNAL_ACME_VERIFICATION.md). |
| M10 — Web Application Firewall | PASS — local WAF acceptance | Bounded SQLi/XSS/traversal/command/LFI/RFI/header/protocol/method/encoding inspection, managed/custom literal rules, tenant/RBAC APIs, proxy-cache pre-origin enforcement, persisted redacted events and API-backed dashboard are implemented locally. CHALLENGE is unsupported. Two consecutive gates passed with no source changes: API 176/176, Web 10/10, proxy/WAF 98/98, 79 routes, Prisma/Compose/audit 0 vulnerabilities. Authentication and responsive browser verification passed at 360/390/768/1024/1440/1920 px. No public deployment or independent certification is claimed. See [M10_WAF.md](M10_WAF.md). |
| M11 — Advanced Rate Limiting | PASS — local rate limiting acceptance | PostgreSQL sliding-window/token-bucket storage, tenant/RBAC policy APIs, API/proxy enforcement, runtime acknowledgement and an API-backed dashboard are implemented. Fresh isolated PostgreSQL 17 databases on loopback port 55434 applied all 25 migrations and passed real PostgreSQL cross-process concurrency/cardinality tests. The original DNS/worker crypto-sign and origin-health retry failures were both reproduced as environment/isolation-sensitive, passed together on the fresh database, and passed in the complete full-API suite. Gate #1 and consecutive Gate #2 passed API 185/185, Web 10/10, proxy/WAF/rate-limit 105/105, PostgreSQL integration 1/1, typecheck, lint, builds, migration status, Compose and audit. M9A external ACME verification remains unchanged. See [M11_ADVANCED_RATE_LIMITING.md](M11_ADVANCED_RATE_LIMITING.md). |
| M12 — DDoS Protection | INCOMPLETE — local HTTP detection acceptance; policy activation and external infrastructure outstanding | Bounded PostgreSQL detection now covers HTTP floods/bursts, configured expensive endpoints, slow request bodies, configured User-Agent/header patterns, sufficiently sampled method-distribution deviation and baseline-gated source concentration. Source concentration uses a bounded HMAC sketch and is LOG-only except in emergency mode. Baselines enforce sample/window bounds and false-positive controls. Two consecutive full gates passed without source changes: API 197/197 and Web 10/10, zero skipped; focused proxy/WAF/rate-limit/DDoS suite 114/114, typecheck/lint/builds, 27 migrations current in each disposable PostgreSQL DB, Compose valid and audit 0 vulnerabilities. Authenticated browser verified policy editing, event filtering, emergency on/off, viewer write denial (403), and six viewport widths. Activation correctly stayed PENDING because the hostname was not eligible; no DDoS policy runtime acknowledgement or ACTIVE state is claimed from the browser. Origin concurrency remains process-local. No L3/L4 telemetry/filtering, upstream provider, production capacity or M9A verification is claimed. See [M12_DDOS_PROTECTION.md](M12_DDOS_PROTECTION.md). |
| M12.1 — DDoS Detection Completion & Activation Verification | INCOMPLETE — HTTP-layer local verification; external infrastructure and policy activation remain outstanding | Bounded slow-body, header/User-Agent, method-distribution and source-concentration detection are implemented with baseline safeguards. No L3/L4 telemetry/filtering or upstream scrubbing; origin concurrency remains process-local; no representative customer-traffic validation; policy activation remains pending without a verified eligible hostname. See [M12_DDOS_PROTECTION.md](M12_DDOS_PROTECTION.md). |
| M13 — Advanced Bot Management | PASS — Local Bot Management Acceptance | Two consecutive identical full gates passed with no code changes between them: each API 210/210, Web 10/10, focused proxy/WAF/rate-limit/DDoS/Bot 125/125 and Bot PostgreSQL integration 1/1, with no skips. Typecheck, lint, production builds (82 routes), Prisma validation, 29 migrations current in both isolated databases, development/production Compose and audit (0 vulnerabilities) passed. Authenticated browser verified policy create/edit/history/rollback, pending activation without eligible hostnames, activation error, Viewer write denial and 360/390/768/1024/1440/1920 px layouts. Exact disposable DB container and volume were removed after zero fixture residue checks. M12/M12.1 external limits remain unchanged; M9A remains pending; M14 not started. See [M13_BOT_MANAGEMENT.md](M13_BOT_MANAGEMENT.md). |
| M14 — Advanced Firewall & Access Control | INCOMPLETE — external backup/data impact remain unresolved; M14.5.1 Gate #1 failed and Gate #2 withheld | M14.1 confirmed the earlier Prisma command used `TEST_DATABASE_URL` while Prisma selected `.env` `DATABASE_URL`, targeting `127.0.0.1:5432/novaedge_m2_dev`; system identifier `7709914972096323973`. Read-only migration history shows 30 successes, 3 older rolled-back, 0 unresolved; 20 incident migrations are recorded from 2026-12-05 00:52:37.614Z to 00:52:38.409Z. M10 inserted six WAF rows; current counts do not establish prior state. Impact remains UNKNOWN / INSUFFICIENT EVIDENCE. M14.3 found both Coolify backup volumes empty. M14.4 found no verified accessible backup; authenticated Coolify/external settings remain inaccessible. Recovery is unavailable only from inspected/accessed sources, not absolutely impossible. M14.5 implemented explicit target selection, read-only identity checks, child URL pinning, guarded migrations, and test worker/cleanup checks. M14.5.1 created an isolated PostgreSQL 17.12 instance (run `m1451_dd8cbcc270b962b3`, system identifier `7715654985174331426`), applied 30 migrations via the guarded wrapper, confirmed status current, and passed API tests 218/218 with no skips, including cleanup identity rejection; database-safety tests passed 12/12. `npm run check`, Prisma validate, Compose configuration and guarded migration status/deploy passed. Gate #1 failed: guarded Prisma diff reported schema/migration drift; Docker image builds were blocked by Prisma engine download reset and Docker Hub DNS failure; npm audit was blocked by npm registry DNS failure. Gate #2 was not run. The temporary disposable resources are cleaned up after identity verification. `novaedge_m2_dev` was not contacted or modified; M15 not started. See [M14_ADVANCED_FIREWALL.md](M14_ADVANCED_FIREWALL.md). |

M2 is a local development backend, not a production cloud service. The PASS
verdict is limited to the explicit M2 completion criteria: PostgreSQL
integration/migrations, authentication, organization and project authorization,
API-key lifecycle, real frontend integration, tests, production builds and
documentation are verified. The additional container-runtime/remote-CI task is
blocked by environment access; this report does not claim container startup,
remote CI success or production readiness.

## M2 evidence

- `npm run check` passed: API/web TypeScript, ESLint, 11 API tests, 6 web tests,
  and API/web production builds.
- `npm audit --audit-level=low` reported 0 known vulnerabilities.
- PostgreSQL migration `20261127052430_init` is applied; Prisma reports no
  pending migrations. Both API liveness and PostgreSQL-backed readiness
  returned healthy responses.
- Owner/Admin/Developer/Viewer authorization, tenant isolation, project
  lifecycle, API-key lifecycle, refresh-token rotation/reuse, logout, CORS/CSRF,
  validation and rate limiting are covered by integration tests.
- Browser verification used the actual local API for signup/login/logout,
  organization/project creation, key create/hide/revoke, and account settings.
  Dashboard overview, settings and API-key inventory showed no horizontal
  overflow at 360, 390, 768, 1024, 1440 and 1920 pixels.
- `docker compose config --quiet` passed. Docker daemon access is denied and
  remote GitHub Actions was not run. No independent security or accessibility
  audit is claimed.

See [M2_TASKS.md](M2_TASKS.md), [M2_TESTING.md](M2_TESTING.md),
[M2_SECURITY.md](M2_SECURITY.md) and [WEBSITE_ROUTES.md](WEBSITE_ROUTES.md).
M3 implementation and evidence are tracked in [M3_TASKS.md](M3_TASKS.md) and
[M3_DNS_TESTING.md](M3_DNS_TESTING.md).

## M0 — Foundation

**Status: In Progress — 8/9 tracked tasks complete (89%).** Local API checks,
typecheck, lint, tests and builds pass. Docker runtime and remote CI remain
unverified. See [TASKS.md](TASKS.md) and [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md).

## M1 — Public Website, Branding & Design System

**Status: Verified — 9/9 tasks complete (100%).** The branded public site
remains intact. Its 64 public routes and SEO/navigation behavior were tested;
M2 adds three dashboard routes without replacing public pages. M1 details are
in [M1_TASKS.md](M1_TASKS.md), [M1_DECISIONS.md](M1_DECISIONS.md) and
[WEBSITE_ROUTES.md](WEBSITE_ROUTES.md).

## M2 scope and remaining limitations

- Email verification and password-reset architecture is documented, but
  delivery and endpoints are unavailable until an email provider is configured.
- MFA, social login, account editing, invitations, membership mutation,
  ownership transfer and infrastructure services are not implemented.
- API keys currently support only organization-scoped `projects:read`.
- Docker container execution, remote CI, independent security review and
  assistive-technology audit remain unverified.
- M3 implements DNS configuration management and recursive diagnostics only.
  Public authoritative DNS, DNSSEC signing, CDN, TLS, firewall, analytics,
  billing, compute, storage, AI and other infrastructure services are not
  claimed as live.

## Progress log

- 2026-11-27: Inspected the project blueprints and established the M0
  foundation; local checks passed, while Docker runtime and remote CI remained
  unverified.
- 2026-11-27: Implemented M1 branding, the 64-route public site, design system,
  accessibility/SEO basics and responsive interactions. Browser and build
  checks passed; M1 verified at 9/9.
- 2026-11-27: M2 approved. Inspected the existing API, workspaces, public
  account pages, Compose, Docker, CI, security requirements and status records.
  At that point PostgreSQL was reachable but no app role/database existed;
  Docker socket access was denied and Redis was absent.
- 2026-11-27: Recorded M2 architecture, schema, API, security, testing and task
  plans. Selected Fastify, PostgreSQL/Prisma, Zod, Argon2id and PostgreSQL-backed
  rate limits while preserving the M0/M1 workspaces.
- 2026-11-27: Provisioned an isolated local NOVAEDGE development role/database,
  applied the initial migration and implemented versioned authentication,
  organization/project authorization, API keys, auditing, OpenAPI and security
  middleware.
- 2026-11-27: Integrated login/signup and API-backed dashboard routes. Browser
  verification covered real auth and organization/project/API-key flows. Fixed
  and rechecked mobile overflow in the API-key inventory at six viewport widths.
- 2026-11-27: `npm run check`, full `npm audit`, migration deployment check,
  live/readiness HTTP checks and Docker Compose configuration validation passed.
  M2 completion criteria pass; container runtime and remote CI remain
  unverified. Stopped before M3.
- 2026-11-27: M7 local integration implemented signed-snapshot activation,
  DNSKEY/RRSIG/NSEC responses, DO/EDNS-aware wire handling, signature
  fail-closed behavior and independent BIND `delv` fixture validation. The
  workspace quality gate and dependency audit passed; Prisma reports eight
  migrations applied. Docker Compose configuration parsed, but image builds
  could not access the Docker socket. Automatic update-triggered signing and
  expanded independent negative/failure validation remain incomplete; public
  DNSSEC remains blocked.
- 2026-11-30: M7.4 local acceptance closed with active-signing crash recovery,
  snapshot-construction failure recovery, retry-state persistence failure
  handling and two successful full quality-gate runs. Public DNSSEC and Docker
  image builds remain blocked; the historical intermittent signing failure's
  root cause remains unknown.
- 2026-11-30: Started M8.0 only. Audited repository architecture and recorded
  the M8 local CDN/reverse-proxy plan. No M8 runtime, migration, API or
  dashboard code was started; M9 was not started.
- 2026-11-30: Started M8.1 only. Added the separate local proxy runtime,
  validated file configuration, explicit loopback development-origin policy,
  runtime/security tests and local run guide. Focused proxy tests pass; the
  full two-run acceptance gate and remaining security cases are pending.
  M8.2 and M9 remain not started.
- 2026-11-30: M8.1.1 added temporary trusted-HTTPS/SAN tests, deterministic
  connect-timeout handler coverage, and a stricter `_test` DB guard. Full API
  integration ran against disposable PostgreSQL test DBs; the existing
  `novaedge_m2_dev` row-count baseline remained unchanged. M8.1 remained
  incomplete pending a real TCP stall.
- 2026-11-30: M8.1.2 verified a real dropped-SYN TCP connect stall in an
  ephemeral user/network namespace. Both full gates passed (API 95/95,
  including 27 proxy tests and DB integration; Web 6/6), with no failures or
  skips. Test DBs were disposable and the development DB fingerprint was
  unchanged. M8.1 local acceptance is PASS; no M8.2, M9, or deployment work.
- 2026-11-30: M8.2.0 completed the hostname-routing and origin-management
  architecture audit. Existing runtime/API/Prisma/domain/worker/dashboard
  patterns and gaps were documented. No database, migration, API, UI, runtime,
  worker or infrastructure implementation was started. M8.2.1 remains gated by
  explicit approval.
- 2026-11-30: M8.2.1 added the proxy application, hostname and origin database
  foundation with an additive migration and isolated database constraints.
  Two complete gates passed (API 96/96, proxy 27/27, Web 6/6); no failures or
  skips. Disposable `_test` databases were used and the existing development
  DB fingerprint remained unchanged. No APIs, UI, runtime, worker or deployment
  behavior was added. M8.2.2 and M9 are not started.
- 2026-11-30: M8.2.2 added immutable control-plane snapshots, activation
  history, active-version pointers, deactivation and rollback foundation plus
  versioning API routes. Two complete isolated gates passed (API 97/97, proxy
  27/27, Web 6/6). No proxy runtime synchronization, dashboard or health
  monitoring was implemented. M8.2.3 and M9 are not started.
- 2026-12-01: M8.2.3 added local opt-in control-plane/runtime synchronization
  using aggregate manifests, hash verification, private atomic file handoff,
  runtime generation acknowledgements, atomic in-memory snapshot replacement,
  persisted desired/actual status, bounded retries and reconciliation. The
  two final full workspace gates passed (API 104/104, proxy 33/33, Web 6/6;
  zero failures or skips); all 13 migrations were applied on the disposable
  `_test` database. An early activation-row placement error and missing
  per-application success timestamp were corrected and rerun successfully.
  Compose validation initially lacked required environment variables and
  passed with placeholders. No development DB, public infrastructure or
  deployment was used. At that M8.2.3 checkpoint, M8.2.4 and M9 were not started.
- 2026-12-01: M8.2.4 added proxy dashboard navigation, application list/detail,
  hostname/origin management, preview/version/activation history and runtime
  status/retry views. Tenant-safe management APIs fill the previously identified
  missing CRUD gap; origin secret values remain excluded from responses.
  Two full gates passed (API 105/105, proxy 33/33, Web 8/8) and browser
  navigation plus 360/390/768/1024/1440/1920px overflow checks passed. No
  Playwright/E2E runner exists in the repository, so automated browser coverage
  is not claimed. M8.2.5 and M9 remain not started.
- 2026-12-01: M8.2.5 completed local proxy integration and security acceptance.
  It passed two final gates (API 105/105, proxy 33/33, Web 8/8), SSRF/DNS/TLS/
  runtime/recovery and tenant coverage, with no critical/high unresolved finding.
  A removed-resource list/count defect was fixed and cross-tenant assertions
  were added. A Medium M8.2.4 dashboard edit-control gap and missing Playwright
  E2E automation remain documented. Public deployment and the next milestone
  are not started.
- 2026-11-27: M3 DNS control-plane development started after approval. Added
  PostgreSQL DNS zone/record/SOA/history/import models, server-side validation,
  authenticated APIs, import/export and recursive diagnostics. Added the
  API-backed DNS dashboard and documented the current provider/DNSSEC boundary.
- 2026-11-27: `npm run check` passed (26 API tests, 6 web tests, typechecks,
  lint and production builds); migration status and Compose configuration
  passed; `npm audit` reported zero vulnerabilities. A live recursive query
  succeeded. Browser checks verified a Pending zone, record creation, history,
  diagnostics and responsive widths. Provider-backed activation remains
  unavailable; M3 is still in progress at 10/14 task groups (71%).
- 2026-12-01: M8.3 added persistent origin-health configuration/state, leased
  PostgreSQL jobs, bounded HTTP(S) checks with pinned/validated DNS, sanitized
  attempts, tenant-safe APIs and dashboard controls. An initial DNS timeout
  test cancellation, advisory-lock serialization error and dashboard page-size
  mismatch were corrected and rerun. Two final workspace gates passed (API
  115/115, Web 10/10), focused Proxy/security tests passed 42/42, Prisma
  reported 14 migrations up to date on the disposable PostgreSQL database,
  Compose validation passed, and npm audit found zero vulnerabilities. The
  configured `novaedge_m2_dev` database had no M8.3 migration applied. Actual
  browser checks at 360, 390, 768, 1024, 1440 and 1920 px found no document
  horizontal overflow; there is no automated browser/E2E runner. M8.3 is
  local acceptance only; public monitoring is not claimed. M8.4 and M9 remain
  not started.
- 2026-12-03: M9B implemented versioned certificate/account encryption keys,
  resumable and verified key rotation, maintained-root ACME/proxy trust,
  stricter runtime TLS defaults, atomic SNI rollback and persisted safe
  diagnostics. Focused TLS/proxy tests passed 92/92, API 170/170 and Web 10/10;
  types, lint, Prisma, Compose, audit, isolated migration checks and
  authenticated six-width dashboard verification passed. Final consecutive
  Gate #1 and Gate #2 passed with no code changes between them; each ran API
  170/170, Web 10/10, focused Proxy/TLS/ACME 92/92, built 78 routes, verified
  both disposable DBs current, validated Compose and reported zero audit
  findings. No real ACME staging issuance or public TLS activation is claimed;
  M9 remains externally unverified.
- 2026-12-03: M10 implemented a proxy-integrated WAF with bounded managed and
  custom literal detection, deterministic BLOCK/ALLOW/LOG evaluation, tenant
  policies, redacted event persistence and API-backed dashboard controls.
  CHALLENGE is unsupported. Authenticated browser verification loaded real rules
  and persisted-state views at six widths. Gate #1 and Gate #2 both passed
  consecutively with no source changes between them: API 176/176, Web 10/10,
  proxy/WAF 98/98, 79 routes and zero audit vulnerabilities. Public deployment
  and external attack certification remain out of scope.
