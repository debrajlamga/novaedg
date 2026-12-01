# Roadmap & Gate Plan

**Do not build all modules in one sprint.** Each milestone has a registry scope, dependencies, gate, and approval checkpoint.

| Milestone | Scope | Gate |
|---|---|---|
| M0 | Repo baseline, monorepo/tooling, env, CI, Docker/dev setup, logging, error handling, test baseline, secrets, docs | reproducible setup; lint/typecheck/test/build; security baseline |
| M1 | Original brand, public marketing pages, navigation, responsive design system | no broken routes; accessibility and responsive checks |
| M2 | Auth/sessions, email-delivery architecture, org/workspaces, RBAC, projects, API keys, basic API-backed account dashboard | auth/authorization tests, tenant isolation, security controls, database migration and production builds |
| M3 | DNS control plane: zones, records, validation, audit/history, import/export, recursive diagnostics and dashboard | database-backed CRUD, authorization, validation and integration tests; no authoritative-service claim |
| M4 | Domain portfolio, ownership verification, onboarding and setup guidance | verification flows tested; ownership enforced |
| M5 | Local authoritative DNS core, atomic zone loading and primary/secondary foundation | local UDP/TCP query tests, reload/serial correctness and transfer authorization |
| M6 | DNSSEC signing, key/DS management and validation foundation | real local cryptographic operations and safe signed-state APIs |
| M7 | DNSSEC authoritative integration, DNSKEY/RRSIG/NSEC responses and independent local verification | independent validator over loopback UDP/TCP, atomic activation and truthful operational status |
| M8 | Local CDN and reverse-proxy foundation: HTTP proxy, hostname routes, origins, health, balancing, bounded cache/purge, local analytics/dashboard | streaming proxy integration, tenant/RBAC tests, SSRF/DNS-rebinding safety, bounded resource/retry behavior, cache isolation/purge and truthful local metrics |
| M9 | TLS/ACME automation, certificate status/renewals and origin TLS | staged issuance/renewal tests and safe key handling; public deployment remains separately gated |
| M10 | CDN caching, cache rules/key, purge, compression, cache metrics | HIT/MISS/BYPASS, purge and origin fallback tested |
| M11 | Firewall/rate limits/WAF baseline/security events; provider integrations as needed | security tests, rule evaluation and false-positive controls |
| M12 | Analytics, logs, uptime, alerts, observability | verified data pipeline; retention/privacy/cost controls |
| M13 | Plans, billing integration, entitlements, usage meters | sandbox payment and entitlement enforcement tests |
| M14 | API, tokens, webhooks, admin, support, developer docs | RBAC/audit/abuse checks and operational workflows |
| M15 | Production hardening, backup/restore, load/security tests, DR, release | readiness checklist signed off; no unverified claims |
| Expansion A | Load balancing, advanced WAF/bots, waiting room, tunnel, Zero Trust | module-specific design/security/infra gate |
| Expansion B | Workers, workflows, containers/sandboxes, Pages/hosting | secure multi-tenant runtime and isolation gate |
| Expansion C | Storage, DB, media/image, AI | provider/capacity/privacy/cost and integration gate |
| Expansion D | Global regions, Anycast/BGP, DDoS capacity, enterprise network products | operational network readiness and capacity evidence |

## Every milestone must produce
1. Scope/registry IDs and dependencies.
2. Implementation plan and design decisions.
3. Changes, migrations, configuration and docs.
4. Automated tests and test results.
5. Manual verification guide/evidence where needed.
6. Security and reliability review.
7. Updated registry, roadmap, changelog.
8. Report with blockers/limitations; **stop for user approval**.

## Current progress

- **M0 — In Progress (8/9 tasks, 89%).** Local API checks pass; container
  execution and a remote CI run remain unverified.
- **M1 — Verified (9/9 tasks, 100%).** Public-site routes, branding, design
  system, automated checks and browser/responsive verification are complete.
  No production service is claimed; CSP/HSTS and M0 container/remote CI evidence
  remain outstanding. See [docs/DEVELOPMENT_STATUS.md](docs/DEVELOPMENT_STATUS.md),
  [docs/M1_TASKS.md](docs/M1_TASKS.md) and
  [docs/WEBSITE_ROUTES.md](docs/WEBSITE_ROUTES.md).
- **M2 — PASS by the stated completion criteria (11/12 task groups, 92%).**
  PostgreSQL, auth, organization/project authorization, API keys, web
  integration, checks and production builds are verified. Container runtime and
  remote CI remain blocked/unverified. See [docs/M2_TASKS.md](docs/M2_TASKS.md)
  and [docs/M2_TESTING.md](docs/M2_TESTING.md).
- **M3 — In Progress (10/14 task groups, 71%).** DNS schema/APIs, validation,
  authorization, history and import/export are implemented; dashboard and DNS
  diagnostics UI use the real API. Full checks, a live recursive query and
  responsive browser checks passed. Some UI operations still need direct
  browser verification; no authoritative DNS provider or DNSSEC signer is
  configured. See [docs/M3_TASKS.md](docs/M3_TASKS.md) and
  [docs/M3_ARCHITECTURE.md](docs/M3_ARCHITECTURE.md). Stop after M3 and wait
  for owner approval before M4.
- **M4 — In Progress (12/13 task groups, 92%).** Domain CRUD, IDNA validation, real TXT/CNAME/HTTP
  verification design, nameserver diagnostics, status derivation, DNS-zone
  association and dashboard routes are implemented. No registrar or
  authoritative DNS activation is claimed. Run final browser/build checks and
  keep M3 unchanged.
- **M4.1 — In Progress (9/12 task groups, 75%).** Independent DNS resolver
  agreement, HTTPS pinning, rebinding/private-address tests, persistent
  monitoring jobs, browser flows and responsive widths are implemented.
  Public TXT/CNAME/HTTP verification is blocked until a controlled public zone
  and endpoint exist. Container runtime and remote CI remain separate blockers.
- **M4.2 — FAIL / BLOCKED (8/12 implementation groups).** Production environment
  validation, Docker/worker targets, migration lifecycle, durable job leases,
  HTTP/HTTPS separation and CI scaffolding are implemented. Public TXT/CNAME/
  HTTP/HTTPS evidence, Docker runtime deployment and remote CI remain external
  blockers. Do not start M5.
- **M4.3 — BLOCKED (6/12 locally complete).** Production Caddy/API/web/worker
  topology, Docker targets, deployment/backup/rollback plans and security
  documentation are prepared. External server, DNS/domain, TLS, public live
  verification and remote CI require explicit authorization. Do not start M5.
- **M4.4 — Local infrastructure configuration/readiness.** Add environment
  separation, deployment/DNS/TLS/backup/monitoring interfaces and honest
  readiness states without enabling external infrastructure. Complete locally
  before any provider or external deployment milestone.
- **M5 — Local authoritative DNS core / PUBLIC BLOCKED.** Implement loopback
  UDP/TCP authoritative answers, atomic zone reload, SOA serial/version state
  and simulated primary/secondary transfer foundations. Do not claim public
  delegation, internet replication or DNSSEC. M6 remains gated.
- **M6 — LOCAL FOUNDATION PASS / PUBLIC DNSSEC BLOCKED.** Real P-256
  KSK/ZSK keys, AES-GCM private-key encryption, SHA-256 DS, RRSIG signing/
  validation, NSEC and ZSK rollover are implemented locally. Public delegation,
  KMS/HSM custody and public delegation remain blocked.
- **M7 — LOCAL ACCEPTANCE PASS / PUBLIC DNSSEC BLOCKED.** Local signing,
  failure/recovery, BIND validation and ZSK rollover acceptance are recorded
  in [docs/M7.4_IMPLEMENTATION_REPORT.md](docs/M7.4_IMPLEMENTATION_REPORT.md).
  Public DNSSEC and Docker image builds remain blocked; the historical
  intermittent signing failure's root cause remains unknown.
- **M8.0 — Architecture Audit & Plan PASS.** Repository patterns, dependencies,
  data-plane/control-plane boundary, SSRF risks, scope, and phased acceptance
  are documented in [docs/M8_IMPLEMENTATION_PLAN.md](docs/M8_IMPLEMENTATION_PLAN.md).
- **M8.1 — LOCAL ACCEPTANCE PASS.** The separate loopback-first runtime,
  trusted HTTPS fixture, SSRF protections and explicit routes pass two full
  quality gates. The real TCP SYN-stall fixture also passes. See the
  [acceptance report](docs/M8.1_ACCEPTANCE_REPORT.md),
  [M8.1.2 report](docs/M8.1.2_IMPLEMENTATION_REPORT.md) and
  [runtime guide](docs/M8.1_PROXY_RUNTIME_GUIDE.md). M8.2 is tracked in the
  entries below; M9 is not started.
- **M8.2.0 — Architecture Audit PASS.** The hostname-routing and origin
  management control-plane architecture was audited and documented. No
  models, migrations, API routes, UI, runtime reload, workers or deployment
  were added. M8.2.1 requires separate approval.
- **M8.2.1 — Proxy Application Database Foundation PASS.** Prisma models and
  an additive migration establish proxy applications, hostnames and origins
  with tenant composite relations, constraints and secure defaults. Two
  isolated quality gates passed. No API, dashboard, runtime, worker or
  deployment implementation was added. M8.2.2 requires separate approval.
- **M8.2.2 — Versioned Configuration and Activation PASS.** Immutable
  snapshots, SHA-256 integrity, monotonic version sequencing, active pointers,
  activation history and rollback/deactivation APIs are implemented locally.
  Two isolated gates passed.
- **M8.2.3 — Proxy Runtime Synchronization PASS (local, opt-in).** A private
  shared-directory manifest/acknowledgement channel synchronizes the aggregate
  of active application snapshots to the separate M8.1 runtime. Hash and
  ownership checks, atomic in-memory route replacement, generation reporting,
  persisted status, bounded retry and reconciliation are covered by two final
  full gates (API 104/104, proxy 33/33, Web 6/6; no skips). Synchronization is
  disabled unless both processes share `PROXY_SYNC_DIR`; no deployment or
  public CDN is claimed. See
  [M8.2.3 report](docs/M8.2.3_IMPLEMENTATION_REPORT.md).
- **M8.2.4 — Proxy Dashboard Integration PASS.** `/dashboard/proxy` and
  application detail pages use existing preview/version/activation/synchronization
  APIs, with tenant-safe application/hostname/origin CRUD endpoints added for
  the UI. Secret-safe origin DTOs, pending hostname verification, runtime
  mismatch/retry and bounded browser polling are implemented. Two full gates
  passed (API 105/105, proxy 33/33, Web 8/8; no skips). Real-browser navigation
  and 360–1920px overflow checks passed. No M8.2.5 or M9 work started. See
  [M8.2.4 report](docs/M8.2.4_IMPLEMENTATION_REPORT.md).
- **M8.2.5 — Proxy Integration & Security Acceptance PASS (local).** The
  control plane, runtime, synchronization, dashboard and security boundaries
  passed two final isolated gates (API 105/105, proxy 33/33, Web 8/8). Removed
  hostnames/origins are now excluded from dashboard counts/lists after the
  acceptance fix. No critical/high unresolved finding remains. Browser E2E is
  unavailable and public deployment is not claimed. See
  [M8.2.5 report](docs/M8.2.5_PROXY_INTEGRATION_SECURITY_ACCEPTANCE.md).
- **M8.2.6 — Proxy Dashboard Edit Controls PASS.** Application, hostname and
  origin edit forms use existing tenant-safe backend PATCH APIs. Changing a
  hostname resets verification and cannot be enabled in the same edit. HTTPS
  origin edits cannot disable verification. Two gates passed (API 105/105,
  proxy 33/33, Web 10/10; no skips). Real-browser application edit and
  360–1920px responsive checks passed. The M8.2.5 Medium finding is closed.
- **M8.3 — Origin Health Monitoring PASS (local acceptance).** Persistent
  monitoring state/jobs/history, leased PostgreSQL worker, SSRF-safe HTTP(S)
  checks, thresholds/retries, tenant/RBAC APIs and API-backed Proxy dashboard
  controls are implemented. Two final workspace gates passed (API 115/115,
  Web 10/10); focused Proxy/security tests passed 42/42; Prisma, migrations,
  Compose and audit passed. Disposable PostgreSQL only; responsive browser
  checks at 360, 390, 768, 1024, 1440 and 1920 px found no document overflow.
  No public production monitoring is claimed. See
  [M8.3 report](docs/M8.3_ORIGIN_HEALTH_MONITORING.md).
- **M8.4 — PASS (local acceptance; review required before next milestone).**
  Multi-origin round robin, smooth weighted round robin, priority routing,
  synchronized health/hostname eligibility, bounded failover and conservative
  request replay controls are verified. Two consecutive complete
  `npm run check` gates passed: API 132/132 and Web 10/10 each, no skips,
  TypeScript/ESLint/build passed, and all 76 Web routes were generated with one
  worker. Each gate used a separate loopback disposable database with all 15
  migrations applied and up to date; the development database was not
  contacted. Real runtime acknowledgement matched desired/actual versions and
  hashes, the dashboard reported `SYNCHRONIZED`, and authenticated responsive
  browser checks passed at 360/390/768/1024/1440/1920 px. The historical
  intermittent prerender error remains unexplained but did not recur in
  targeted builds or either gate. M8.5 was subsequently started and remains
  incomplete pending isolated database/browser acceptance and full gates. See
  [M8.4 report](docs/M8.4_LOAD_BALANCING_FAILOVER.md),
  [remediation report](docs/M8.4_ACCEPTANCE_REMEDIATION.md), and
  [runtime/build closure report](docs/M8.4_RUNTIME_BUILD_CLOSURE.md).
- **M8.5 — INCOMPLETE (local implementation; acceptance blocked).** Added
  persistent application cache settings, bounded filesystem storage, safe
  GET/HEAD caching, tenant-separated keys, acknowledged URL/hostname/application
  purges, runtime metrics and dashboard controls. Focused proxy/cache/runtime
  tests pass 74/74; Web tests 10/10, types, lint, production builds (76 routes)
  and Prisma validation pass. Database-backed API/migration and authenticated
  browser acceptance were not run because the configured test DB points to the
  development DB and the local role cannot create a separate `_test` database.
  No full workspace gate has been claimed. The implementation is single-runtime
  local storage, not a distributed CDN. See
  [M8.5 report](docs/M8.5_CACHE_ENGINE_PURGE.md) and
  [runtime guide](docs/M8.1_PROXY_RUNTIME_GUIDE.md).
