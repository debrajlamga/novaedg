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
| M10 | Web Application Firewall | real proxy-integrated request detection, tenant policies, redacted events, dashboard and atomic runtime acknowledgement |
| M10 | CDN caching, cache rules/key, purge, compression, cache metrics | HIT/MISS/BYPASS, purge and origin fallback tested |
| M11 | Advanced rate limiting across API and reverse proxy | atomic sliding-window/token-bucket enforcement, tenant isolation, response semantics, runtime acknowledgement and real persisted events |
| M12 | Application-layer DDoS detection and mitigation | real proxy enforcement, tenant isolation, bounded traffic/event storage, runtime acknowledgement and explicit L3/L4 infrastructure limits |
| M13 | Advanced Bot Management: bounded classification, verified crawlers, tenant policies, proxy enforcement, analytics and dashboard | crawler spoof/DNS failure, policy/RBAC, rate-limit integration, block-before-origin, runtime acknowledgement and responsive browser tests |
| M14 | Advanced Firewall & Access Control: IP/CIDR, policy, runtime, events and dashboard; ASN/GeoIP only with genuine intelligence | IP/IPv6/CIDR tests, RBAC/tenant isolation, runtime acknowledgement, block-before-cache/origin, ASN/GeoIP source status and dashboard |
| M15 | API Security: observed API discovery, OpenAPI schema lifecycle, bounded proxy validation, tenant-scoped abuse policies, runtime acknowledgement and dashboard | API/RBAC/tenant tests, real proxy observations, bounded validation, exact runtime acknowledgement, authenticated dashboard and full acceptance gates |
| M16 | Load, Stress & Soak Testing: reproducible local API/proxy/cache/database workloads and bottleneck reporting | bounded loopback load, stress stages, soak stability, latency/throughput/error/resource measurements, security regression reuse and no public capacity claim |
| M17 | Persistent PostgreSQL job queue, independent workers, durable attempts/leases, tenant-safe operations APIs and dashboard | additive guarded migration, queue/API/worker integration, bounded performance, tenant/RBAC and dashboard workflows; M17.1 adds independent worker authentication and real-process recovery acceptance |
| M17.1 | Worker identity/authentication, credential rotation/revocation, crash and database-outage recovery, fencing, two-process scaling and per-worker resource measurement | guarded disposable database; actual independent processes; no false completion or stale result; bounded two-worker distribution; focused regressions and two consecutive full workspace gates |
| M18 | Native email: authenticated SMTP submission, persistent direct-MX delivery, email-only verification/reset flows, transactional templates, domain-auth diagnostics and tenant dashboard | guarded disposable PostgreSQL; controlled local SMTP/TLS/DKIM; auth/queue/tenant tests; full workspace gates; public DNS and deliverability remain separate external acceptance |
| M19 | Native customer support and internal ticketing: customer portal, staff desk, tenant/RBAC controls, private notes, assignment, SLA history/jobs, secure attachments and queued email notifications | persisted PostgreSQL workflows; cross-tenant/staff authorization; private-note isolation; attachment validation; queue/idempotency and SLA tests; responsive browser checks; two full workspace gates; production limitations disclosed |
| M19.1 | Support security and operational completion: genuine malware scanning/quarantine, business-calendar SLA, secure internal staff invitations and lifecycle | maintained scanner, fail-closed attachment access, timezone/holiday/DST SLA calculations and durable events, invitation lifecycle/RBAC/audit, persisted browser workflows, responsive/accessibility checks, clean guarded databases and two consecutive full gates; MFA/external deployment limitations disclosed |
| M20 | Multi-server infrastructure and high-availability foundation | two independent API processes, shared guarded state, health-aware ingress failover/no unsafe replay, explicit pool/drain controls, protected metrics, release-manifest validation, architecture/runbooks, guarded database and two consecutive workspace gates; no public HA/capacity claim |
| M21 | Production observability and monitoring foundation | real API/database/queue/email/proxy/security/DNS/scanner/host signals; protected Prometheus/Grafana provisioning; service/readiness probes and actionable Prometheus alerts; bounded cardinality; locally validated without production deployment |
| M22 | Backup, disaster recovery and database resilience | PostgreSQL-native scheduled full backups, age encryption, WAL archiving, configurable retention, protected local/S3 adapters, verified isolated restore/PITR, failure/retry/retention and cleanup evidence; no off-site or production-recovery claim without a configured verified destination |
| M23 | Production security hardening and zero-trust foundation | Audit M0–M22 security controls, remediate confirmed tenant/auth/service-boundary issues, add focused regressions and two guarded local gates; production security and independent penetration testing remain separate acceptance |
| Post-M15 | Production hardening, backup/restore, load/security tests, DR, release | readiness checklist signed off; no unverified claims |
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
  entries below; M9 status is recorded separately.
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
  and 360–1920px overflow checks passed. See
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
  browser checks passed at 360/390/768/1024/1440/1920 px. The earlier M8.4
  prerender symptom remains unverified; a similar `/_global-error` failure
  during M8.5 Gate #1 was traced to the gate wrapper leaking
  `apps/api/.env`'s `NODE_ENV=development` into the root production build.
  With the wrapper corrected, both M8.5 gates generated all routes. M8.5 was
  subsequently started and is now locally accepted. See
  [M8.4 report](docs/M8.4_LOAD_BALANCING_FAILOVER.md),
  [remediation report](docs/M8.4_ACCEPTANCE_REMEDIATION.md), and
  [runtime/build closure report](docs/M8.4_RUNTIME_BUILD_CLOSURE.md).
- **M8.5 — PASS (local acceptance).** Persistent cache settings, bounded
  filesystem storage, safe tenant-scoped GET/HEAD caching, runtime-acknowledged
  URL/hostname/application purges, metrics and dashboard controls are verified.
  Focused proxy/cache/runtime tests passed 74/74, API 148/148, Web 10/10, no
  skips. Two consecutive complete workspace gates passed: TypeScript, ESLint,
  production builds with all 76 Web routes and one worker, Prisma validation,
  disposable DB migration status (16/16 up to date), Compose validation and
  npm audit (0 vulnerabilities). Real runtime acknowledgements matched enabled
  v1 and disabled v2 desired/actual hashes; authenticated browser verified
  MISS/HIT/EXPIRED/BYPASS, HEAD, all purge scopes and 360–1920px responsive
  widths. The local hostname's verification state was seeded directly in the
  disposable DB, so public ownership proof is not claimed. The development DB
  was not modified; cache storage is single-runtime local filesystem, not a
  distributed CDN. See
  [M8.5 report](docs/M8.5_CACHE_ENGINE_PURGE.md) and
  [runtime guide](docs/M8.1_PROXY_RUNTIME_GUIDE.md).
- **M8.6 — PASS (local acceptance).** Real proxy traffic is aggregated into
  bounded, PostgreSQL-persisted minute buckets and served by tenant-protected,
  date-filtered analytics APIs and a real-data dashboard. Focused proxy tests
  passed 80/80; two consecutive complete `npm run check` gates each passed API
  156/156 and Web 10/10 with no skips. Both production builds generated all 77
  routes with one worker. Prisma validation, 17-migration status, Compose and
  audit passed. Authenticated browser traffic matched stored totals and
  cache/status breakdowns; values survived API restart, runtime generation/hash
  matched, and six viewport widths had no horizontal overflow. A local
  disposable-DB hostname fixture was used only to activate the route; public
  DNS ownership and deployment are not claimed. The in-memory batch queue may
  lose unflushed aggregates on abrupt termination. See
  [M8.6 acceptance report](docs/M8.6_ACCEPTANCE_REPORT.md). Stop at M8.6.
- **M8.7 — PASS (local acceptance).** Proxy framing, cache-target
  canonicalization, tenant-aware sensitive endpoint rate limits, API body
  limits and existing SSRF/TLS protections passed focused adversarial and
  regression coverage. Browser cache/bypass/purge and six-width responsive
  acceptance passed against a fresh loopback PostgreSQL 17 disposable instance;
  all 17 migrations were applied and the development DB was untouched.
  This is not an external security certification or public-deployment claim.
  See [M8.7 security report](docs/M8.7_SECURITY_HARDENING.md). Stop at M8.7.
- **M9 — INCOMPLETE (M9B local security acceptance passed; M9A external verification blocked).**
  Tenant-authorized ACME/certificate lifecycle APIs, versioned AES-GCM key
  storage/rotation, HTTP-01/DNS-01 handling and cleanup, trusted-chain checks,
  separate linked renewal replacements, runtime-only decryption, atomic SNI
  context swap/rollback, acknowledgement-based activation, SMTP lifecycle
  hooks and the API-backed TLS dashboard are implemented. The latest focused
  TLS/proxy suite passed 92/92; API 170/170 and Web 10/10 passed with no skips.
  Two consecutive complete gates passed with no code changes between them:
  each API 170/170, Web 10/10 and focused Proxy/TLS/ACME 92/92 with no skips;
  each built all 78 Web routes and passed typecheck, lint, Prisma/migration,
  Compose and audit checks (zero vulnerabilities). Both isolated PostgreSQL
  databases applied all 23 migrations and reported current. Authenticated
  dashboard checks loaded persisted account state and passed at
  360/390/768/1024/1440/1920 px with no horizontal overflow. M9A remains blocked
  by lack of a controlled public
  domain/DNS ownership and public challenge infrastructure; no real staging
  account/order, challenge, certificate, public activation or handshake is
  claimed. See [M9B security report](docs/M9B_TLS_PRODUCTION_SECURITY.md),
  [M9 TLS report](docs/M9_TLS_SSL_ACME.md) and
  [M9A external verification](docs/M9A_EXTERNAL_ACME_VERIFICATION.md). M9A
  remains externally blocked and M9 status is unchanged.
- **M10 — PASS (local WAF acceptance).**
  A real proxy-integrated WAF evaluates normalized request targets, headers,
  bounded bodies and methods before cache lookup/origin forwarding. Managed
  and organization literal rules support deterministic BLOCK/ALLOW/LOG behavior;
  CHALLENGE is explicitly unsupported. Tenant-safe policies, custom rules,
  redacted event persistence, analytics, activation acknowledgements and the
  authenticated dashboard are implemented. Browser acceptance passed at
  360/390/768/1024/1440/1920 px. Both complete gates passed consecutively with
  no source changes: API 176/176, Web 10/10, proxy/WAF 98/98, 79 routes,
  Prisma/Compose/audit pass. Public deployment, Internet attack evidence and
  independent WAF certification remain out of scope. See
  [M10 WAF report](docs/M10_WAF.md).
- **M11 — PASS (local rate limiting acceptance).**
  PostgreSQL-backed sliding-window/token-bucket policies, tenant-protected APIs,
  API/proxy enforcement, pre-cache blocks, policy/event analytics and an
  authenticated dashboard are implemented. The fresh disposable PostgreSQL
  database identity was verified and all 25 migrations applied; real
  cross-process concurrency/cardinality tests passed. The DNS/worker and
  origin-health assertions that previously failed passed together on the fresh
  database and in the complete API suite. Runtime/browser recovery passed:
  proxy activation reached `ACTIVE v1`, 429 plus standard rate-limit headers
  were returned, block-before-origin evidence was observed, an actual event
  appeared in the dashboard, and six responsive widths had no horizontal
  overflow. Gate #1 and consecutive Gate #2 passed with no source changes:
  API 185/185, Web 10/10, proxy/WAF/rate-limit 105/105, database integration
  1/1, typecheck/lint/builds/migrations/Compose/audit. `novaedge_m2_dev` was
  not contacted or modified. No distributed/global or public enforcement claim
  is made. See
  [M11 report](docs/M11_ADVANCED_RATE_LIMITING.md). M9A external ACME
  verification remains pending and unchanged.
- **M12 — INCOMPLETE (local HTTP detection acceptance).**
  PostgreSQL-backed bounded HTTP detection covers floods/bursts, expensive
  endpoints, slow request bodies, configured User-Agent/header patterns,
  baseline-gated method deviation and source concentration. Source identity is
  HMAC-derived; concentration is LOG-only except in emergency mode. Two
  consecutive full gates passed without source changes: API 197/197, Web 10/10,
  zero skipped, focused proxy/WAF/rate-limit/DDoS 114/114, typecheck/lint/builds,
  27 migrations current on both isolated databases, Compose validation and
  zero-vulnerability audit. Authenticated browser checks covered policy
  editing, event filtering, emergency mode on/off, viewer write denial and six
  responsive widths. Policy activation correctly remained PENDING because no
  eligible verified hostname was available; no browser-observed DDoS policy
  acknowledgement or ACTIVE state is claimed. Origin concurrency is
  process-local. No L3/L4 telemetry/filtering, upstream provider, representative
  customer-traffic validation or production capacity is claimed. M9A external
  ACME remains pending and unchanged. See
  [M12 DDoS report](docs/M12_DDOS_PROTECTION.md).
- **M12.1 — INCOMPLETE (HTTP-layer detection only).** No global L3/L4
  protection or upstream scrubbing is active; origin concurrency is
  process-local; representative customer traffic is unvalidated; DDoS policy
  activation remains PENDING without a verified eligible hostname. These
  boundaries are unchanged by M13.
- **M13 — PASS (local Bot Management acceptance).** The Bot Management engine
  uses bounded request signals and forward-confirmed crawler identity,
  tenant-scoped policies and persisted redacted events. It enforces
  M12 → M13 → M11 → M10 → cache → origin and requires matching runtime
  acknowledgement for activation. Two consecutive identical full gates passed
  with no code changes between them: each API 210/210, Web 10/10, focused
  proxy/security 125/125, Bot PostgreSQL integration 1/1, typecheck/lint,
  production builds (82 routes), Prisma, both 29-migration statuses,
  development/production Compose and audit (0 vulnerabilities). Authenticated
  browser workflows and six responsive widths passed; policy activation
  correctly remained PENDING without an eligible hostname. M12.1 external
  limits remain; M9A external ACME remains pending; M14 was not started. See
  [M13 Bot Management report](docs/M13_BOT_MANAGEMENT.md).
- **M14 — INCOMPLETE (incident recovery and full gates outstanding).** The
  M14.1 read-only investigation confirmed the earlier Prisma command selected
  `.env` `DATABASE_URL` and targeted `127.0.0.1:5432/novaedge_m2_dev`. Twenty
  incident-window migrations, including M14, are recorded successful; M10
  inserted six managed-WAF rows. Pre-existing application-data impact remains
  **UNKNOWN / INSUFFICIENT EVIDENCE**. M14.3 found both Coolify backup volumes
  empty; M14.4 found no verified accessible backup. Authenticated external
  Coolify settings remain inaccessible, so recovery is unavailable only from
  inspected/accessed sources, not absolutely impossible. M14.5 removed Prisma
  dotenv target selection, requires unique explicit disposable test database
  metadata and read-only identity checks, pins child targets, blocks unwrapped
  Prisma database commands, separates explicitly authorized development and
  production migration wrappers, and verifies API test workers/cleanup and TLS
  key-rotation targets. M14.5.1 identified schema declaration drift. M14.5.2
  classified the differences as missing Prisma declarations/mappings for
  existing migration-created constraints/indexes and WAF timestamp defaults;
  PostgreSQL's 63-byte identifier truncation explains several legacy names.
  The Prisma schema now maps to existing names and records the existing WAF
  `CURRENT_TIMESTAMP` defaults. No migration SQL or applied history changed.
  On fresh PostgreSQL 17.12 run `m1452_60afd4b7880212b0` (system identifier
  `7715804010619834402`), guarded deploy applied all 30 migrations, status was
  current and guarded diff returned `No difference detected`. API tests passed
  218/218 and database-safety tests 12/12, no skips. Workspace `npm run check`,
  Prisma validation, Compose checks and npm audit (0 vulnerabilities) passed.
  Registry DNS and HTTPS probes succeeded, but the Docker runtime image build
  failed while fetching `yaml-2.9.1.tgz` (`ECONNRESET`); Docker image builds
  therefore remain incomplete and Gate #1 did not pass. Gate #2 was withheld.
  Disposable resources were removed after identity checks.
  `novaedge_m2_dev` was not contacted or modified. The historical incident
  remains **UNKNOWN / INSUFFICIENT EVIDENCE**; no data loss, preservation or
  recovery is claimed. M15 was not started. See
  [the M14 report](docs/M14_ADVANCED_FIREWALL.md).
  M14.5.3 recovered registry transfers and verified the previously failing
  YAML 2.9.1 tarball against the lockfile SHA-512. A deterministic Dockerfile
  omission (Prisma config's `database-safety.mjs` import not copied into the
  API build stage) was fixed with one targeted `COPY`. Runtime, worker, Web and
  migration Docker targets all built successfully. On a fresh disposable
  PostgreSQL 17.12 run `m1453_24496e4cd826c0fb` (system identifier
  `7715821952522690593`), the guarded wrapper applied 30 migrations, confirmed
  current status and a clean schema diff. Two consecutive unchanged-source
  gates each passed `npm run check` (API 218/218, Web 10/10, safety 12/12,
  zero skips) and npm audit (zero vulnerabilities). The first disposable
  database attempt correctly failed closed on a container listener-port
  mismatch; the isolated container was corrected and both gates then passed.
  Resources and private env files were removed after identity rechecks.
  `novaedge_m2_dev` remained untouched; the historical incident classification
  and external backup uncertainty remain unchanged.
  M14.6 reconciled M14 implementation and evidence: no confirmed M14 source
  defect was found, so no application or migration change was made. IPv4/IPv6
  CIDR validation, deterministic priority, tenant/RBAC, history/rollback,
  privacy-safe events/analytics, runtime snapshot/acknowledgement fields,
  pipeline placement and forwarded-header isolation are verified locally.
  Public activation remains unclaimed without an eligible verified hostname
  and runtime acknowledgement. ASN/GeoIP remain blocked by lack of a genuine
  authoritative source. A live browser recheck could load the firewall shell,
  but the API was stopped; prior authenticated browser evidence is reused
  rather   than fabricated. M15 had not started at this M14.6 checkpoint.
- **M15 — LOCAL PASS / PUBLIC ACTIVATION BLOCKED (API Security).** Proxy traffic discovery and bounded
  retention, OpenAPI 3.x JSON/YAML import with local-reference validation and
  history, partial bounded request validation, tenant-scoped persisted abuse
  thresholds, versioned policies/rollback and acknowledgement-gated runtime
  state are implemented. Focused review found incomplete enum/numeric/string
  validation for header/cookie parameters and a chunked-body size-limit gap
  for matched operations without a body schema. Both were fixed with
  regression tests. The authenticated dashboard reads real APIs and persisted
  records. Current local rechecks passed the focused proxy/API Security suite
  (140/140), Web suite (11/11), database-safety suite (12/12),
  API/Web typecheck, lint and production builds, Prisma validation, Compose
  validation and `npm audit` (0 vulnerabilities). On disposable PostgreSQL
  17.12 run
  `m15_1796484093_7f8aa03d` (system identifier `7715840432492437541`), guarded
  deploy applied 31 migrations, status was current and guarded diff was clean.
  Prior API/database 226/226 evidence and authenticated browser checks
  covered real-API empty states, owner write controls, safe rejection of an
  unverified hostname and six widths (360/390/768/1024/1440/1920) without
  horizontal overflow. These checks are distinct from runtime acknowledgement,
  live activation and external verification: no eligible verified hostname or
  deployed runtime was available. M15.2 Gate #1 and consecutive Gate #2 were
  run and passed without source changes: API 228/228, Web 11/11,
  database-safety 12/12, proxy/API Security 140/140, no skips; builds,
  migration status/diff and audit passed. The fresh gate primary/shadow
  databases were `m152_gate1_710cadc3` on ports 55446/55447 with system
  identifiers `7716014606423760930`/`7716014609013235747`; both applied all
  31 migrations and the primary was current with no schema diff. Public activation and live runtime
  acknowledgement remain external blockers. M16 subsequently reached local
  acceptance. M17 passed guarded disposable-PostgreSQL migration,
  queue/API/worker integration, bounded local performance, dashboard and
  Compose checks; its earlier two workspace gates each passed API 233/233,
  Web 11/11 and database-safety 12/12. M17.1 then verified independent worker
  authentication, rotation/revocation, real SIGKILL lease recovery and stale
  completion fencing, disposable-primary database outage/recovery, and
  two-process distribution/resource measurements. Its guarded run applied 33
  migrations with current status and clean schema diff. Two consecutive full
  workspace gates passed API 238/238, Web 11/11 and database-safety 12/12,
  no skips, with typecheck, lint and production builds passing. M17.1 is
  locally accepted; only two workers and a single local PostgreSQL instance
  were measured, so global, multi-region or 50–70 million customer capacity
  is not claimed. M18 now has local native SMTP submission, persistent
  direct-MX delivery, email-only account workflows, versioned templates,
  encrypted DKIM keys, DNS diagnostics and tenant-scoped management. M18.1
  verified persisted browser flows for email verification/OTP/reset/change,
  security notices, expired/reused token rejection, account isolation and DNS
  status; six viewport widths (360/390/768/1024/1440/1920) had no document
  overflow, all 26 settings controls were named and keyboard focus was visible.
  Message details/attempts had no eligible persisted tenant message and were
  not exercised. Expired-token integration regression passed. Two consecutive
  complete workspace Gate #1 passed, and unchanged-source Gate #2 passed
  immediately afterward: API 248/248, Web 11/11 and database-safety 12/12 in
  each, zero skips, typecheck/lint/builds passed. Gate #1 used
  `m181_smtpclean_d_primary_test` at 127.0.0.1:55480; Gate #2 used
  `m181_smtpclean_c_primary_test` at 127.0.0.1:55478. Each guarded
  primary/shadow pair had 34 migrations current and clean schema diff. The
  SMTP AUTH rate-limit cleanup finding was fixed with
  startup/15-minute expiry cleanup and a guarded PostgreSQL regression. The
  preliminary failed Gate #1 attempt is preserved. SPF
  evaluation remains bounded and partial; DMARC aggregate XML report
  processing is deferred. See [M18_NATIVE_EMAIL.md](docs/M18_NATIVE_EMAIL.md)
  and ignored `.m16-local/current-m18.json`. No public mail delivery, reverse
  DNS, IP reputation or inbox placement is claimed. M19 adds persisted
  customer ticketing and a separately protected internal support desk, with
  tenant/RBAC checks, assignment, private notes, escalation, SLA history,
  bounded encrypted attachments and idempotent email-queue integration. Its
  original authenticated browser workflow and history are retained. M19.1
  adds real ClamAV scanning with fail-closed quarantine, business-calendar
  SLA calculation using working days/hours, timezone, holidays and closures,
  and audited internal staff invitation/activation/revocation. Real clean and
  EICAR files were scanned; only the clean attachment downloaded through the
  authorized API. Persisted browser workflows and support views passed 360,
  390, 768, 1024, 1440 and 1920 CSS px without document overflow. Focused
  support/scanner/SLA tests passed 11/11, queue tests 6/6, config tests 10/10,
  and isolated M17.1 recovery tests 2/2. Final Gate #1 and immediate unchanged
  Gate #2 passed each API 261/261, Web 11/11 and database-safety 12/12, zero
  skips; typecheck, lint and production builds passed. Full npm audit reported
  zero vulnerabilities. The four final disposable gate databases each used
  36 migrations, current status and clean guarded primary/shadow diffs. Staff
  MFA is unavailable; public deployment, delivery and production scanner
  operation remain unverified. Exact M19.1 resource identity/cleanup and
  preserved failed gate attempts are documented in
  [M19_CUSTOMER_SUPPORT.md](docs/M19_CUSTOMER_SUPPORT.md) and ignored
  `.m16-local/current-m191.json`. `novaedge_m2_dev` was not contacted or
  modified; no M16 work was initiated for this task and M20 was not started. Preserve the
  M14 incident classification
  **UNKNOWN / INSUFFICIENT EVIDENCE**. See [M15 API Security](docs/M15_API_SECURITY.md)
  and [M17 Job Queue](docs/M17_PERSISTENT_JOB_QUEUE.md).

- **M20.1 — ClamAV lifecycle reliability.** The host integration's loopback
  scanner endpoint and private-only Compose service are now aligned. A
  restricted bootstrap task downloads genuine signatures before clamd starts;
  health and API/worker readiness require actual ClamAV protocol responses,
  and transient connection retry classification is bounded. Real local scans,
  stop/restart recovery and fail-closed readiness were verified. The remaining
  M17.1 recovery failure and final acceptance were resolved under M20.2 below.

- **M20.2 — Queue recovery and final infrastructure acceptance: PASS locally.**
  Reproduced Prisma `P2010` during real PostgreSQL outage with nested adapter
  cause `DatabaseNotReachable`; only recognized transient adapter causes and
  SQLSTATEs are retried, while permanent SQL failures are not. A real worker
  outage/restart test verified reconnection, single lease recovery, fencing of
  stale completion and final success. Queue fixtures now give their work
  deterministic priority over earlier pending test jobs, and the outage test
  retains child stdout emitted before the completion listener attaches. Real
  ClamAV CLEAN/EICAR scanning, fail-closed outage/restart and API readiness
  200 → 503 → 200 were reverified. Complete Gate #1 and immediate
  unchanged-source Gate #2 both passed (API 269/269, Web 11/11,
  database-safety 12/12, release-manifest 4/4; zero skips; typecheck, lint and
  builds passed). Each guarded primary/shadow pair had 36 migrations current
  and clean schema diff. M14 remains **UNKNOWN / INSUFFICIENT EVIDENCE**.
  Production HA, public runtime and the 50–70 million customer target remain
  unverified. Evidence and failed attempts are retained in the Git-ignored
  `.m16-local/current-m20/`; `novaedge_m2_dev` was untouched, M16 was not
  started.

- **M21 — Production observability and monitoring foundation: local
  implementation complete; production operation unverified.** Protected
  Prometheus metrics now include real API, PostgreSQL, queue/worker, email and
  support-ticket/SLA, persisted proxy/origin/purge, security, scanner, and
  optional authoritative DNS measurements. The optional overlay provisions Grafana dashboards,
  blackbox health probes, host node_exporter metrics and Prometheus alert
  rules. Customer/tenant identifiers are excluded from metric labels. Local
  metric and configuration checks are recorded in the ignored
  `.m16-local/current-m21/` registry. No production service or alert receiver
  was started or configured; direct Caddy traffic, public DNS/provider
  telemetry, centralized logs/traces and notification delivery remain
  explicitly out of scope. M22 adds backup/PITR status metrics and alerts.
  See [M21 observability](docs/M21_OBSERVABILITY.md).
- **M22 — Backup, disaster recovery and database resilience: local acceptance
  passed; production/off-site recovery remains unverified.** A disposable
  PostgreSQL 17 full backup (41,125,368 bytes; latest measured duration
  1.975 s) passed age encryption, manifest/checksum verification and
  `pg_verifybackup`; isolated base restore took 0.807 s and fixture-based
  WAL/PITR restore took 1.470 s. The PITR target preserved the pre-target row
  and excluded the post-target row. Storage failure/retry, interrupted-work
  cleanup, retention of recent backups/WAL, protected backup metrics and 29
  Prometheus rules/tests passed. Both immediate full `npm run check` gates
  passed unchanged between gates: API 270/270, release-manifest 4/4, Web 11/11,
  database-safety 12/12, no skips; typecheck/lint/builds passed and both
  guarded 36-migration schemas had clean diffs. The age-expired deletion path
  was not demonstrated because no backup had expired. S3/off-site storage was
  not configured or tested; no production RPO/RTO or disaster-recovery claim
  is made. M14 remains **UNKNOWN / INSUFFICIENT EVIDENCE**;
  `novaedge_m2_dev` was not contacted or modified; M23 was not started. See
  [M22 architecture](docs/M22_BACKUP_DISASTER_RECOVERY.md) and
  [restore guide](backup/RESTORE.md).

- **M23 — Production security hardening and zero-trust foundation: PARTIAL.**
  A defensive M0–M22 review confirmed one MEDIUM tenant exposure: the
  organization jobs overview returned global worker identifiers and
  heartbeats. The route and customer UI now omit global worker telemetry; the
  guarded queue integration regression proves a global worker identifier is
  absent from a member's response. Focused integration passed 1/1; Gate #1 and
  immediate unchanged-source Gate #2 each passed API 270/270, release-manifest
  4/4, Web 11/11 and database-safety 12/12 with zero skips, typecheck/lint and
  builds; both disposable primary/shadow pairs had 36 migrations and clean
  schema diffs. `npm audit --audit-level=low` reported zero known npm
  vulnerabilities at check time. This scoped review does not certify all
  M0–M22 code: MFA, independent penetration testing, production TLS/secret
  custody, signed supply-chain provenance, off-site recovery and external
  network protections remain incomplete or unverified. M14 remains
  **UNKNOWN / INSUFFICIENT EVIDENCE**; `novaedge_m2_dev` was not contacted or
  modified. See [M23 security architecture](docs/M23_SECURITY_ARCHITECTURE.md),
  [audit](docs/M23_SECURITY_AUDIT.md), [threat model](docs/M23_THREAT_MODEL.md)
  and [test report](docs/M23_SECURITY_TEST_REPORT.md). M23 is not complete.
