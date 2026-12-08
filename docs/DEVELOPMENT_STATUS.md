# Development Status

Last updated: 2026-12-08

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
| M14 — Advanced Firewall & Access Control | PASS — M14.5.3 local gates passed; M14.6 found no confirmed defect; public activation/ASN/GeoIP and historical backup/data impact remain external/unresolved | M14.1 confirmed the earlier Prisma command used `TEST_DATABASE_URL` while Prisma selected `.env` `DATABASE_URL`, targeting `127.0.0.1:5432/novaedge_m2_dev`; system identifier `7709914972096323973`. Read-only migration history shows 30 successes, 3 older rolled-back, 0 unresolved; 20 incident migrations are recorded from 2026-12-05 00:52:37.614Z to 00:52:38.409Z. M10 inserted six WAF rows; current counts do not establish prior state. Impact remains UNKNOWN / INSUFFICIENT EVIDENCE. M14.3 found both Coolify backup volumes empty. M14.4 found no verified accessible backup; authenticated Coolify/external settings remain inaccessible. Recovery is unavailable only from inspected/accessed sources, not absolutely impossible. M14.5 hardened explicit target selection and guarded migrations. M14.5.1 and M14.5.2 resolved schema-drift evidence with unchanged migration history. M14.5.3 added the missing Docker build-stage Prisma safety-script copy; runtime, worker, Web and migration/build targets passed. Fresh PostgreSQL 17.12 run `m1453_24496e4cd826c0fb`, system identifier `7715821952522690593`: 30 migrations current and guarded diff clean. Two consecutive unchanged-source gates passed API 218/218, Web 10/10 and safety 12/12, zero skips; npm audit found 0 vulnerabilities. M14.6 found no confirmed M14 source defect and reused this evidence. IPv4/IPv6 CIDR normalization, deterministic priority, fail-closed proxy enforcement, tenant/RBAC, history/rollback, event/analytics persistence and spoofed-forwarded-header isolation are locally verified. Public activation remains PENDING without an eligible verified hostname/runtime acknowledgement. ASN/GeoIP remain unavailable. A live M14.6 browser recheck loaded the firewall shell, but the API was stopped, so it could not repeat authenticated CRUD/activation; prior unchanged-code persisted-browser evidence is reused. `novaedge_m2_dev` was not contacted or modified; M15 not started. See [M14_ADVANCED_FIREWALL.md](M14_ADVANCED_FIREWALL.md). |
| M15 — API Security | LOCAL PASS — public activation/external verification remain blocked | Genuine proxy discovery, bounded OpenAPI 3.x import/versioning, partial request/schema enforcement, tenant-scoped abuse counters, versioned policies, acknowledgement-gated state and API-backed dashboard are implemented locally. The two focused MEDIUM findings were fixed with non-weakened regressions. Gate #1 and consecutive Gate #2 both passed with no source changes: API 228/228, Web 11/11, database-safety 12/12, focused proxy/API-security 140/140, no skips; typecheck, lint, builds, Prisma, 31-migration status/diff and audit (0 vulnerabilities) passed. Fresh M15.2 primary/shadow PostgreSQL 17.12 run `m152_gate1_710cadc3` used ports 55446/55447 and system identifiers `7716014606423760930`/`7716014609013235747`; both exact disposable containers were removed after identity rechecks. Prior authenticated browser evidence is reused for unchanged UI source. No eligible verified hostname or deployed runtime exists, so public activation/live acknowledgement/external verification remain unclaimed. `novaedge_m2_dev` was not contacted or modified. See [M15_API_SECURITY.md](M15_API_SECURITY.md). |
| M16 — Load, Stress & Soak Testing | PASS — local acceptance / external distributed capacity blocked | Native bounded loopback proxy/API/cache benchmark is implemented. Real cache MISS/HIT/EXPIRED/BYPASS/purge, staged stress, bounded soak and disposable-database auth measurements are recorded in the Git-ignored local evidence directory. Gate #1 and consecutive Gate #2 passed API 228/228, Web 11/11, database-safety 12/12, proxy/API-security 140/140, M16 harness 2/2, builds and audit. M16 is not public capacity or distributed CDN evidence. See [M16_LOAD_STRESS_SOAK.md](M16_LOAD_STRESS_SOAK.md). |
| M17 — Persistent Job Queue & Background Workers | PASS — M17.1 local acceptance; production and global capacity unverified | M17 queue/API/dashboard implementation and its earlier local evidence remain recorded above in the ignored current registry. M17.1 added independently authenticated worker credentials with hashed storage, bounded credential rotation/revocation, startup fail-closed behavior and process-level crash/outage verification. On guarded disposable PostgreSQL 17 run `8c2df7aa`, primary `m171_8c2df7aa_primary_test` at `127.0.0.1:55459` (system ID `7716049928397889570`) and shadow `m171_8c2df7aa_shadow_test` at `127.0.0.1:55460` (system ID `7716049928930557985`), 33 migrations are current and guarded schema diff is clean. M17.1 crash/fencing and DB-outage tests passed 2/2; auth/config, queue unit, guarded M17 integration and database-safety checks passed 10/10, 5/5, 1/1 and 12/12. Two real worker processes claimed separate jobs; an unexpected SIGKILL was recovered after lease expiry and stale completion was rejected. A stop/restore of only the named disposable primary produced no false completion; a second worker recovered the job to SUCCEEDED. Four controlled fixture jobs were distributed 2/2 with zero errors/retries; per-worker CPU was 30.72%/31.57%, max RSS 223.73/226.16 MiB, and two DB connections per worker. Focused throughput was 0.596 jobs/s per process; crash recovery was 1,725 ms and outage recovery after restore 1,833 ms. These are queue-fixture measurements, not business-job or customer capacity. M17.1 Gate #1 and immediate Gate #2 both passed with no source changes between them: each API 238/238, Web 11/11, database-safety 12/12, zero skips; typechecks, lint and production builds (85 routes) passed. `novaedge_m2_dev` was not contacted or modified; M18 was not started. See [M17_PERSISTENT_JOB_QUEUE.md](M17_PERSISTENT_JOB_QUEUE.md). |

| M18 — Native Email Infrastructure | PASS — local acceptance; public deliverability unverified | Authenticated STARTTLS SMTP submission, encrypted queueing, direct-MX TLS/DKIM transport, email-only auth workflows, templates, DNS diagnostics and tenant dashboard/APIs remain locally implemented. M18.1 browser acceptance covered verification/OTP/reset/email change/security notices, replay/expired tokens, separate-account isolation and persisted sender DNS at 360/390/768/1024/1440/1920 px; no document overflow, 26 accessible settings controls and visible keyboard focus. Message details/attempts were unavailable because there were no eligible tenant messages. Expired-token regression passed. Security review found and fixed a LOW-severity SMTP AUTH bucket-retention issue with startup/15-minute cleanup; guarded PostgreSQL regression passed. Post-fix Gate #1 passed, and immediate unchanged-source Gate #2 passed: each API 248/248, Web 11/11, database-safety 12/12, zero skips; typecheck, lint and production builds passed. The Gate #1 primary was `m181_smtpclean_d_primary_test` at `127.0.0.1:55480` (system identifier `7716192883398500386`); Gate #2 primary was `m181_smtpclean_c_primary_test` at `127.0.0.1:55478` (system identifier `7716189295984701474`). Both primary/shadow pairs had 34 migrations current and clean diffs. The historical failed attempts and corrected gate evidence are preserved. M18's npm audit (0 vulnerabilities) and controlled loopback SMTP evidence were reused. SPF remains a bounded partial evaluator and DMARC aggregate-report processing is deferred. Public mail, public DNS, reverse DNS, dedicated IP, reputation, bounce/DSN reception and inbox placement remain unverified. `novaedge_m2_dev` was not contacted or modified; M16 and M19 were not started. See [M18_NATIVE_EMAIL.md](M18_NATIVE_EMAIL.md). |
| M19 — Native Customer Support & Ticketing | Local acceptance; production operation unverified | PostgreSQL-backed customer and staff ticket workflows, tenant/RBAC enforcement, private notes, assignment, escalation, SLA history, encrypted bounded attachments and idempotent M18 email-queue integration are implemented. The original M19 browser workflows, responsive checks and historical evidence are preserved in [M19_CUSTOMER_SUPPORT.md](M19_CUSTOMER_SUPPORT.md). M19.1 closes the original attachment scanning, business-calendar SLA and staff provisioning gaps locally; see the following row. |
| M19.1 — Support Security & Operational Completion | PASS — local acceptance; production readiness not established | ClamAV scanned real clean and EICAR fixtures: CLEAN/OK was downloadable only through the authorized API; INFECTED/Eicar-Test-Signature remained quarantined. Unscanned, suspicious and scanner error/timeout states fail closed. Business calendars support working days/hours, IANA timezone, holidays/closures, priority targets, persisted warning/breach/escalation events and queue recovery without rewriting prior SLA snapshots. Protected staff invitations use single-use expiring tokens and existing queued email; activation, revocation, role changes and audit are persisted. Staff MFA is unavailable. Actual browser-backed persisted flows and six viewport widths (360/390/768/1024/1440/1920 px) passed. Two immediate unchanged-source `npm run check` gates passed API 261/261, Web 11/11, database-safety 12/12, zero skips; typecheck/lint/builds passed. Full npm audit: 0 vulnerabilities. Each fresh primary/shadow pair had 36 migrations current and clean guarded schema diff. External deployment, deliverability and production scanner operation remain unverified. `novaedge_m2_dev` untouched; no M16 work was initiated for this task and M20 was not started. See [M19_CUSTOMER_SUPPORT.md](M19_CUSTOMER_SUPPORT.md) and ignored `.m16-local/current-m191.json`. |
| M20 — Multi-Server Infrastructure & High Availability Foundation | PASS — local acceptance; deployed availability and production readiness unverified | Explicit API/worker PostgreSQL pool limits, instance IDs, drain-aware health, protected metrics, independent API processes, Caddy active health checks, and failover/no-replay harness remain locally implemented. M20.2 resolved the local Gate #1 blocker and both complete gates passed with no source changes between them: each API 269/269, Web 11/11, database-safety 12/12, release-manifest 4/4, zero skips; typecheck, lint and production builds passed. Separate guarded primary/shadow pairs had 36 migrations current and clean schema diffs. The 50–70 million customer figure remains a design target only. No public deployment, production HA, zero downtime or capacity claim. See [M20 Infrastructure Architecture](M20_INFRASTRUCTURE_ARCHITECTURE.md), [M20 Deployment Guide](M20_DEPLOYMENT_GUIDE.md) and [M20 High Availability](M20_HIGH_AVAILABILITY.md). |
| M20.1 — ClamAV Reliability & Infrastructure Acceptance Fix | PASS — local scanner lifecycle verification; no production scanner operation | A bounded writable runtime tmpfs fixed the observed cold-start issue (`/run/clamav` unavailable on the read-only root). Genuine signatures and real ClamAV scans returned CLEAN/OK for the clean fixture and INFECTED/Eicar-Test-Signature for EICAR; stopped scanner behavior failed closed, restart recovered, and API readiness changed 200 → 503 → 200. M19 attachment authorization/quarantine and M20 multi-process tests passed. M20.2 completed the remaining full acceptance gates; see next row and ignored `.m16-local/current-m20.json`. |
| M20.2 — Queue Recovery Reliability & Final Infrastructure Acceptance | PASS — local acceptance; production HA and runtime operation unverified | Reproduced Prisma `P2010` with actual adapter cause `DatabaseNotReachable` during PostgreSQL outage. Bounded retries now recognize selected transient adapter causes/SQLSTATEs without retrying permanent SQL failures; the restart test verifies a fresh Prisma identity, one lease recovery, stale completion rejection and final SUCCEEDED state. Test fixtures isolate their queue work from earlier pending jobs and preserve child output emitted before listeners attach. Real PostgreSQL outage/restart recovery passed; actual ClamAV CLEAN/EICAR, outage/restart and API readiness 200 → 503 → 200 passed. Full Gate #1 and immediate unchanged-source Gate #2 each passed API 269/269, Web 11/11, database-safety 12/12, release-manifest 4/4 and zero skips; typecheck/lint/builds passed. Both guarded primary/shadow pairs: 36 migrations current, clean diff. `novaedge_m2_dev` was not contacted or modified; M16 was not started. See ignored `.m16-local/current-m20/` evidence. |
| M21 — Production Observability & Monitoring Foundation | Local monitoring foundation implemented; production deployment and alert delivery unverified | Protected API/worker Prometheus metrics now include real HTTP latency/errors, database readiness/pools, queue attempts/workers, email outcomes, support-ticket status/SLA events, persisted proxy traffic/origin/purge state, bounded WAF/firewall/rate-limit/DDoS event counts, ClamAV PING/PONG and optional in-process authoritative DNS state. The optional Prometheus/Grafana overlay provisions internal readiness/ingress probes, host node_exporter, dashboards and severity/source-labelled actionable alert rules; metric labels exclude tenant/customer identifiers. Focused tests, real disposable-database collection checks, Compose/configuration validation and alert-rule validation are recorded in ignored `.m16-local/current-m21/`. No public deployment, alert notification receiver, direct Caddy traffic telemetry, external DNS/CDN/security-provider telemetry, centralized logs/tracing, or production availability is claimed. `novaedge_m2_dev` was not contacted or modified. M14 remains **UNKNOWN / INSUFFICIENT EVIDENCE**. See [M21 observability](M21_OBSERVABILITY.md). |
| M22 — Backup, Disaster Recovery & Database Resilience | PASS — local backup/restore acceptance; production and off-site recovery unverified | A disposable PostgreSQL 17 cluster produced an age-encrypted `pg_basebackup`; `pg_verifybackup`, independent base restore, and WAL/PITR restore passed. At the tested local fixture size, the latest 41,125,368-byte backup took 1.975 s; base restore took 0.807 s and PITR 1.470 s. PITR retained the pre-target fixture and excluded the post-target fixture. Storage-failure/retry, interrupted-work cleanup, recent-backup/WAL retention, protected backup metrics (401 unauthenticated/200 authenticated), and 29 Prometheus rules/tests passed. Both immediate full `npm run check` gates passed: API 270/270, release-manifest 4/4, Web 11/11, database-safety 12/12, no skips; typecheck, lint, production builds, 36 current migrations and clean guarded diffs passed. Expired-object deletion was not observed because no artifact had expired; S3/off-site storage was not configured or tested. No production recovery or achieved RPO/RTO is claimed. M14 remains **UNKNOWN / INSUFFICIENT EVIDENCE**; `novaedge_m2_dev` was not contacted or modified; M23 was not started. See [M22 architecture](M22_BACKUP_DISASTER_RECOVERY.md) and [restore guide](../backup/RESTORE.md). |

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

## M23 — Production Security Hardening & Zero Trust Foundation

**Status: PARTIAL — local finding fixed and gates passed; production security
and independent penetration testing remain outstanding.**

A defensive M0–M22 review confirmed one MEDIUM tenant exposure: organization
members could see fleet-global worker identifiers, status, concurrency, active
jobs and heartbeat times in the organization jobs overview. The endpoint and
customer dashboard no longer expose worker fleet data. A guarded PostgreSQL
regression inserts a global heartbeat and verifies that the tenant overview
does not return worker data or its identifier. The focused queue integration
passed 1/1.

Gate #1 and immediate unchanged-source Gate #2 each passed `npm run check`:
API 270/270, release-manifest 4/4, Web 11/11, database-safety 12/12, zero
skips; typecheck, lint and production builds passed. Each isolated primary/
shadow pair had 36 migrations current and a clean guarded schema diff.
`npm audit --audit-level=low` reported zero known npm vulnerabilities at the
time of the check.

This scoped review is not a full formal verification of M0–M22. Customer and
staff MFA, independent penetration testing, production secret/key custody,
signed supply-chain provenance, off-site backup, external TLS/network
verification and L3/L4 DDoS remain incomplete or unverified. No production
deployment occurred. M14 remains **UNKNOWN / INSUFFICIENT EVIDENCE**;
`novaedge_m2_dev` was not contacted or modified. See [M23 architecture](M23_SECURITY_ARCHITECTURE.md),
[audit](M23_SECURITY_AUDIT.md), [threat model](M23_THREAT_MODEL.md) and
[security test report](M23_SECURITY_TEST_REPORT.md).
