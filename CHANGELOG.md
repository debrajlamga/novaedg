# Changelog

Changes are recorded by milestone. This changelog does not imply a production
release or availability of product infrastructure.

## 2026-12-07 — M23 local security hardening (partial)

- A defensive M0–M22 review confirmed one MEDIUM tenant exposure: organization
  members could view fleet-global queue-worker identifiers, status and
  heartbeat/capacity details in their jobs overview.
- Removed global worker telemetry from the tenant overview and dashboard.
  Added a guarded PostgreSQL regression that verifies an existing global
  heartbeat identifier is not present in the organization response.
- Focused queue integration passed 1/1. Gate #1 and immediate unchanged-source
  Gate #2 each passed API 270/270, release-manifest 4/4, Web 11/11 and
  database-safety 12/12, zero skips; typecheck, lint, builds, 36 migrations
  and clean guarded schema diffs passed. `npm audit --audit-level=low`
  reported zero known vulnerabilities at check time.
- M23 remains PARTIAL. No production deployment or independent penetration
  test occurred; MFA, production key custody, signed build provenance,
  off-site recovery and external network defenses remain incomplete or
  unverified. M14 remains UNKNOWN / INSUFFICIENT EVIDENCE; `novaedge_m2_dev`
  was not contacted or modified. No commit or push was performed.

## 2026-12-08 — M22 local backup and recovery acceptance

- Verified an age-encrypted PostgreSQL-native full backup with
  `pg_verifybackup`, an independent isolated base restore, and WAL/PITR
  recovery against before/after fixture rows. The latest local backup was
  41,125,368 bytes and took 1.975 s; the measured base/PITR restores took
  0.807 s / 1.470 s. These single-host fixture timings are not production
  RPO/RTO.
- Exercised local storage failure/retry, interrupted-work cleanup, retention
  of recent backups and required WAL, and protected backup metrics. The S3
  adapter was not configured or tested; no off-site or production restore is
  claimed. No expired artifact was available to demonstrate age-based deletion.
- Two immediate `npm run check` gates passed with no source changes between
  them: API 270/270, release-manifest 4/4, Web 11/11, database-safety 12/12,
  zero skips; typecheck, lint, production builds, 36-migration status and
  guarded schema diffs passed. Initial failures and the sanitized backup
  audit/status remain in the ignored local evidence registry.
- No production deployment or `novaedge_m2_dev` access occurred. M14 remains
  UNKNOWN / INSUFFICIENT EVIDENCE; M23 was not started.

## 2026-12-07 — M21 local observability foundation

- Reused protected API/worker metrics and persisted PostgreSQL sources for
  database, queue, email, support ticket/SLA, proxy, origin, purge, security,
  scanner and optional authoritative-DNS health; added bounded labels and
  collector health.
- Added operator-only Grafana provisioning, optional Prometheus probes and
  node_exporter collection, plus 20 actionable Prometheus alert rules.
- Verified real database-backed scrapes, authorization, bounded cardinality,
  configuration, dashboard metric references and alert firing/recovery rules.
  Failed integration attempts are preserved in the ignored local evidence
  registry and the underlying collector-registration defects are fixed.
- No production deployment or notification receiver was started or configured.
  M14 remains UNKNOWN / INSUFFICIENT EVIDENCE; M22 was not started.

## 2026-11-30 — M8.1.1 acceptance gap closure (incomplete)

- Added test-only HTTPS CA/SAN validation coverage and a deterministic
  connect-timeout handler fixture; HTTPS verification stays enabled.
- Isolated the destructive API integration suite in a disposable PostgreSQL
  test database and hardened its URL guard; the existing dev DB was unchanged.
- Two complete workspace gates passed (API 94/94, Web 6/6 each). M8.1 remains
  incomplete because a real kernel-level TCP connect stall was not verified.
- No M8.2, M9, or external deployment started.

## 2026-11-30 — M8.0 architecture audit and plan

- Audited the existing API, auth/RBAC, projects, managed domains, DNS/DNSSEC,
  database, workers, dashboard, tests, and Compose/Caddy topology.
- Recorded a phased M8 local HTTP proxy plan, control-plane/data-plane boundary,
  SSRF protections, acceptance gates, and explicit local-only limitations.
- No M8 runtime, API, database migration, dashboard page, or infrastructure
  service was implemented. M8.1 and M9 were not started.

## 2026-11-30 — M8.1 local proxy runtime (in progress)

- Added a standalone loopback-first HTTP proxy process with strict JSON
  configuration, explicit exact-host routes, streaming requests/responses,
  safe header filtering, bounded requests and upstream timeout handling.
- Added DNS address validation/pinning, local-only exact address exceptions,
  safe errors/logging, shutdown handling and deterministic loopback tests.
- Added a local config example, run/security guide and acceptance report.
- Focused proxy tests pass. M8.1 remains incomplete until the full required
  quality gate passes twice and remaining security coverage is addressed.
  No M8.2 or M9 work started.

## 2026-11-30 — M7.4 local DNSSEC recovery acceptance

- Closed the locally testable active-signing crash, snapshot-construction
  failure, and retry-state persistence failure scenarios with deterministic
  recovery evidence.
- Two full local quality-gate runs passed. Public DNSSEC and Docker image
  builds remain blocked; the historical intermittent signing failure's cause
  remains unknown.

## 2026-11-27 — M7 DNSSEC authoritative integration (local partial)

- Integrated cryptographically checked signed snapshots with authoritative
  DNSKEY, DO-aware RRSIG and NSEC responses; added fail-closed handling for
  expired or missing signatures.
- Added loopback UDP/TCP packet coverage and independent BIND `delv` validation
  for a local signed fixture.
- Workspace checks, Prisma validation/migration status and dependency audit
  passed. Docker image builds were blocked by unavailable Docker socket access.
- Automatic update-triggered signing, expanded independent failure cases,
  production rollover and public DNSSEC remain incomplete/blocked.

## 2026-11-27 — M1 public website (verified)

- Added an original NOVAEDGE brand, responsive shared design system and
  interactive navigation.
- Implemented 64 honest public, product, solution and developer routes with
  page metadata, optional-origin canonicals, sitemap and robots.
- Added route/content tests, responsive and interaction checks, security
  headers, implementation records and known limitations.
- Product operations, account access, pricing, status monitoring and contact
  delivery remain planned/unavailable. M1 does not start M2.
