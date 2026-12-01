# Changelog

Changes are recorded by milestone. This changelog does not imply a production
release or availability of product infrastructure.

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
