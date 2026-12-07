# M16 Load, Stress and Soak Testing

**Status: LOCAL TEST HARNESS AND LOOPBACK PERFORMANCE ACCEPTANCE; external/public capacity remains untested.**

## Scope

M16 uses only loopback targets and disposable local databases. It does not contact public websites, third-party infrastructure or `novaedge_m2_dev`.

The native harness is in [performance-harness.ts](../apps/api/scripts/performance-harness.ts). It is configurable by environment variables and enforces request, concurrency and duration ceilings.

## Workloads

- Load: 10-second proxy load and separate disposable-API/auth load.
- Stress: staged 1/4/8/16/32 concurrency over 15 seconds.
- Soak: 20-second sustained proxy traffic at concurrency 8.

The proxy workload verifies real:

- Cache MISS
- Cache HIT
- Cache EXPIRED
- Cache BYPASS
- URL purge
- Origin forwarding
- Configured concurrency graceful degradation

The API authentication workload creates a real disposable user and exercises `/api/v1/auth/login`. Existing login rate limiting may intentionally produce 429 responses.

## Final measured evidence — code 0f90beb

- Load: the proxy-only 10-second run measured 4,990 successful requests at 497.34 RPS, p50 48.05 ms, p95 159.93 ms and p99 363.45 ms. Cache MISS/HIT/EXPIRED/BYPASS and URL purge were verified.
- Stress: staged 1/4/8/16/32 concurrency at 3 seconds per stage. All 200-stage results returned no HTTP or transport errors.
- Soak: 20 seconds at concurrency 8 produced 23,486 requests; 9 HTTP 503 concurrency-limit responses remained bounded and recoverable.
- Authentication: 10 successful login responses and 1,805 login 429 responses in 1,815 measured API requests; no transport failures.
- Database: 12.793 MiB disposable database, one connection, zero waiting sessions and two locks measured after the API run.
- PostgreSQL runtime container: 0.50% CPU and 31.39 MiB memory snapshot.

## Gates

Gate #1 and consecutive Gate #2 passed with no source changes:

- API 228/228
- Web 11/11
- Database safety 12/12
- Proxy/API-security 140/140
- M16 harness unit tests 2/2
- npm audit 0 vulnerabilities
- Typecheck, lint, builds, Prisma, Compose and migration diff passed

## Security Pipeline

Performance traffic does not modify or disable proxy security controls. Existing M15.2 proxy/API-security regressions and M10-M15 security suites remain the regression evidence. M16 does not claim external WAF, DDoS, Bot, Rate Limiting, Firewall or API Security provider certification.

## Limits

These results measure one local Node/proxy runtime and one disposable PostgreSQL process. They do not establish distributed CDN, multi-node, multi-region or 50-70 million customer capacity.
