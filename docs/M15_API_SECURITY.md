# M15 API Security

**Status: LOCAL PASS — both local acceptance gates pass; live/public activation remains externally blocked.**

## Runtime integration decision

The request order is:

`DDoS Protection -> Bot Management -> Rate Limiting -> WAF -> Advanced Firewall -> API Security -> Cache -> Origin`

The proxy evaluates API Security after all existing request controls and before cache lookup/origin forwarding, so cache hits cannot bypass schema checks. The firewall API pipeline metadata was updated to reflect this order. Body inspection reuses the bounded body captured by WAF when available; API Security only captures additional request bodies when needed and enforces a configured maximum.

## Implemented locally

- **Discovery:** completed proxy requests persist hostname, method, normalized route pattern, request/response content types, status counts, request/response counts, timestamps and whether an active imported schema matched. Discovery is traffic-derived, not synthetic. Results are tenant/application scoped, bounded to 5,000 endpoints per application with 90-day cleanup.
- **OpenAPI:** imports accept JSON or YAML OpenAPI 3.x, cap source size at 2 MB and operations at 1,000, validate local references, reject external references and unsafe regular-expression patterns, and retain version history. Rollback creates a new `PENDING` version.
- **Runtime validation:** operation matching covers GET, POST, PUT, PATCH, DELETE, HEAD and OPTIONS; path/query/header/cookie parameters; content type; required request bodies; and a bounded subset of JSON object, array, string, numeric, boolean, enum and basic constraint checks. Inspection is capped at 256 KiB. Monitor mode records violations without blocking; enforcement blocks invalid requests before cache/origin.
- **Abuse controls:** persisted PostgreSQL counters are keyed by policy, hostname, endpoint, category and HMAC-derived source identity. Endpoint, invalid-request and observed upstream 401/403 thresholds use configured windows. Excess violations return 429 with `Retry-After`; enforcement fails closed when required event storage is unavailable. Expensive prefixes are tagged as events and also remain subject to endpoint thresholds.
- **Policy and sync:** schema/policy mutations are audited and versioned. Activation stores desired configuration as `PENDING`; policy/schema status, runtime hash and generation are only advanced by synchronization-worker acknowledgement matching the desired application generation/hash. Stale and empty acknowledgements do not activate them.
- **Dashboard:** authenticated `/dashboard/api-security` reads discovery, schemas, policies, history and abuse events through the API. Owner/Admin/Developer write access matches organization role values; Viewer is read-only. Import, save, rollback and sync actions use API endpoints and surface API errors.

OpenAPI parsing is not full OpenAPI conformance or a complete JSON Schema implementation. External references, response-body validation, GraphQL controls, JWT verification, sensitive-data classification, CAPTCHA and universal attack detection are not implemented or claimed.

## Verification evidence

- Disposable PostgreSQL 17.12 test environment, run `m15_1796484093_7f8aa03d`: host `127.0.0.1`, port `55445`, database `novaedge_m15_1796484093_7f8aa03d_test`, system identifier `7715840432492437541`. Guarded deployment applied all 31 migrations; guarded status is current and guarded diff reports `No difference detected`.
- API/database suite: 226/226 passed, zero skipped. It includes OpenAPI/runtime tests, API tenant/RBAC/version rollback checks, cross-tenant denials, stale/empty acknowledgement rejection, matching generation/hash activation and worker-restart persistence.
- Focused proxy/API-security suite: 138/138 passed, zero skipped. Database-safety regressions: 12/12. Web tests: 11/11. API and Web typecheck/lint passed; API and Web production builds, Prisma validation and Compose configuration validation passed.
- Authenticated browser verified signup, organization/application creation through real APIs, API-security inventory and empty states, owner edit controls, rejection of an unverified hostname, and responsive widths 360, 390, 768, 1024, 1440 and 1920 px without horizontal overflow. No API traffic was fabricated.

### M15.2 final local acceptance — 2026-12-06

- Focused review found two MEDIUM issues: header/cookie parameter constraints were incomplete, and chunked bodies on matched operations without a declared body schema could bypass the API request-size limit. The shared parameter validator now applies supported enums, numeric bounds, and string constraints consistently; ENFORCE mode now bounds chunked bodies on every matched operation. Regression tests cover both cases.
- `npm audit` against the existing lockfile reported **0 vulnerabilities**; no dependencies or lockfile entries were changed for this recheck.
- Re-ran the complete workspace gate twice with no source changes between Gate #1 and Gate #2:
  - Gate #1: API **228/228**, Web **11/11**, database-safety **12/12**, all with no failures or skips.
  - Gate #2: API **228/228**, Web **11/11**, database-safety **12/12**, all with no failures or skips.
- Each gate passed API/Web typecheck and lint, API/Web production build, migration status, guarded schema diff and `npm audit` (**0 vulnerabilities**).
- Each gate passed the focused proxy/API-security suite (**140/140**, no failures or skips), Prisma validation and `docker compose config --quiet`.
- Fresh disposable exact-port PostgreSQL run `m152_gate1_710cadc3`: primary host `127.0.0.1`, port `55446`, database `novaedge_m152_gate1_710cadc3_test`, system identifier `7716014606423760930`; shadow host `127.0.0.1`, port `55447`, database `novaedge_m152_gate1_710cadc3_shadow_test`, system identifier `7716014609013235747`. Guarded deploy applied all 31 migrations; status was current and guarded diff reported `No difference detected`.
- Prior authenticated browser evidence is reused because the Web source and API Security dashboard implementation were unchanged at gate time. It covered real API-backed empty/real-record states, owner controls, unverified-host rejection and six viewport widths.
- Source review confirms failed/error acknowledgements cannot activate state; integration tests cover PENDING state, stale/empty acknowledgement rejection, exact generation/hash activation and persisted state across worker restart. These results are not a deployed runtime acknowledgement. No eligible verified hostname or deployed runtime is available to establish live activation.
- Public activation remains outside the local gates: the required eligible verified hostname/deployed runtime is unavailable, so live activation cannot be verified. No public activation or external verification is claimed.

## Incomplete verification and safety boundaries

- The browser's disposable application had no genuinely verified eligible hostname, so schema/policy activation could not be exercised against an eligible deployment and no live runtime acknowledgement or public activation is claimed. Worker acknowledgement state transitions are covered by isolated integration tests; these do not constitute a deployed customer runtime.
- The six-width browser check covered the authenticated empty/real-record dashboard state and safe validation error, not a fully provisioned production-like traffic workflow.
- Public live activation is outside M15.2 local acceptance. Gate #1 and Gate #2 passed locally; they do not certify a public runtime.
- Database work used only the guarded wrappers and the uniquely named disposable target above. `novaedge_m2_dev` was not contacted or modified. Keep the historical M14 incident classification `UNKNOWN / INSUFFICIENT EVIDENCE`. M16 was not started.
