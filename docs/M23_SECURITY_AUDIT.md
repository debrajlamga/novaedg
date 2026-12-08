# M23 Security Audit Report

## Scope and method

This was a defensive, read-only review of the existing M0–M22 security
architecture, auth and authorization helpers, API routes, queue worker
identity, Prisma models/migrations, reverse proxy, WAF/firewall/rate-limit
controls, M21 monitoring, M22 backup implementation, relevant tests,
deployment files, status/roadmap/feature registry and available local evidence.
No `.env` file or secret value was inspected. No production service, external
target or database was contacted. The full database acceptance gates used only
newly created, identity-verified disposable PostgreSQL databases.

The review is implementation-level, not a complete line-by-line formal
verification or penetration test. “Not found” means no additional finding was
confirmed in this review; it does not prove that no other vulnerability exists.

## Prioritized findings

| ID | Severity | Initial status | Finding | Impact |
|---|---|---|---|---|
| M23-01 | MEDIUM | Fixed and regression-tested locally | `GET /organizations/:organizationId/jobs/overview` authorized organization membership and scoped job counts, but also returned the global `QueueWorkerHeartbeat` table without a tenant filter. | Any organization member could observe worker identifiers, status, concurrency, active job counts and heartbeat times belonging to the shared worker fleet. |

### M23-01 evidence and disposition

- Initial code evidence: `apps/api/src/job-queue-routes.ts`, original
  lines 56–80.
- Root cause: worker heartbeat records are fleet-global and the model has no
  organization ownership field; adding a tenant filter would have been
  speculative and could misrepresent ownership.
- Fix: remove global worker data from the organization overview and remove its
  customer-facing dashboard display. Return only organization-scoped queue
  counts.
- Regression: the guarded integration test inserts a distinctive global
  heartbeat, requests the overview as a member, asserts that the response
  omits worker data and the heartbeat identifier, and retains existing
  cross-organization denials.
- Result: focused queue integration passed and both full local gates passed.
- External exposure: whether a public production deployment was reachable is
  **EXTERNAL VERIFICATION REQUIRED**; no production deployment was examined.

No additional confirmed Critical, High, Medium or Low vulnerabilities were
reported by the scoped read-only security review. This is not a statement that
all M0–M22 code is vulnerability-free.

## Control classification

| Area | Classification | Evidence or limitation |
|---|---|---|
| Customer session lifecycle | Implemented locally | Active refresh-family lookup, rotation/reuse revocation and email-only verification exist; full authentication flows are covered by existing tests. No production identity provider review. |
| Organization authorization | Implemented locally, route-by-route assurance incomplete | Membership checks and role guards are reused; queue jobs/counts remain organization-scoped. M23 removes unowned global worker data from this endpoint. |
| API keys | Implemented locally | Organization-bound keys have expiry, revocation and scopes; live deployment and key custody are unverified. |
| Worker authentication | Implemented locally | Independent credentials, hashed storage, expiry, rotation/revocation and fail-closed verification exist. Production secret delivery is unverified. |
| MFA | Missing/partial | Customer and support-staff MFA/recovery codes are unavailable. Email-only verification is retained; no phone/SMS OTP is introduced. |
| Reverse proxy and SSRF controls | Implemented locally; external verification required | Existing DNS/address checks, framing validation, TLS verification and bounded retry/cache controls have local tests. No public fuzzing or penetration test. |
| WAF/firewall/rate limiting/bot controls | Implemented locally; scope-limited | Application-layer enforcement, tenant policy and redacted events exist. No L3/L4 filtering or upstream DDoS/scrubbing evidence. |
| Secrets and encryption | Partial / operator-dependent | Application encryption and M22 age backup encryption exist locally. No configured HSM/KMS or independently verified production key lifecycle. |
| Backup/restore | Local acceptance; remote protection unverified | M22 encrypted backup, integrity, isolated base restore and PITR passed locally. S3/off-site storage and production restore were not tested. |
| Monitoring and audit | Local foundation | M21 provides protected metrics/alerts; no production alert delivery, central incident system or independent database audit pipeline verified. |
| Supply chain | Partial | `npm audit --audit-level=low` reported zero known vulnerabilities at review time. No SBOM/provenance/signature verification or immutable production image deployment was verified; CI uses version tags for GitHub Actions. |
| Production network/TLS | External verification required | No VPS, public DNS/TLS, firewall, deployment or provider configuration was changed or tested. |

## Database and incident safety

M23 test writes and migrations used only these freshly created disposable
PostgreSQL 17 clusters, each verified read-only by database name, host, port
and PostgreSQL system identifier before use:

- Gate #1: primary `m23g1_20261207_b13d_primary_test`, system identifier
  `7716737927153197089`; shadow `m23g1_20261207_b13d_shadow_test`,
  identifier `7716737926312652834`.
- Gate #2: primary `m23g2_20261207_b13d_primary_test`, system identifier
  `7716737928226885665`; shadow `m23g2_20261207_b13d_shadow_test`,
  identifier `7716737925543219234`.

Both pairs applied 36 migrations and had clean guarded schema diffs.
`novaedge_m2_dev` was not contacted or modified. The M14 historical incident
remains **UNKNOWN / INSUFFICIENT EVIDENCE**.

## Security decision

The confirmed M23 tenant telemetry finding is fixed locally. Broader M23
production security hardening is **PARTIAL**, not complete. Production
deployment, an independent penetration test, external provider checks,
MFA, immutable/signed supply-chain evidence and off-site restore verification
remain separate work and acceptance requirements.
