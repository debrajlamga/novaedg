# M23 Security Test Report

## Change under test

The organization queue overview no longer returns fleet-global worker
heartbeats. It returns organization-scoped queue counts only. The customer
dashboard no longer requests or renders worker IDs, status, concurrency,
active-job counts or heartbeat timestamps.

## Focused regression

`npm run test:m17:database --workspace @novaedge/api` passed against the
identity-verified disposable Gate #1 PostgreSQL database:

- API integration tests: **1/1 passed**, zero failures or skips.
- The test inserted a distinctive global queue-worker heartbeat and verified
  that an authenticated organization member's overview response contained
  neither a `workers` property nor the heartbeat identifier.
- Existing cross-organization job/list/detail denials and Viewer mutation
  denial remained asserted.
- Raw output: ignored `.m16-local/current-m23/m17-tenant-isolation.log`.

## Full acceptance gates

The repository's actual local Gate #1 and Gate #2 are the root command
`npm run check`. Each complete gate used a separate guarded PostgreSQL
primary/shadow pair. Gate #2 ran immediately after Gate #1 with no source
changes between them.

| Check | Gate #1 | Gate #2 |
|---|---:|---:|
| API suite | 270/270 | 270/270 |
| Release-manifest suite | 4/4 | 4/4 |
| Web suite | 11/11 | 11/11 |
| Database-safety suite | 12/12 | 12/12 |
| Skips | 0 | 0 |
| Typecheck, lint, production builds | PASS | PASS |
| Migrations | 36 current | 36 current |
| Guarded primary/shadow schema diff | Clean | Clean |

The initial Gate #1 command was interrupted before the API test suite began;
its partial log is preserved and is not counted as a pass or failure. A clean
Gate #1 retry passed, followed immediately by Gate #2. The full logs and
interrupted attempt are retained under ignored `.m16-local/current-m23/`.

`npm audit --audit-level=low` reported **0 known vulnerabilities** at the
time of the local check. This result can change as advisories are published
and does not replace dependency provenance or container-image review.

## Database safety evidence

All four databases were newly created local PostgreSQL 17 clusters. Before
migration, schema diff and tests, guarded wrappers verified database name,
host, port and system identifier:

| Pair | Role | Database | System identifier |
|---|---|---|---|
| Gate #1 | Primary | `m23g1_20261207_b13d_primary_test` | `7716737927153197089` |
| Gate #1 | Shadow | `m23g1_20261207_b13d_shadow_test` | `7716737926312652834` |
| Gate #2 | Primary | `m23g2_20261207_b13d_primary_test` | `7716737928226885665` |
| Gate #2 | Shadow | `m23g2_20261207_b13d_shadow_test` | `7716737925543219234` |

The integration test verified the target before its fixture write and before
cleanup. The guarded database runner verified identity before the full suite.
`novaedge_m2_dev` was not contacted or modified.

## What this report does not verify

- No full M0–M22 formal verification or independent source audit.
- No production deployment, VPS, public endpoint, firewall, DNS, TLS or
  provider verification.
- No external penetration test, Internet fuzzing, red-team exercise or
  customer-data isolation test against a live system.
- No customer/staff MFA, HSM/KMS, signed build provenance, image digest
  enforcement, SIEM/on-call delivery or production key-access audit.
- No L3/L4 DDoS capability or off-site backup protection.
- No customer-scale or 50–70 million capacity result.

M23 is **PARTIAL**, not complete. Production security acceptance and
independent penetration testing remain separate requirements. M14 remains
**UNKNOWN / INSUFFICIENT EVIDENCE**.
