# Prompt 20 — OD-4: S3-compatible endpoint policy for cache/backup tiers (R-07) 🔒 BLOCKED (owner decision)

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

`NOVAEDGE_PHASE6_RISK_REGISTER.md` R-07 (High, OPEN): "`PROXY_CACHE_S3_ENDPOINT`,
`BACKUP_S3_ENDPOINT` can be pointed at third-party storage, conflicting with
the Phase 5 ownership rule... Until decided, treat shared-tier enablement as
BLOCKED for production." Customer buckets use the native store and are
unaffected; cache/backup tiers are the exposure.

## Decision needed from owner (pick one, record it)

A. **NOVAEDGE-operated only**: allowlist of approved endpoint hostnames
   (env-configured), startup validation rejects others.
B. **Operator-configured allowed**: any endpoint, but startup warns + audit
   event + docs state data leaves NOVAEDGE boundary.
C. **Disable shared S3 tiers** until native equivalents exist.

## Task (after decision)

1. Implement chosen policy in config validation (`apps/api/src/config.ts`)
   for `PROXY_CACHE_S3_*` / `BACKUP_S3_*` (find exact env names in
   `distributed-proxy-cache-store.ts` / backup scripts first).
2. Tests: disallowed endpoint rejected at startup (options A/C); allowed
   endpoint boots; policy bypass attempts (redirects, URL credentials,
   trailing-dot hostnames) rejected.
3. Docs: `.env.example` comments + `docs/infrastructure.md`
   updated; R-07 status updated with decision reference.
4. `../worklog.md` entry with decision + evidence.

## Acceptance criteria

- Production startup enforces the recorded policy; tests prove it.
- No behavior change for native-store customer buckets.

## Out of scope

- Migrating existing S3 data. New S3 features.
