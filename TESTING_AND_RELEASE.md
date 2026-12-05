# Testing, Release and Operations

## Test layers
- Unit tests: validators, domain services, permissions, provider adapter logic.
- Integration: API + DB, queue + worker, provider sandbox/test adapter.
- E2E: auth, onboarding, domain verification, DNS operations, dashboard flows.
- Security: tenant isolation, RBAC, rate limits, SSRF/DNS rebinding, webhook signatures, secret leakage.
- UI: responsive smoke tests, accessibility checks, errors/empty/loading.
- Performance: API latency baseline, worker throughput, proxy/origin behavior, load tests on controlled staging.
- Reliability: retries, duplicate job/webhook, provider failure, DB/Redis unavailable, backup restore.

## Quality gate
Before milestone completion:
1. Format and lint
2. Typecheck
3. Unit tests
4. Integration tests
5. E2E tests applicable
6. Build
7. Security scan applicable
8. Review diff and ensure no secret
9. Update docs/status
10. Report exact commands and outputs/status

## Environments
- Local development
- CI
- Staging with test domain and sandbox provider/payment
- Production with separate secrets, domain, DB and provider credentials

### Destructive API integration database

`apps/api/src/server.test.ts` clears application tables before and after its
suite. Never run it against the normal development or production database.
Run it only through the guarded API test scripts. The preflight requires a
unique local disposable database name ending in `_test`, matching explicit
URL/name/host/port/system-identifier metadata, `TEST_DATABASE_ENVIRONMENT=test`,
`TEST_DATABASE_DISPOSABLE=true` and a unique `TEST_DATABASE_RUN_ID`. Any
nonmatching `DATABASE_URL` is rejected; the validated target is pinned into
the test child environment so `.env` cannot replace it. Test workers repeat
identity checks before writes, and cleanup verifies identity before deleting
or truncating fixtures. `NODE_ENV=test` alone is not isolation.

## Release
- Create tagged release/commit
- Backup before risky migrations
- Apply backward-compatible migration strategy
- Deploy
- Health check and smoke test
- Observe metrics/logs
- Rollback application if necessary
- Database rollback is not assumed safe; migration recovery plan required.

## Operations
Document:
- service start/stop/restart
- health check
- log access
- secrets rotation
- backup and restore
- incident response
- queue failure recovery
- DNS/proxy rollback
- certificate renewal troubleshooting
- provider outage behavior
- maintenance mode
- support and security reporting

## Launch checklist
- [ ] Production secrets configured and reviewed
- [ ] Domain and DNS control verified
- [ ] TLS verified
- [ ] Admin MFA and access restrictions
- [ ] Backups and restore test
- [ ] Monitoring and alerts
- [ ] Security review
- [ ] Tenant isolation test
- [ ] Billing sandbox verified before live
- [ ] Provider webhook verified
- [ ] Terms/privacy/retention review
- [ ] Incident and rollback procedures
- [ ] No fake analytics or unsupported security claims
- [ ] Load and capacity reviewed
