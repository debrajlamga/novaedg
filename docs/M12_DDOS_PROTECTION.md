# M12 — DDoS Protection

## Status

**INCOMPLETE — M12.1 HTTP detection and local verification are complete, but a
hostname-eligible DDoS policy activation was not demonstrated in the browser,
and network-layer and representative-traffic verification require external
infrastructure.**

M12 adds bounded HTTP request-anomaly detection and temporary mitigation to
the existing proxy. It does not provide packet-level L3/L4 filtering, upstream
traffic scrubbing, global enforcement, arbitrary-volume protection or public
production service.

## Implemented

- Organization/application/hostname-scoped PostgreSQL policies, request
  buckets, detection events and expiring source mitigations.
- Fixed 10-second traffic buckets, configurable 10–60 second detection windows,
  and a bounded baseline from up to 12 prior windows. Minimum sample counts,
  bounded settings, clean baseline windows, and sensitivity-specific thresholds
  reduce false positives and baseline poisoning; the configured request
  threshold remains a floor.
- Detection of HTTP floods, request bursts and repeated requests to configured
  expensive endpoint prefixes. Origin overload and active mitigation are
  separately represented in persisted events.
- Detection of configured literal User-Agent and header-name patterns,
  sufficiently sampled method-distribution deviation, and source concentration
  that exceeds both a minimum sample count and baseline deviation. Source
  concentration uses a fixed 256-slot HMAC-keyed sketch, so collisions can
  overestimate a source; it is LOG-only except when emergency mode is explicitly
  enabled.
- Slow request-body detection after HTTP headers have been parsed. The
  configurable timeout is bounded to 1–120 seconds and follows runtime policy
  reloads. Incomplete headers use the listener's general header timeout and do
  not produce tenant-attributed slow-request events.
- Source identities are HMAC-derived from tenant, policy and the socket peer
  address; forwarded-IP headers are not trusted for identity. Raw source IPs,
  User-Agent values, header values, cookies, credentials, authorization/API-key
  headers, and request bodies are not persisted.
- Supported actions are LOG, THROTTLE and BLOCK. THROTTLE returns 429 with
  Retry-After; BLOCK returns 403. Emergency mode forces the supported BLOCK
  action. Source mitigations expire, manual expiry is audited, and active
  identities are capped per policy.
- Configurable per-origin in-flight request limits with safe overload
  responses and bounded origin-overload event aggregation. The counter is
  local to one proxy process, not a shared or cluster-wide limit.
- Runtime snapshot integration before M11 rate limiting, WAF inspection, cache
  lookup and origin forwarding. Enabled protection fails closed when storage
  or identity derivation is unavailable. Runtime policy status becomes ACTIVE
  only after a matching proxy acknowledgement; a persisted policy write alone
  is PENDING.
- Tenant-scoped authenticated APIs and an API-backed dashboard for policy
  settings, emergency mode, observed HTTP analytics, filtered/paginated event
  history, active mitigations and operator expiry.
- Cleanup is bounded to 5,000 rows per batch; traffic buckets are retained for
  two hours and detection events for 30 days. Mitigation records are capped at
  5,000 per policy.

### API routes

- `GET /api/v1/proxy-applications/:applicationId/ddos`
- `PUT /api/v1/proxy-applications/:applicationId/ddos/policies`
- `POST /api/v1/proxy-applications/:applicationId/ddos/activate`
- `GET /api/v1/proxy-applications/:applicationId/ddos/events`
- `DELETE /api/v1/proxy-applications/:applicationId/ddos/mitigations/:mitigationId`

All routes require authentication and organization membership; writes require
an elevated organization role and produce audit records. Event and policy
queries are tenant/application scoped.

## Network-layer boundary

`DdosNetworkProtectionProvider` defines a future contract for reading provider
telemetry and applying/removing expiring mitigations. There is no provider
adapter, host firewall integration or network-level telemetry source connected
to it; the interface alone provides no protection.

The current reverse proxy cannot observe packets, SYN traffic, UDP floods or
general connection-establishment patterns. Slow-body checks are not packet or
slow-header detection. No L3/L4 detection or mitigation, upstream filtering,
traffic scrubbing, network firewall enforcement or protection capacity is
implemented or claimed.

## Verification evidence

### Automated checks

Two consecutive acceptance gates passed without source changes between them:

| Check | Result per gate |
|---|---:|
| Full API tests (each gate) | 197/197; zero skipped |
| Web tests (each gate) | 10/10; zero skipped |
| Focused Proxy/WAF/rate-limit/DDoS suite | 114/114 |
| PostgreSQL-backed DDoS and rate-limit concurrency tests | Passed in the full API suites against the verified disposable test DB |
| Typecheck, lint, production builds (each gate) | PASS |
| Prisma validation and migration status (each gate) | PASS; 27 migrations current in both disposable databases |
| Local and production Compose validation | PASS |
| `npm audit --audit-level=low` (each gate) | 0 vulnerabilities |

Focused coverage includes slow bodies, configured User-Agent/header patterns,
method deviation, baseline-gated source concentration, ordinary-traffic
false-positive controls and recovery, DDoS-before-rate-limit/WAF/cache/origin
enforcement, origin concurrency rejection and retry safety, tenant-bound
runtime configuration, PostgreSQL worker concurrency, mitigation expiry,
event redaction, and emergency mode. API tests cover tenant isolation, RBAC,
runtime acknowledgement matching and restart recovery.

### Disposable database

M12.1 used only the fresh PostgreSQL 17.12 container created for this milestone,
bound to `127.0.0.1:32772`, with `novaedge_m121_app` and
`novaedge_m121_test` on the same disposable server (system identifier
`7715476102422159397`). Both URLs were checked for host, port and database name;
both databases reported all 27 migrations current and zero failed migration
rows. The data directory was tmpfs-backed. `novaedge_m2_dev` was not connected
to, migrated, reset or truncated. No database credentials are recorded here.

### Authenticated dashboard and runtime

The local dashboard used real authenticated APIs and persisted disposable
records. The authenticated owner created and edited a policy, enabled and
disabled emergency mode, and filtered actual persisted events. The viewer's
write was denied by the API with 403. Responsive checks at 360, 390, 768, 1024,
1440 and 1920 pixels found no horizontal overflow.

The temporary hostname remained unverified. Activation correctly returned “no
eligible enabled hostname”, and the policy remained PENDING. No DDoS policy
runtime acknowledgement or active-policy enforcement is claimed from this
browser workflow. Automated tests verify that activation requires an eligible
hostname and a matching tenant, generation and runtime-configuration hash;
stale or empty acknowledgements do not activate a policy. No synthetic traffic,
events or nonzero metrics were created.

## Remaining limitations

- No packet/connection-level L3/L4 detection or mitigation, provider adapter,
  upstream scrubbing, network firewall changes or capacity testing.
- Slow detection is limited to incomplete request bodies after headers are
  parsed; incomplete-header behavior is not tenant-attributed. User-Agent and
  header checks use configured literal patterns, not behavioral reputation.
- Baselines and thresholds have controlled local unit/integration coverage only;
  synthetic local traffic is not representative customer-traffic validation and
  does not establish production false-positive rates.
- Per-origin concurrency is process-local; there is no multi-process or
  multi-node global limit, Redis-backed enforcement, or global consistency
  guarantee.
- A DDoS policy could not be activated in the authenticated browser because no
  eligible verified hostname was available. Browser-level evidence of matching
  DDoS policy acknowledgement and mitigation through an activated policy
  remains outstanding.
- Dashboard zeroes were genuine empty persisted results. No synthetic traffic,
  metrics or events were generated.
- M9A external ACME verification remains pending and unchanged.

## Final verdict

**INCOMPLETE — Verification or implementation outstanding.** M12.1's bounded
HTTP detectors and both local acceptance gates pass. Browser activation of an
eligible DDoS policy and representative-traffic validation remain outstanding;
L3/L4 protection requires an upstream network provider and independent
verification.
