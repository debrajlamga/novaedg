# M23 Security Threat Model

## Assets

- Customer accounts, active sessions, refresh-token families and API keys.
- Organization-owned configuration, jobs, support records and attachments.
- Queue worker identities, credentials, heartbeats and job leases.
- Origin addresses, proxy configuration, TLS certificates and private keys.
- Email credentials, DKIM material, database credentials and backup keys.
- Security events, audit records, metrics and recovery artifacts.

## Actors and trust boundaries

| Actor/boundary | Trust level | Relevant controls |
|---|---|---|
| Unauthenticated Internet client | Untrusted | Explicit authentication, input schemas, rate limits, bounded request/body sizes, WAF/firewall and proxy checks. |
| Authenticated customer | Authenticated but not trusted across tenants | Persisted organization membership, role authorization and organization-scoped database queries. |
| API-key client | Limited service principal | Organization-bound API key, scopes, expiry/revocation; session-only routes reject API-key principals. |
| Queue worker process | Separate service identity | High-entropy independent token, hashed credentials, expiry, rotation/revocation, fenced leases and fail-closed authentication. |
| Support staff/operator | Privileged, still explicitly authorized | Support role checks, audit events and guarded operator-only metrics/backup controls. Staff MFA is not yet available. |
| Database/storage/secret provider | Infrastructure trust boundary | Explicit guarded database targets for tests, least-privilege roles and separately supplied encryption identities; production provider configuration is unverified. |
| CI/build/dependency registry | Supply-chain trust boundary | Lockfile-based install and read-only GitHub token permissions exist; immutable action pinning, signed provenance and image verification are not established. |

## Threat scenarios and controls

| Threat | Existing defense | M23 assessment / residual risk |
|---|---|---|
| Cross-tenant object access | Tenant ID in database predicates, persisted membership/RBAC checks, 404 for inaccessible organization resources | Existing tests remain; the M23 finding showed global worker metadata bypassed tenant ownership because the model was fleet-wide. The endpoint now omits it. Route-by-route audit remains incomplete. |
| Session theft/replay | Active refresh family, refresh rotation, revocation and reuse detection | Implemented locally; production cookie/TLS configuration, account MFA and device/session management need external/feature verification. |
| API-key misuse | Organization-bound keys, scopes, expiry and revocation | Implemented locally; automated key leak detection, customer key custody and production rotation procedures are not independently verified. |
| Compromised worker credential | Separate identity, hashed token storage, expiry, credential rotation/revocation, audited lifecycle and leases | Locally tested; production secret store, blast-radius segmentation and operator revocation drills remain unverified. |
| SSRF/DNS rebinding | Proxy origin address validation and connection-time resolution/pinning | Local tests exist; independent adversarial network testing and production egress restrictions remain required. |
| Request smuggling/framing confusion | Explicit proxy request framing validation and bounded body handling | Locally tested; deployed reverse-proxy/parser chain has not undergone external fuzzing. |
| Cache poisoning or tenant data mix-up | Conservative cache eligibility, normalized keys, private/authenticated bypass and tenant-scoped policy state | Existing local proxy/cache tests; no production CDN deployment or third-party cache verification. |
| Global worker activity disclosure | Previously global heartbeat query in a tenant overview | Fixed: customer endpoint and UI no longer expose global workers. Worker operations belong on protected operator metrics. |
| Secret/backup theft | Separate age identity, encrypted artifacts, protected metrics, secret-file guidance | Local M22 only. HSM/KMS, remote S3, object lock, off-site restore and production secret audit are not verified. |
| Application-layer attack bypass | Existing WAF/firewall/rate-limit/bot pipeline and redacted events | Local controls only. L3/L4 DDoS mitigation, upstream scrubbing and production activation are not evidenced. |
| Dependency/build compromise | Lockfile and npm audit; CI `contents: read` permission | Audit returned zero known npm vulnerabilities at review time. GitHub Actions are tag-pinned, and SBOM/provenance/signature enforcement is absent. |
| Monitoring failure or alert fatigue | M21 bounded labels, protected metrics and Prometheus rules | Local only; alert receiver/on-call route, centralized logs, immutable audit archive and monitoring failover are absent. |

## Assumptions and non-goals

- The application process, PostgreSQL, scanner, secret files and operator
  environment are not assumed to be safe merely because they run in Compose.
- A local pass does not demonstrate public reachability, production isolation,
  incident response readiness or customer-scale capacity.
- No SMS/phone OTP, HSM/KMS provider, L3/L4 DDoS service, production VPS,
  external identity provider or remote backup service was introduced or
  claimed.
- The long-term 50–70 million customer target is not measured capacity.
- M14 remains **UNKNOWN / INSUFFICIENT EVIDENCE**; this task did not inspect or
  modify `novaedge_m2_dev`.
