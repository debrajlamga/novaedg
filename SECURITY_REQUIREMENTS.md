# Security Requirements and Threat Model

## Threat model
Protect customer accounts, domain control, provider credentials, origin systems, platform infrastructure, billing, telemetry and privileged administration from unauthorized access, misuse and accidental exposure.

## Required controls
- Password hashing using established library and modern parameters.
- Secure session cookies (HttpOnly, Secure in production, SameSite policy), session rotation and revocation.
- MFA for platform admins; encourage/require MFA for organization admins.
- Email verification and reset tokens: random, single-use, short expiry, hashed storage.
- Login, verification, password reset, API and sensitive action rate limits.
- Server-side RBAC and organization membership validation.
- Tenant isolation tests for every resource category.
- CSRF protection appropriate to auth model; CORS allowlist.
- Input schemas, output encoding, safe error responses.
- Parameterized database queries; no unsafe SQL without review.
- Secret management, encrypted provider credentials, key rotation plan.
- Audit log for auth, domain, DNS, proxy, security, billing and admin changes.
- Dependency and container scanning in CI.
- Security headers and CSP reviewed for actual app needs.
- Backups encrypted, access controlled, restore-tested.
- Data minimization, retention and deletion policy.
- Admin access restricted, MFA and least privilege.
- Incident response and vulnerability reporting process.

## DNS / proxy-specific controls
- Origin host validation and resolution on each connection.
- Reject internal/private/loopback/link-local/multicast/reserved addresses and cloud metadata endpoints by default, for both IPv4 and IPv6.
- Prevent DNS rebinding and unsafe redirects.
- Protect config-generation from injection; never execute customer-provided shell.
- Validate proxy config before applying.
- Reload atomically or with safe rollback.
- Protect proxy admin endpoints from public access.
- Limits for request size, timeouts, concurrency and connection count.
- Avoid claiming DDoS capacity without real capacity, upstream mitigation and testing.

## Security test cases
- User from organization A cannot access organization B's website, DNS, logs, billing, API keys or exports.
- Non-admin cannot invoke admin routes.
- Expired/revoked session and API key are rejected.
- CSRF/cross-origin behavior is tested.
- DNS record invalid inputs and conflicts are rejected.
- Origin resolver rejects forbidden IPs and re-checks after resolution.
- Redirects cannot escape approved origin policy.
- Provider secret never appears in response, log, error or audit payload.
- Webhooks reject invalid signatures and duplicate events safely.
- Rate-limit behavior is verified.
- Admin privileged action is audited.
