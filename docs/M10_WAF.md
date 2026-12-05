# M10 — Web Application Firewall

## Status

**PASS — Local WAF Acceptance.** Both consecutive quality gates passed locally;
public deployment and real-world attack-certification evidence are not claimed.
M9A remains externally blocked and M9 status is unchanged.

## Implemented

- Bounded literal-based request inspection for SQL injection, XSS, path
  traversal, command injection, LFI/RFI, malformed targets, suspicious methods
  and malicious headers.
- Deterministic rule priority and `BLOCK`, `ALLOW`, `LOG` actions. `CHALLENGE`
  is not implemented or represented as runtime protection; its API is explicitly
  unsupported.
- Managed organization rules and tenant-created custom literal rules.
- Per-application and optional per-hostname WAF policies, body inspection limits,
  sensitivity settings and safe configuration validation.
- Runtime policy fields in the existing proxy application snapshot, so cache
  hits and origin misses are inspected before origin forwarding.
- Redacted security events containing organization/application/hostname, rule,
  category, action, method, normalized path, hashed source IP and correlation ID.
  No passwords, cookies, authorization values, API keys or raw body contents are
  stored.
- Tenant/RBAC APIs for policy, managed rules, custom rules, activation, events,
  analytics and bounded retention cleanup.
- Audit records for policy, rule and retention changes.
- Authenticated API-backed WAF dashboard with policy activation status,
  managed/custom rules, events and analytics.

## Proxy behavior

The proxy validates framing and routing, then evaluates the effective WAF policy
before cache lookup or origin forwarding. Malicious requests receive `403` and
are counted as runtime decisions; no origin request is sent. Body inspection is
capped at 1024–262144 bytes. Requests above the configured cap fail with a
bounded `413` response. The existing body-limit, streaming, SSRF, TLS,
hostname and cache controls remain active.

Policy snapshots enter the existing signed configuration/manifest and runtime
acknowledgement path. A policy is marked ACTIVE only after the proxy
synchronization worker observes a matching runtime acknowledgement. Runtime
restart uses the persisted desired manifest and existing reconciliation.

## Detection limits

Rules use normalized, bounded literal matching rather than user-compiled
regular expressions. This avoids catastrophic regex backtracking but is not a
claim of signature completeness or independent WAF certification. Encodings,
headers and normalized paths are inspected only within fixed limits.

## Browser verification

An authenticated local browser session created a disposable organization and
proxy application, then loaded the real WAF dashboard. It showed managed rules,
disabled policy state, empty persisted events and zero analytics. The dashboard
was checked at 360, 390, 768, 1024, 1440 and 1920 pixels with no document
horizontal overflow.

## Database safety

Database tests use `novaedge_m10_verification` and
`novaedge_m10_verification_test` on isolated loopback PostgreSQL 16 port 55440.
Both identities are verified separately and both applied all 24 migrations.
`novaedge_m2_dev` is not contacted or modified.

## Remaining limitations

- Public WAF deployment and real Internet attack samples are unverified.
- CHALLENGE actions require a separate secure challenge/verification system.
- Custom rules are literal-only; users cannot supply arbitrary regular expressions.
- Managed rule coverage is intentionally bounded and no independent certification
  or third-party penetration verdict is claimed.

## Acceptance gates

Gate #1: PASS. Gate #2: PASS, run immediately after Gate #1 with no source-code
changes between them.

Each gate passed:

- Prisma validation and migration status for both isolated databases.
- Docker Compose configuration.
- Full API suite: 176/176.
- Web suite: 10/10.
- Focused proxy/WAF suite: 98/98.
- API/Web typecheck and lint.
- Production builds with all 79 Web routes generated.
- `npm audit --audit-level=low`: zero vulnerabilities.
- No skipped tests.
