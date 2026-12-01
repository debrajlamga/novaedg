# Security Review Log

## 2026-11-27 — M0 foundation (initial review)

- Runtime configuration is validated at startup; invalid environment names,
  blank hosts and out-of-range/non-integer ports fail explicitly.
- The API binds to loopback by default. Compose publishes only on host loopback.
- `.env` files are ignored, with only `.env.example` allowed in version
  control; Docker build context excludes environment files and Git metadata.
- JSON logs contain startup/shutdown metadata and errors only. No request
  bodies, credentials or customer data are logged.
- Health endpoints expose only fixed process status. Unknown routes return a
  generic 404 response.
- Container runs as the non-root `node` user.
- No authentication, tenant-owned data, provider secrets, database or
  externally reachable production endpoint exists yet.
- **Verification:** `npm ci`, lint, typecheck, five automated tests, build and
  Compose config validation pass; npm reported zero dependency audit findings.
- **Verification pending:** Docker runtime smoke test and review after a Git
  repository/CI run is available. The Docker daemon socket denied access.

This is a scoped initial review, not a security certification.
