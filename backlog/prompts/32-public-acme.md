# Prompt 32 — Public ACME issuance (Let's Encrypt staging → production) 🔒 BLOCKED (needs public domain)

## Context

M9: lifecycle APIs, encrypted key storage/rotation, challenge handling and
proxy activation are locally accepted (M9B); "M9A external verification
blocked — no real ACME staging issuance or public TLS activation claimed."
Code: `apps/api/src/tls-crypto.ts`, `apps/api/src/acme-client.ts`,
`apps/api/src/tls-certificate-worker.ts`.

## Owner provides

- Public domain with DNS control (for dns-01) or reachable HTTP host (http-01).
- ACME account email; staging-first agreement.

## Task

1. Staging: point `ACME_STAGING_DIRECTORY_URL` at Let's Encrypt staging;
   issue for a test hostname via the real worker; verify chain with
   `openssl s_client` + browser; test renewal + key rotation (existing CLI).
2. Failure drills: wrong challenge → order fails, old cert keeps serving;
   revoked cert → replacement issued; clock skew tolerance noted.
3. Production: switch directory URL, issue real cert, deploy to proxy
   (Caddy/proxy runtime), verify TLS 1.2+ only, OCSP stapling if supported,
   expiry alert via prompt-21 rules.
4. Evidence report (no private keys anywhere in evidence); update M9 status
   + WORKLOG. Record rate-limit awareness (LE limits) in runbook.

## Acceptance criteria

- Real publicly-trusted cert issued, served, and renewed once via automation.
- Failure drills prove fail-closed behavior (old cert survives bad orders).
- Runbook updated with staging→production steps.

## Out of scope

- Wildcard/multi-host policy decisions (owner input if needed).
- Custom cert upload productization beyond existing APIs.
