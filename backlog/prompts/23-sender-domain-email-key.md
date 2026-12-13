# Prompt 23 — OD-7: Verified sender domain + email encryption key provisioning 🔒 BLOCKED (owner provisioning)

## Context

Continuous-development assessment class C: "Verified sender domain +
encryption key for transactional email — notifications honestly UNAVAILABLE
until configured." Code paths exist (`email-routes.ts`, `email-outbox.ts`,
DKIM in `email-dkim.ts`, keyring config `EMAIL_ENCRYPTION_KEYRING_JSON` /
`EMAIL_ACTIVE_KEY_VERSION`); without provisioning, alert/customer email
records UNAVAILABLE. This prompt is the provisioning + verification runbook
execution, mostly operations rather than code.

## Owner provides

- A real domain (or subdomain) for transactional mail + DNS control.
- Secret delivery channel for the email encryption keyring (never commit).

## Task

1. Generate email encryption keyring (follow `tls-crypto.ts` provider format;
   store via secret file env `EMAIL_ENCRYPTION_KEYRING_JSON_FILE` pattern if
   supported — check `config.ts` `readSecretValue` usage for email keys).
2. Create sender domain via API; publish required DNS records (verification
   TXT, DKIM TXT, SPF, DMARC — exact records from `email-dns.ts` helpers).
3. Verify domain through the real flow; send test mail to a controlled inbox;
   confirm DKIM-Signature validates and DMARC passes (use a public mail
   tester, record headers as evidence — redact addresses in committed docs).
4. Trigger an alert notification end-to-end (test rule breach) → email
   QUEUED → delivered; record `AlertNotification` + `EmailMessage` states.
5. Update `docs/M18_NATIVE_EMAIL.md` runbook with the proven steps; WORKLOG
   entry (no secrets, no personal addresses).

## Acceptance criteria

- Test mail delivered with valid DKIM/SPF/DMARC from the verified domain.
- Alert email delivered end-to-end; UNAVAILABLE path still honest when
  config removed (spot-check in test env).
- Runbook updated so the next operator can repeat provisioning.

## Out of scope

- Marketing/bulk mail. Inbound mail routing (expansion NE-0055).
- Code changes unless provisioning exposes a bug (then fix + test + log).
