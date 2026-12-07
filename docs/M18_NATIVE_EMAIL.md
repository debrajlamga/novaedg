# M18 Native Email Infrastructure

**Status: PASS — local implementation and controlled M18.1 acceptance are
complete; public deliverability is not verified.**

## Architecture

- SMTP submission is an opt-in, separate service. It requires STARTTLS and
  authenticated tenant credentials, rejects unauthenticated relay, validates
  sender-domain ownership, limits message size/recipients/connections, parses
  MIME with `mailparser`, and queues one encrypted message per recipient.
- Submission acceptance means the message was persisted in the PostgreSQL
  queue. It is not a delivery claim.
- Direct-MX delivery uses DNS MX preference ordering, checks and pins public
  destination addresses, requires STARTTLS, validates certificate trust and
  MX hostname, signs with the selected DKIM key, and records SMTP attempts.
- Remote SMTP acceptance is separate from inbox delivery. Persisted states
  include `QUEUED`, `PROCESSING`, `ACCEPTED_BY_REMOTE_MX`,
  `DELIVERED_UNKNOWN`, `DEFERRED`, `BOUNCED` and `FAILED`. Remote acceptance
  cannot prove inbox placement. A network/database failure after remote
  acceptance can still create an at-least-once duplicate risk.
- Message bodies and DKIM private keys are encrypted with versioned
  AES-256-GCM keyrings. Credentials and one-time account tokens are protected
  before persistence. Templates are versioned, responsive, HTML-escaped and
  reject unsafe action URLs.
- Authentication workflows use email only: account verification, single-use
  email OTP, password reset and email-change verification. Security and welcome
  notifications are queued. No phone number, SMS or mobile OTP is required.
- Tenant APIs and the email dashboard use persisted queue, attempt, sender
  domain and DNS-diagnostic records with organization authorization.

## Domain authentication boundaries

- SPF checks validate observed record syntax and report DNS observations; this
  is not a complete SPF policy evaluator.
- DKIM supports key generation, encrypted storage, signing and staged rotation.
  A pending key is not selected for signing until DNS diagnostics confirm it.
- DMARC record validation and alignment diagnostics are implemented. They do
  not constitute an independent public-DNS certification or aggregate-report
  processing service.
- SPF/DKIM/DMARC are not described as active unless actual DNS observations
  support that state. No public sender domain is currently verified here.

## Local verification

- Focused protocol, parsing, configuration, encryption, address, template and
  DNS tests are run against local fixtures. The direct-MX test uses a temporary
  loopback SMTP server and a test certificate; it checks untrusted-certificate
  rejection, trusted STARTTLS, DKIM-signature emission and local message
  acceptance. It does not connect to a public MX.
- Guarded database integration uses only an explicitly identified disposable
  PostgreSQL database. The test exercises authenticated STARTTLS submission,
  relay denial, queue idempotency, tenant isolation, quota rejection, eligible
  retry, domain-key API redaction and verification/OTP/reset/email-change
  single-use flows.
- Local test logs and M18 registry data are stored under the Git-ignored
  `.m16-local/m18/` directory, which is excluded from Docker build contexts.
- Focused SMTP and parsing tests passed 17/17; the guarded email/PostgreSQL
  integration passed 1/1. Both complete workspace gates passed consecutively
  with no source changes between them: each ran API 246/246, Web 11/11 and
  database-safety 12/12, with zero skips, and typecheck, lint and production
  builds passed.
- Each gate used a separate identity-verified disposable PostgreSQL 17
  primary/shadow pair. All 34 migrations were current and each guarded schema
  diff reported no difference. Exact identities and raw gate logs are recorded
  in `.m16-local/current-m18.json` and `.m16-local/m18/`.
- The email dashboard production build and API-backed database workflows pass;
  a separate interactive responsive-browser workflow was not performed.
- The controlled loopback MX fixture accepted 10 messages at 8.19 messages/s
  in Gate #1 and 8.52 messages/s in Gate #2. This sequential fixture is not a
  public-delivery or production-throughput measurement.

## M18.1 browser acceptance

- On the local application with the outbound worker disabled and persisted
  disposable PostgreSQL state, browser/API workflows passed for registration,
  email verification, OTP sign-in, password reset, email-change verification,
  changed-address sign-in and security notifications. Reused and expired
  verification/reset/email-change tokens were rejected. A separate account
  without organization membership received no tenant email data.
- The persisted sender-domain workflow produced live API-backed DNS
  diagnostics: ownership stayed PENDING and SPF, DKIM and DMARC were MISSING.
  No tenant message existed, so message details, delivery attempts and
  statistics were not fabricated or browser-exercised.
- Dashboard and account settings were checked at 360, 390, 768, 1024, 1440 and
  1920 CSS pixels. No document-level horizontal overflow was observed; the
  sender table uses a horizontal scroll container on narrow widths. All 26
  settings controls had accessible names and keyboard focus had a visible
  2.4px outline. No dialog exists in the tested flows.
- Expired-token integration regressions passed. A clean post-fix complete
  workspace Gate #1 passed, then Gate #2 passed immediately afterward with no
  source changes: each had API 248/248,
  Web 11/11 and database-safety 12/12, zero skips, with typecheck, lint and
  production builds passing. Each guarded gate primary/shadow pair had 34
  migrations current and a clean schema diff. The earlier preliminary failed
  Gate #1 log was preserved; Gate #2 was not run after that failure.
- Browser, gate and migration evidence is in the Git-ignored
  `.m16-local/m181-7d4c2b1a/` directory. The full current registry is
  `.m16-local/current-m18.json`. The historical failed attempt is retained as
  `gate1.log`; post-fix Gate #1 used `m181_smtpclean_d_primary_test` at
  `127.0.0.1:55480` and post-fix Gate #2 used
  `m181_smtpclean_c_primary_test` at `127.0.0.1:55478`. Their successful logs
  are `smtp-auth-fix-gate1-progress-final.log` and
  `smtp-auth-fix-gate2-final.log`.
- The focused security review found one LOW-severity resource-retention issue:
  the separate SMTP process wrote hashed AUTH rate-limit buckets but did not
  run their expiry cleanup. It now removes expired buckets at startup and
  every 15 minutes; cleanup failures are logged without credential or message
  data. A guarded PostgreSQL regression seeds an expired bucket and verifies
  its deletion. SMTP AUTH remains TLS-only, rejects relay without an
  authenticated verified sender, and checks active credential, creator role
  and domain ownership.

The bounded SPF evaluator is intentionally not full RFC 7208 support: only
selected mechanisms are evaluated under recursion and DNS-lookup bounds;
unsupported macros and `ptr` fail closed. DMARC record/policy and alignment
diagnostics exist, but aggregate XML report ingestion, validation, tenant
storage, retention and reporting are deferred. Neither capability is claimed
as complete.

## External limitations

No public email was sent. No purchased production sender domain, public DNS
activation, reverse DNS, dedicated mail-server IP, IP reputation, feedback
loop, external bounce/DSN reception, inbox placement or independent
deliverability evidence is available. SMTP acceptance by a test server is not
proof of public delivery. Do not claim production email deliverability until
those external conditions are independently verified.

`novaedge_m2_dev` is prohibited and was not used for M18 verification. M14
historical database incident classification remains **UNKNOWN / INSUFFICIENT
EVIDENCE**. M16 and M19 were not started as part of this milestone.
