# M19 — Native Customer Support & Ticketing

## Verdict

**INCOMPLETE — locally implemented and verified; not production-ready.**

NOVAEDGE now has authenticated customer ticket workflows and a separately
protected internal support desk backed by PostgreSQL. Local acceptance passed,
including two complete workspace gates. Production operation remains blocked
by the limitations below; no external deployment, public email delivery, or
production support staffing was tested.

## Implementation

- Customer routes are organization-scoped under
  `/api/v1/organizations/{organizationId}/support/tickets`. They support ticket
  creation, customer-visible messages, ticket details, filtering, search and
  cursor pagination.
- Internal routes under `/api/v1/support/internal` require an active
  `SupportAgent` identity and role. They provide authorized ticket search,
  assignment/team operations, status and priority changes, replies, private
  notes, escalation, SLA policies and activity history.
- Tickets receive human-readable identifiers in the `NE-YYMMDD-XXXXXXXX`
  format. The persisted models cover tickets, messages, attachments,
  assignments, teams, SLA policies/events and audit events.
- Customer and internal dashboard pages use live API data. Ticket creation,
  replies and notifications use idempotency keys; notification email is
  queued through the existing M18 outbox only when its configured sender
  infrastructure is ready.
- SLA deadlines and warning/breach/escalation work are persisted and scheduled
  through the M17 queue. Defaults vary by priority; custom policy values are
  persisted. Ticket state is independent from email delivery state.

## Security and operational limits

- Customer reads and attachment downloads are restricted to organization
  members; internal routes require support staff authorization. Customer
  serializers omit private notes. Integration coverage confirms cross-tenant
  ticket/attachment requests return not-found and customers cannot use staff
  APIs.
- Attachments are limited to three files of at most 512,000 bytes each, with
  PDF/PNG/JPEG/plain-text type and signature checks, sanitized filenames,
  encryption at rest, and authorized downloads. **No malware scanner or
  content-disarm service is implemented.** These checks do not establish that
  an attachment is malware-free.
- SLA business-hours support is currently `24x7` only; working calendars,
  holidays and time zones are not implemented.
- Staff provisioning/bootstrap is not exposed as a dashboard workflow.
  Authorization requires an active `SupportAgent` record provisioned through
  a separately controlled process.
- The email integration verifies durable idempotent queueing, not delivery.
  This acceptance sent no public email and does not prove inbox delivery.
- No formal independent security certification or production deployment was
  performed.

## Verification

- Focused M19 unit tests: **3 passed, 0 failed**.
- Guarded PostgreSQL integration test: **1 passed, 0 failed**. It covers
  ticket ID/idempotency, tenant isolation, staff authorization, private-note
  separation, assignment, replies, attachment encryption/download controls,
  SLA scheduling, notification queueing and escalation.
- Authenticated browser acceptance used the real local API and disposable
  PostgreSQL database. The user created an account and organization, created a
  ticket, replied, opened the staff desk, added a private note, and verified
  that the note was absent from customer ticket details. Persisted state was
  read back from PostgreSQL; one ticket, three messages, one private note and
  one staff fixture were recorded before cleanup.
- Before the responsive fix, staff support overflowed at 360, 390 and 1440
  CSS px. Mobile assignment controls had a column flex-basis issue and a
  staff filter select retained an intrinsic minimum width. Both were fixed in
  `apps/web/src/app/globals.css`. Customer and staff support views then passed
  at **360, 390, 768, 1024, 1440 and 1920 px** with no document horizontal
  overflow. Keyboard focus was visible; all customer support form fields had
  accessible labels.
- Actual repository gates are defined by the root `npm run check` script.
  Gate #1 and immediate Gate #2 both passed with no source changes between
  them. Each reported API **252/252**, Web **11/11**, and database-safety
  **12/12**, with **zero skips**; typecheck, lint and API/Web production
  builds passed. Full logs are preserved under ignored
  `.m16-local/current-m19/`.
- The M19 migration is additive. Each gate primary had **35 migrations
  applied**, status up to date, and guarded primary/shadow schema diff
  reported `No difference detected`.

### Guarded disposable PostgreSQL identities

| Purpose | Run ID | Database | Host:port | System identifier |
|---|---|---|---|---|
| Browser acceptance primary | `m19browser_20261207` | `m19browser_20261207_primary_test` | `127.0.0.1:55492` | `7716382584751792163` |
| Browser acceptance shadow | `m19browser_20261207` | `m19browser_20261207_shadow_test` | `127.0.0.1:55493` | `7716382586009808931` |
| Gate #1 primary | `g1_20261207` | `m19_g1_20261207_primary_test` | `127.0.0.1:55494` | `7716383751881682978` |
| Gate #1 shadow | `g1_20261207` | `m19_g1_20261207_shadow_test` | `127.0.0.1:55495` | `7716383752655822882` |
| Gate #2 primary | `g2_20261207` | `m19_g2_20261207_primary_test` | `127.0.0.1:55496` | `7716383754212421666` |
| Gate #2 shadow | `g2_20261207` | `m19_g2_20261207_shadow_test` | `127.0.0.1:55497` | `7716383756005330977` |

The earlier focused integration run `m19_5fab1ac7` also verified its primary
and shadow identities (ports 55490/55491; system identifiers
`7716205702428041250`/`7716205703827611683`). Its integration test passed
1/1. This earlier pair was separate from the browser and gate databases.

## Release and safety

The raw registry and gate logs are in `.m16-local/`, which is excluded by both
`.gitignore` and `.dockerignore`. Production builds passed, and no test
credentials, fixture messages or evidence files were added to production
source; the build output scan found no M19 evidence files. All eight exact
M19 disposable PostgreSQL containers (the earlier focused pair, browser
primary/shadow and both gate primary/shadow pairs) and their eight anonymous
data volumes were removed after rechecking database name, host, port and
system identifier. No named volumes were created. Cleanup evidence is in
`.m16-local/current-m19/disposable-cleanup.log`. `novaedge_m2_dev` was not
contacted or modified. The historical M14 database incident remains
**UNKNOWN / INSUFFICIENT EVIDENCE**. M16 was not started; M20 was not started.

See ignored `.m16-local/current-m19.json` for the machine-readable current
evidence record.

## M19.1 — Support Security & Operational Completion (2026-12-07)

**Local acceptance: PASS. Production readiness: not established.** This
addendum supersedes only the M19 limitations it explicitly closes; the original
M19 history and evidence above are preserved.

### Malware scanning and quarantine

- Integrated the maintained ClamAV scanning engine as an isolated local
  service. Uploaded files remain unavailable until a scan result is persisted.
- Real ClamAV verification returned `CLEAN` / `OK` for a clean attachment and
  `INFECTED` / `Eicar-Test-Signature` for the EICAR test fixture. The clean file
  downloaded through the authenticated customer API; the infected file
  remained quarantined and unavailable.
- Unscanned, suspicious, infected, scanner-unavailable and timeout/error cases
  fail closed: normal download APIs do not expose those files. Scan status,
  timestamp, result and file metadata are persisted.
- Existing strict size/type/signature checks, sanitized filenames, safe
  storage paths and tenant-authorized downloads remain enforced. File
  extension or MIME checks are not treated as malware scanning.
- Scanner operation was verified locally only. No external scanner deployment
  or production isolation/capacity claim is made.

### Business-calendar SLA

- Support policies now persist working days, local opening/closing times,
  IANA timezone, holidays and exceptional closure dates, plus priority-specific
  first-response and resolution targets.
- Business-time calculations account for weekends, configured holidays,
  out-of-hours intervals and daylight-saving/timezone transitions. Warning,
  breach and escalation events are persisted and processed through the M17
  queue; duplicate processing is idempotent and recovery is covered.
- Policy edits do not rewrite existing ticket SLA snapshots or previously
  recorded events. Pause/reopen paths are tested; the system does not mark a
  ticket resolved or an SLA met without persisted evidence.
- Hardened the shared worker retry classifier for known transient PostgreSQL
  SQLSTATEs wrapped by Prisma `P2010` raw-query errors. Retries remain bounded;
  permanent database/application errors are not retried. The real stop/restore
  outage regression passed and verified recovery without false completion.

### Internal staff lifecycle

- An authorized administrator can issue, resend and revoke staff invitations
  through the protected internal workflow. Invitations use the existing M18
  email queue, cryptographically secure single-use expiring tokens, and an
  activation/password-setup flow.
- Active staff roles can be changed or revoked; deactivated staff lose staff
  access. Privileged invitation, activation, role and lifecycle changes are
  audited. Customer accounts cannot self-provision as support staff.
- Invitation replay, expiry, revocation and unauthorized access are covered by
  tests and local persisted workflow checks. No supported MFA system was
  available in this repository; staff MFA remains an explicit security gap.

### Browser, security and verification

- Real authenticated browser actions used the local API and disposable
  PostgreSQL state. A clean attachment was downloaded; an infected attachment
  stayed blocked; an invitation was queued and activated; staff role and
  activation changes persisted; business-calendar policies and holidays were
  saved. Existing ticket SLA snapshots remained unchanged after policy edits.
- Customer and staff ticket-detail workflows were checked at 360, 390, 768,
  1024, 1440 and 1920 CSS px without document-level horizontal overflow.
  Keyboard focus remained visible and visible controls were checked for
  accessible labels and error states.
- Focused support/SLA/scanner tests passed **11/11**; queue tests passed
  **6/6** including transient-wrapped-SQLSTATE classification; configuration
  tests passed **10/10**; the isolated M17.1 worker recovery tests passed
  **2/2**. The final complete gates each passed API
  **261/261**, Web **11/11**, and database-safety **12/12**, with **zero
  skips**. Typecheck, lint and API/Web production builds passed in both gates.
- Full `npm audit` reported **0 vulnerabilities**.
- Focused security review found **no confirmed vulnerabilities**. This is not
  an independent certification or production security assessment.

### Final gates and guarded database evidence

The actual Gate #1 and Gate #2 commands are the root `npm run check` script.
Gate #2 ran immediately after Gate #1 passed; no source changes occurred
between them. Initial failed Gate #1 attempts and diagnostic logs are
preserved, and Gate #2 was withheld after each failure.

All four final gate databases were verified as uniquely named disposable
PostgreSQL databases on loopback. Each primary had **36 migrations** applied,
current status, and a clean guarded primary/shadow schema diff:

| Purpose | Database | Host:port | System identifier |
|---|---|---|---|
| Gate #1 primary | `m191final1_20261207_primary_test` | `127.0.0.1:55473` | `7716406393936715810` |
| Gate #1 shadow | `m191final1_20261207_shadow_test` | `127.0.0.1:55474` | `7716406395879206946` |
| Gate #2 primary | `m191final2_20261207_primary_test` | `127.0.0.1:55475` | `7716406398514946083` |
| Gate #2 shadow | `m191final2_20261207_shadow_test` | `127.0.0.1:55476` | `7716406401389285410` |

The isolated worker-recovery validation used primary
`m191diag2_20261207_primary_test` (`127.0.0.1:55471`,
`7716405480333377570`) and shadow `m191diag2_20261207_shadow_test`
(`127.0.0.1:55472`, `7716405481897836578`); its 36 migrations were current
with a clean guarded schema diff. The separate authenticated browser database
pair and ClamAV evidence are recorded in ignored
`.m16-local/current-m191.json`.

Full logs, failed attempts, audit output, migration output and browser evidence
remain in ignored `.m16-local/current-m191/`. They are excluded from Git and
Docker build context. Cleanup rechecked all 16 exact PostgreSQL container
database names, loopback ports and system identifiers, then removed those
containers and their 16 anonymous data volumes. The separately named ClamAV
test container and its dedicated signature volume were also removed after
confirming that volume was attached only to that container. Cleanup evidence
is in `.m16-local/current-m191/disposable-cleanup.log`; unrelated containers
were not touched. `novaedge_m2_dev` was not contacted, migrated, modified,
reset or deleted. The historical M14 database incident remains
**UNKNOWN / INSUFFICIENT EVIDENCE**. No M16 work was initiated for this task;
M20 was not started.

### Remaining limitations

- Staff MFA is not implemented because no supported MFA subsystem exists.
- Public deployment, external email delivery, DNS/IP reputation, and customer
  production operations remain unverified. Local queue acceptance is not proof
  of inbox delivery.
- No production readiness or external malware-scanning availability is
  claimed.

See ignored `.m16-local/current-m191.json` for the M19.1 machine-readable
evidence record.

## M20.1 ClamAV lifecycle follow-up

M20.1 preserved the M19 attachment security model and addressed the scanner
lifecycle gap found by the later M20 gate. The host-run integration test uses
`127.0.0.1:3310`, but the original Compose service had no host loopback
mapping and the gate did not start Compose. The final failed container's
specific exit cause is unknown because its final logs were not captured.
Separate earlier startup evidence recorded a scanner OOM at 1.5 GiB; the
M20.1 Compose limit is now 2 GiB.

The cold-start path now runs a bounded, unprivileged Freshclam update before
clamd, with writable tmpfs only for the image's required runtime directories.
The scanner remains isolated with a read-only root, dropped capabilities,
resource/process limits and persistent signatures. Compose health performs a
real clamd ping-and-scan; API and worker readiness require a bounded scanner
PING/PONG response. Scanner errors, timeouts, interruptions and unavailable
states remain inaccessible; only recognized transient transport failures are
queued for retry. A reclaimed `SCANNING` job can be safely retried, and only a
complete clean verdict releases a file.

M20.1 real-service checks loaded genuine signatures, scanned the existing clean
PDF fixture and EICAR, stopped and restarted the scanner, and verified clean
and infected results after recovery. API readiness returned 503 during the
outage and 200 after recovery. The guarded support integration also passed its
real attachment/quarantine, authorized download and tenant-isolation assertions.
These results do not claim a public or highly available production scanner;
the production Compose topology contains one scanner service and needs
external deployment, monitoring and replication work.

The M20.1 full Gate #1 also exercised the support integration successfully
against the healthy real scanner. Overall acceptance remains incomplete for
an unrelated M17.1 database-outage recovery test (`P2010` after PostgreSQL
restart); Gate #2 was withheld. See the M20.1 current testing registry for
the complete logs and disposable-database identities.
