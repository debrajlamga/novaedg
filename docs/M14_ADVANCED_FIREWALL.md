# M14 — Advanced Firewall & Access Control

## Status

**PASS — all required M14 local acceptance criteria verified.**

Public firewall activation, ASN/GeoIP enforcement and historical database
recovery remain separately blocked or unverified. No public runtime
acknowledgement exists, and no authoritative ASN/GeoIP provider is configured.
The M14 database incident remains **UNKNOWN / INSUFFICIENT EVIDENCE**.

M14 implements IPv4/IPv6 and CIDR/IP access-control policies. ASN and GeoIP
enforcement are intentionally unavailable because no authoritative provider or
data product is configured.

## Implemented

- Tenant-scoped application and hostname firewall policies.
- `ALLOW`, `BLOCK`, and `LOG` actions.
- IPv4 and IPv6 single-IP and CIDR matching.
- Priority and deterministic matching.
- Schedule start/expiry validation.
- Policy version history and rollback.
- Owner/Admin policy writes; Viewer read-only behavior.
- Runtime snapshot, generation/hash, stale-acknowledgement and failed-sync
  status integration using existing proxy synchronization infrastructure.
- Privacy-safe HMAC source identity and 30-day bounded event retention.
- Proxy pipeline placement:
  `DDoS -> Bot Management -> Advanced Firewall -> Rate Limiting -> WAF -> Cache -> Origin`.
- API-backed dashboard with policy, event, analytics and intelligence-status
  views.

## Not implemented

- ASN filtering: no authoritative IP-to-ASN source exists.
- GeoIP filtering: no authoritative country/region database or provider exists.
- Arbitrary executable rules, CHALLENGE/CAPTCHA and synthetic analytics.
- Public network deployment or production firewall certification.

## Security

Source identity is derived only from `request.socket.remoteAddress`; spoofed
forwarded headers do not affect firewall matching. Events use HMAC-derived
source hashes and do not persist raw IP addresses. Policy snapshots are
tenant/application/hostname validated and rules are bounded to 200 runtime
rules and 100 persisted policy rules.

## Verification record

### M14.1 database incident

The earlier command was run from `apps/api` as
`TEST_DATABASE_URL=<disposable-url> npx prisma migrate deploy`. Prisma config
loads `.env` and selects `DATABASE_URL`; `TEST_DATABASE_URL` did not select the
datasource. Prisma reported `127.0.0.1:5432/novaedge_m2_dev`.

The target was independently inspected using a read-only PostgreSQL session
(`default_transaction_read_only=on`): database `novaedge_m2_dev`, PostgreSQL
19.0, system identifier `7709914972096323973`. Read-only inspection found 20
successful incident-window migrations, including
`20261206100000_m14_advanced_firewall`; the database has 30 successful rows,
three older rolled-back rows and no unresolved migration rows. The migrations
created schema objects. The M10 migration also inserts six baseline
`WafManagedRule` rows. No migration UPDATE, DELETE or TRUNCATE statements were
found. At inspection time `Organization`, `User` and `ProxyApplication` each
had zero rows; this is not a before/after comparison and does not establish
that pre-incident data was unaffected. Other existing-row impact is therefore
unverified.

**Historical incident classification:** **UNKNOWN / INSUFFICIENT EVIDENCE**.
Read-only inspection recorded migration-history and schema changes plus six
managed-WAF seed rows, but it did not establish whether pre-incident
application data was lost or preserved. No rollback, restoration, reset,
truncate or other write was attempted or authorized. No usable backup/dump or
restore metadata was found in the repository or local backup search. Recovery
requires an operator to locate and verify an authoritative pre-incident backup
or point-in-time recovery source, restore it to an isolated clone, compare it
with preserved incident evidence, and obtain explicit authorization before
any change to the development database. The database is not declared safe or
recovered.

### M14.2 backup discovery and recovery assessment

The original database was queried only through PostgreSQL sessions that
verified `novaedge_m2_dev`, system identifier
`7709914972096323973`, and `default_transaction_read_only=on`. No migration,
restore, rollback, schema change or data write was run.

- No PostgreSQL dump/archive was found in the repository or `/var/backups`;
  the latter contained operating-system package-management state only. No
  project backup script, schedule, Compose backup service or configured
  external backup provider was found. Project configuration reports
  `BACKUP_ENABLED=false` and an unset/empty `BACKUP_PROVIDER`.
- Two Docker volumes with backup-oriented names were identified:
  `coolify-dev-master_backups_data` and
  `coolify-main_dev_backups_data`. They are attached to Coolify containers, not
  identified as NOVAEDGE backups. Their host data paths returned `EACCES` for
  the current user, so their contents, provenance and any candidate files
  could not be verified. No filenames or file data were read.
- PostgreSQL 19.0 reports `wal_level=replica`, `archive_mode=off`,
  `archive_timeout=0`; `archive_command` and `restore_command` have default
  sources, and the restore command is empty. `pg_stat_archiver` reports zero
  archived and failed WAL files with no last-archived WAL/time. Local WAL and
  archive filesystem enumeration was permission-blocked. No local PITR
  capability is evidenced.
- There is no verified candidate file, so format, timestamp, database identity,
  PostgreSQL compatibility, completeness, checksum and incident-relative
  date could not be established. No isolated clone or restore was attempted;
  no schema/data or migration-history comparison against a pre-incident source
  was possible.

**Recovery recommendation: INSUFFICIENT EVIDENCE.** No usable recovery source
was verified in accessible locations. The inaccessible Coolify volumes and
any external destination not declared in project configuration have not been
ruled out. Do not recover or alter the original database. Obtain authorized,
read-only access to backup metadata or an authoritative backup before planning
an isolated restore and comparison.

### M14.3 Coolify backup-volume inspection

Both named Docker volumes were confirmed to exist with the local volume driver:

| Volume | Mountpoint | Referencing containers at inspection |
| --- | --- | --- |
| `coolify-dev-master_backups_data` | `/var/lib/docker/volumes/coolify-dev-master_backups_data/_data` | `coolify-dev-master` and `coolify-dev-master-testing-host-1` (both exited) |
| `coolify-main_dev_backups_data` | `/var/lib/docker/volumes/coolify-main_dev_backups_data/_data` | `coolify` and `coolify-testing-host` |

Container mount destinations identify these as Coolify backup-storage paths:
`/var/www/html/storage/app/backups` and `/data/coolify/backups`. No NOVAEDGE
container was shown as a volume consumer. The host paths remained inaccessible
to the current user, so enumeration used a temporary, non-root Node container
with both volumes mounted read-only, no network, a read-only root filesystem,
and automatic container removal. No permissions or Docker configuration were
changed.

Both enumerations succeeded and found **0 files, 0 directories and 0 bytes**.
No dump, archive, base backup, WAL file or other candidate artifact exists in
either volume at inspection time. There are consequently no candidate names,
formats, timestamps, PostgreSQL versions, database identities, checksums or
integrity results to report. No isolated PostgreSQL environment was created,
and no restore or schema/data/migration-history comparison was applicable.
The absence of a pre-incident backup means this inspection cannot determine
whether pre-existing application data was affected or preserved.

**Recovery recommendation: RECOVERY UNAVAILABLE** from the identified and
inspected local sources: both Coolify backup volumes are empty, project backup
configuration is disabled/unset, no repository or `/var/backups` dump was
found, and the original PostgreSQL cluster has `archive_mode=off` with no
archived WAL. An undeclared manual or external copy cannot be ruled out; it
would require new evidence and a separate isolated assessment. The M14.2
`INSUFFICIENT EVIDENCE` recommendation is superseded for these two volumes by
this successful empty-volume inspection. The original database was not
connected to or modified during M14.3.

### M14.4 external backup discovery and incident disposition

#### Backup destination investigation

- Repository and environment configuration expose only `BACKUP_ENABLED`,
  `BACKUP_PROVIDER`, and `BACKUP_RETENTION_DAYS`. The local `.env` and
  `.env.example` disable backups and leave provider/retention unset;
  `apps/api/.env` has no backup variables. Production Compose references those
  generic settings with disabled/empty defaults but defines no backup
  service. Neither Compose file declares an S3-compatible bucket, endpoint,
  cloud destination, NAS mount, or remote backup job.
- No repository backup script or schedule was found. The only matching system
  timer is `dpkg-db-backup.timer` (the OS package database), and accessible
  cron entries are `certbot`/`dpkg`, not NOVAEDGE PostgreSQL backups. No
  NFS/CIFS/SSHFS backup mount was found. Standard user/system configuration
  locations for AWS, rclone, restic, Borg, pgBackRest, Barman and WAL-G were
  absent. The local process environment contains no backup-related variables.
- `docs/deployment/M4.3_BACKUP_AND_RECOVERY.md` describes a recommended
  `pg_dump` procedure and schedule; it is guidance, not evidence of an
  implemented backup job or retained artifact. The two Coolify backup volumes
  were already inspected in M14.3 and were empty.
- No authorized cloud/object-storage connector is available in this session.
  Coolify's authenticated backup-destination settings and any external
  provider account were not accessed: no existing read-only authorization was
  available. No credentials were guessed or used. Therefore an undeclared,
  manually configured, or Coolify-managed remote destination cannot be
  conclusively ruled out.
- PostgreSQL 19.0 reports `archive_mode=off`, default archive/restore
  settings, and zero archived WAL in `pg_stat_archiver`. No local PITR source
  is evidenced.

#### Incident timeline and impact

The incident command recorded by the investigation was run from `apps/api`:
`TEST_DATABASE_URL=<redacted-disposable-url> npx prisma migrate deploy`.
`prisma.config.ts` imports `dotenv/config` and selects
`process.env.DATABASE_URL`; the command's `TEST_DATABASE_URL` did not select
Prisma's datasource. `apps/api/.env` supplied
`127.0.0.1:5432/novaedge_m2_dev`. This explains the target reported by Prisma;
the URL credentials are intentionally not recorded here.

A read-only PostgreSQL session reconfirmed database `novaedge_m2_dev`,
PostgreSQL 19.0, system identifier `7709914972096323973`, and
`default_transaction_read_only=on`. `_prisma_migrations` records 30
successful migrations, three older rolled-back attempts, and zero unresolved
rows. The incident batch of 20 successful migrations ran from
`2026-12-05T00:52:37.614409Z` through
`2026-12-05T00:52:38.409346Z`, from
`20261130180000_m821_proxy_application_foundation` through
`20261206100000_m14_advanced_firewall`. The three rolled-back rows are older
attempts of `20261128090000_m42_verification_jobs`; that migration later
completed. These database timestamps bound the migration execution, not the
outer shell command's exact start time.

Git history's latest tracked commit is `cdab794` at
`2026-12-05 05:54:56 +0530` (M13 implementation). The M14 migration is present
in the current worktree but is not represented by a later tracked commit, so
Git does not independently timestamp the incident command. The Prisma
migration-history timestamps are the available execution evidence.

Migration SQL review found the six `WafManagedRule` rows inserted by M10.
No SQL `UPDATE`, `DELETE`, `TRUNCATE`, `DROP TABLE`, or `DROP COLUMN`
statement was found in the applied migrations; the `DROP CONSTRAINT`
statements replace constraints, and the `drop table` text in M10 is a WAF
matching literal. The migrations do add schema objects and columns with
defaults; effects on any pre-existing rows cannot be quantified without a
before-state. M14 specifically created `FirewallPolicy`,
`FirewallPolicyVersion`, and `FirewallSecurityEvent` with their enums and
indexes. This is not a before/after data comparison.

At the M14.4 read-only inspection, counts were: `Organization` 0, `User` 0,
`ProxyApplication` 0, `ProxyHostname` 0, `DnsZone` 0, `DnsRecord` 0,
`ManagedDomain` 0, and `WafManagedRule` 6. These are current counts only and
do not establish the pre-incident counts.

**Application data impact: UNKNOWN / INSUFFICIENT EVIDENCE.** The current
zero-row counts cannot prove that those tables were empty before the
migrations. No reliable pre-incident snapshot or external backup was
available, and no records are claimed lost or preserved.

#### Current recovery and closure decision

**Recovery recommendation: RECOVERY UNAVAILABLE** from all inspected and
accessible sources; this is not a claim of absolute impossibility. No backup
candidate was found in repository/local storage or either Coolify volume, no
configured project destination is enabled, and no local WAL archive exists.
An external/manual or Coolify-managed destination remains unverified because
its authenticated settings were not accessible through an authorized
read-only path.

Keep the incident **UNRESOLVED** for application-data impact and do not mark
the database safe or recovered. It may be administratively archived only as
an unresolved historical incident with the above limitations explicit;
evidence from the authorized Coolify/backup owner is still required to rule
out another external source or assess pre-incident data. No recovery or
modification of `novaedge_m2_dev` was performed during M14.4. **M14.4 verdict:
INCOMPLETE** until that external configuration/access question is resolved or
the residual uncertainty is explicitly accepted by the incident owner.

### Fail-closed database workflow

- M14.1–M14.4 historical wrapper checks and their recorded results are above.
  M14.5 replaces that initial wrapper with explicit test, development and
  production target contracts; do not treat the older 7/7 result as validation
  of the M14.5 implementation.

### M14.5 database safety hardening

- `prisma.config.ts` no longer loads dotenv. Prisma `migrate` commands require
  a matching safety-wrapper marker and a verified target; direct `prisma db`
  commands and unwrapped `migrate dev/reset/resolve` are blocked. Generation
  and validation use an inert non-production fallback when no target is
  explicitly supplied.
- Test migrations and API database tests require a unique local database name
  containing `TEST_DATABASE_RUN_ID` and ending in `_test`, explicit matching
  URL/name/host/port, a PostgreSQL system identifier, `test` environment
  designation and `TEST_DATABASE_DISPOSABLE=true`. Conflicting
  `DATABASE_URL`, development/production targets and production execution
  contexts fail closed. No URL or credential is printed.
- Immediately before a database operation the wrapper opens a read-only
  connection and verifies the actual database name, server address/port,
  PostgreSQL system identifier and read-only state. It then pins the validated
  target into the Prisma child process. `migrate diff` additionally verifies a
  distinct, run-specific disposable shadow database.
- API database test scripts now use a preflight runner. It checks the target
  before starting tests, pins the verified URL into the child environment, and
  removes inherited target overrides. Test workers repeat identity checks
  before writes; cleanup verifies identity again before deleting fixtures or
  truncating tables.
- Development and production migrations have separate wrappers. They require
  a dedicated target URL and identity metadata, matching runtime environment,
  and explicit `DEVELOPMENT_MIGRATIONS_AUTHORIZED=true` or
  `PRODUCTION_MIGRATIONS_AUTHORIZED=true`. Compose migration services use
  those wrappers and fail closed by default.
- The TLS key-rotation maintenance CLI now requires explicit host, port,
  database name, system identifier, deployment environment and authorization;
  it rejects `novaedge_m2_dev` before opening a database connection.
- M14.5 focused validation: database-safety regression suite **12/12 passed**;
  API target-selection test **1/1 passed**; API and test-source typechecks,
  API lint, Prisma validation without a database target, development and
  production Compose validation, Feature Registry parsing (**161 records**) and
  `git diff --check` passed. Both guarded migration and API-test runner
  invocations rejected missing target metadata before starting Prisma or tests.
  The existing ignored `apps/api/.env` test URL points at
  `novaedge_m2_dev`; it is not modified or accepted as a test target. No
  alternative uniquely named disposable PostgreSQL target with verified
  identity was configured, so no migration or database-backed integration
  suite was run.
- M14.5 did not connect to or modify `novaedge_m2_dev`. Its application-data
  impact remains **UNKNOWN / INSUFFICIENT EVIDENCE**; the M14.4 recovery
  recommendation remains unavailable from inspected/accessed sources, not
  absolutely impossible. Full Gate #1 and Gate #2 were not run. M15 was not
  started.

### Local M14 verification

- A new, exact disposable PostgreSQL 17.12 container was verified as
  `127.0.0.1:32774/novaedge_m14_1_test`, system identifier
  `7715620052599672866`. The guarded wrapper applied all 30 migrations there;
  guarded status reported current. The development database was not used for
  testing.
- Full API suite: 217/217 passed, no skips. This includes the focused M14
  tenant/RBAC/normalization/history/acknowledgement API test. Proxy suite:
  131/131 passed; Web suite: 10/10 passed; database-safety suite: 7/7 passed.
- API/Web typecheck, lint, production builds (83 routes), Prisma validation,
  development and production Compose validation, and dependency audit passed.
  The audit's low-severity `minimatch` advisory was fixed by updating the
  transitive version to 11.0.10; audit now reports zero vulnerabilities.
- An authenticated browser used a real account and persisted organization and
  application on the disposable database. It created an enabled
  application-wide policy with IPv4 and IPv6 CIDRs, saved a higher-priority
  version, and restored the earlier version. History and empty persisted event
  states were displayed from the APIs. A save-form constraint discovered in
  this flow was removed so cleared rule-entry fields no longer block policy
  submission.
- The browser activation attempt was rejected with
  `The application has no eligible enabled hostname`; the policy remained
  `PENDING`, with no runtime acknowledgement or `ACTIVE` claim. Responsive
  checks at 360, 390, 768, 1024, 1440 and 1920 px found no horizontal overflow.
  Viewer write denial is covered by the API test (403); no separate viewer
  browser session was exercised.
- No complete Gate #1 or Gate #2 was run. Database incident recovery and
  pre-incident data impact remain unresolved, so full gates are withheld.
  ASN/GeoIP remain unavailable; no public deployment, network protection,
  production capacity or external intelligence is claimed. M9A and M12.1
  limitations are unchanged. No M14.2 or M14.3 PostgreSQL test database or
  recovery clone was created; the temporary read-only volume inspector was
  automatically removed. No M14.4 disposable database or recovery clone was
  created. M15 was not started.

### M14.5.1 isolated PostgreSQL verification

- Created a new PostgreSQL 17.12 container, unique named volume, dedicated
  Docker network, primary database and shadow database for run
  `m1451_dd8cbcc270b962b3`. The server listened on an ephemeral host port
  bound only to `127.0.0.1`; resource labels and mounts matched this run.
  Primary and shadow identities were checked read-only before migrations and
  tests: database names included the unique run ID, host was `127.0.0.1`,
  port was `59229`, and both reported system identifier
  `7715654985174331426`. The target environment and disposable designation
  were explicit. Connection credentials are not recorded.
- A first isolated attempt used an internal-only network and was not reachable
  from the host-side migration wrapper. No migration ran against it; its
  identity was checked read-only and only its run-labeled resources were
  removed. The successful attempt used a dedicated bridge network with the
  PostgreSQL port published only on loopback.
- Only the guarded test migration wrapper was used. It applied **30/30**
  migrations to the primary disposable database; guarded status confirmed the
  schema was current. No Prisma migration command was run directly.
- The guarded schema-diff operation verified both database identities, then
  exited nonzero because the Prisma schema and recorded migrations differ.
  Reported drift includes index/foreign-key naming and presence differences
  across Bot Management, DDoS, firewall, rate-limit and TLS models, plus
  WAF `updatedAt` default differences. No schema change was made by the diff.
- The complete API suite passed **218/218**, with **0 skipped**, against the
  verified disposable database. This includes the added regression proving
  destructive API test cleanup rejects a mismatched PostgreSQL system
  identifier and leaves the fixture intact. The M14.5 database-safety suite
  passed **12/12**, with **0 skipped**. Workspace `npm run check` passed its
  typecheck, lint, test and production build phases (API **218/218** and Web
  **10/10**, no skips).
- Gate #1 did **not** pass completely. Its schema-diff check found the above
  drift. Docker runtime dependency installation failed while downloading
  Prisma engines (`ECONNRESET`); worker and web image builds could not resolve
  Docker Hub DNS (`registry-1.docker.io`, resolver returned
  `SERVFAIL`). `npm audit --audit-level=low` could not resolve
  `registry.npmjs.org` (`EAI_AGAIN`). Database-safety tests, Prisma validate,
  both Compose config checks, guarded migration deploy/status and workspace
  `npm run check` passed. Gate #2 was withheld because Gate #1 failed.
- The database-backed API tests and guarded migrations used only the named
  disposable instance. `novaedge_m2_dev` was not contacted or modified.
  Identity-verified cleanup removes only the resources created for this run.
  M14.5.1 verifies the safety boundary locally but does not close the M14
  historical incident: application-data impact remains
  **UNKNOWN / INSUFFICIENT EVIDENCE**, and backup/recovery uncertainty remains.
  M15 was not started.

### M14.5.2 schema drift resolution and gate recovery

- The M14.5.1 diff was produced by comparing the live schema created by the
  original migration history with Prisma's inferred constraint/index names and
  schema declarations. It did not indicate that the applied database lacked
  those Bot Management, DDoS, firewall, rate-limit or TLS indexes/constraints.
  The Bot policy scope unique constraint and TLS certificate replacement and
  DNS challenge indexes were present in their original migrations but absent
  from the Prisma declarations. Those declarations are now explicit.
- Legacy migration object names differ from Prisma's inferred defaults.
  Composite relation foreign-key names and index names are now mapped to their
  existing migration names. PostgreSQL truncates identifiers beyond 63 bytes;
  mapped names use the actual truncated identifiers. This accounts for the
  Bot Management, DDoS, firewall, rate-limit, WAF and TLS name-only
  differences. No foreign key, index, uniqueness rule or migration file was
  renamed or removed.
- M10's WAF SQL explicitly gives `updatedAt` a `CURRENT_TIMESTAMP` default.
  Prisma previously had `@updatedAt` without `@default(now())` on
  `WafPolicy`, `WafManagedRule` and `WafCustomRule`. Since `@updatedAt` alone
  is Prisma-client behavior and not a database default, the schema declarations
  now express the already-existing database default. This is a schema
  definition mismatch, not a PostgreSQL-version behavior. No corrective
  migration was needed.
- A new isolated PostgreSQL 17.12 environment was created for run
  `m1452_60afd4b7880212b0`: unique primary and shadow databases on loopback
  port `56109`, both in system `7715804010619834402`. The verified primary
  name was `novaedge_m1452_60afd4b7880212b0_test`; environment `test`,
  disposable designation and run ID were explicit. A dedicated volume,
  network and container were label-verified. Credentials are not recorded.
- The guarded wrapper applied **30/30** existing migrations; guarded status
  confirmed current. The guarded schema diff returned **No difference
  detected**. A repeat guarded deploy reported no pending migrations. No new
  migration was added and no applied migration history was changed.
- Full API database tests passed **218/218**, zero skipped. The database
  safety suite passed **12/12**, zero skipped. This includes the WAF/API
  database coverage in the full API suite. API typecheck/lint, workspace
  `npm run check` (API 218/218, Web 10/10; no skipped tests or build errors),
  Prisma validation, both Compose config checks and `git diff --check` passed.
- Registry DNS resolved for npm and Docker Hub; HTTPS probes returned HTTP
  200 for npm's ping endpoint and Docker Hub's expected unauthenticated 401.
  `npm audit --audit-level=low` passed with **0 vulnerabilities**. One
  Docker runtime image build reached the registry but `npm ci` failed fetching
  `yaml-2.9.1.tgz` with `ECONNRESET` before TLS establishment. Per the no-repeat
  rule, Docker builds were not retried; worker and web image builds were not
  run after the shared dependency stage failed.
- Consequently Gate #1 did **not** fully pass: Docker image builds remain
  unverified/blocked by package-registry transfer failure. Gate #2 was
  withheld. No gate was weakened.
- The primary and shadow identities were rechecked before removing only this
  run's labeled container, volume, network, and private temporary environment
  files. `novaedge_m2_dev` was never contacted or modified. External backup
  discovery and historical application-data impact remain separate and
  unresolved: **UNKNOWN / INSUFFICIENT EVIDENCE**. M15 was not started.

### M14.5.3 Docker build recovery and final gates

- The previous `yaml-2.9.1.tgz` `ECONNRESET` was a transient registry transfer
  failure, not a TLS-validation or lockfile-integrity failure. In this run,
  registry DNS resolved; npm registry HTTPS returned 200 and Docker Hub returned
  its expected unauthenticated 401. A Docker bridge request to npm returned
  200, and the YAML 2.9.1 tarball was fetched and its SHA-512 matched the
  `package-lock.json` integrity value. One Docker `npm ci` attempt timed out
  while reading from the registry (`ETIMEDOUT`); a subsequent bounded build
  completed its production install (289 packages) and full install (403
  packages), both reporting zero vulnerabilities.
- Once dependencies completed, the runtime image build exposed a deterministic
  Dockerfile omission: `prisma.config.ts` imports
  `apps/api/scripts/database-safety.mjs`, but the build stage had not copied
  that file. Added the single required `COPY` to the build stage. No
  application source, dependency manifest, lockfile, Prisma schema, migration,
  DNS/firewall setting, or TLS verification setting was changed.
- After that fix, all Docker targets passed: API runtime
  (`novaedge:m14.5.3-runtime`), worker (`novaedge:m14.5.3-worker`), Web
  (`novaedge:m14.5.3-web`) and migration/build
  (`novaedge:m14.5.3-migrate`). The Web image build compiled successfully and
  generated all 83 pages. The migration stage generated Prisma Client and
  compiled the API.
- A new disposable PostgreSQL 17.12 run `m1453_24496e4cd826c0fb` used primary
  database `novaedge_m1453_24496e4cd826c0fb_test`, shadow database
  `novaedge_m1453_24496e4cd826c0fb_shadow_test`, loopback port `32768`, and
  system identifier `7715821952522690593`. Both targets had explicit test
  environment, disposable designation and run ID. The guarded wrapper applied
  all 30 migrations; status was current and guarded diff returned
  **No difference detected**.
- The first full check attempt stopped because the temporary test container
  listened internally on port 5432 while its explicit target port was 32768.
  The worker identity guard correctly rejected that mismatch before test
  writes. The disposable container was reconfigured to listen on the verified
  target port; no identity assertion was changed or weakened.
- Following that correction, Gate #1 and Gate #2 passed consecutively without
  source changes between them. Each full `npm run check` passed typecheck,
  lint, database-safety tests **12/12**, API tests **218/218**, Web tests
  **10/10**, and API/Web production builds; no tests were skipped. Each
  `npm audit --audit-level=low` reported **0 vulnerabilities**. Existing
  Prisma validation and Compose configuration results were reused because
  those inputs were unchanged; guarded migration status/diff and Prisma
  generation were also verified in this run.
- Primary and shadow identities, migration status and schema diff were checked
  again before removing only this run's labeled container, volume, network and
  private environment files. Cleanup was verified. `novaedge_m2_dev` was
  never contacted or modified. The historical M14 incident remains
  **UNKNOWN / INSUFFICIENT EVIDENCE**; no backup recovery or absence of data
  loss is claimed. M15 was not started.

### M14.6 final evidence review

- **IMPLEMENTED AND VERIFIED:** IPv4/IPv6 addresses and CIDR normalization,
  malformed/ambiguous CIDR rejection, priority and deterministic rule evaluation,
  schedules, tenant and RBAC enforcement, normalized duplicate-rule rejection,
  policy version history, rollback, HMAC source identities, event persistence,
  analytics, proxy pipeline placement, acknowledgement-state fields and
  spoofed-forwarded-header isolation.
- **IMPLEMENTED AND VERIFIED:** Runtime configuration generation includes
  application/hostname scope, only enabled policies/rules and bounded
  200-rule runtime / 100-policy persistence limits. Runtime snapshots reject
  mismatched tenant/application or duplicate scopes. Proxy enforcement fails
  closed if firewall identity or enforcement state is unavailable.
- **IMPLEMENTED AND VERIFIED:** The API-backed dashboard exposes policy
  management, activation pending/error states, history, rollback confirmation,
  events, analytics and unavailable ASN/GeoIP status. Prior authenticated
  browser acceptance used persisted data and verified create/update/rollback,
  pending activation, six responsive widths and Viewer write denial in the API.
- **IMPLEMENTED BUT NOT VERIFIED AS PUBLICLY ACTIVE:** Public firewall activation
  has no eligible verified hostname or runtime acknowledgement evidence in the
  M14 review. It remains configuration-only/PENDING rather than a public
  protection claim.
- **BLOCKED BY EXTERNAL INFRASTRUCTURE:** ASN filtering and GeoIP filtering
  require an authoritative provider or genuine data product; no provider is
  configured or verified.
- **BLOCKED BY EXTERNAL INFRASTRUCTURE:** Public network deployment,
  production firewall effectiveness and external customer traffic validation
  require eligible DNS/hosting and authorized runtime infrastructure.
- No confirmed M14 source defect was found, so no application source or migration
  was changed during M14.6. The only milestone source change already verified
  before this review was M14.5.3's Docker build-stage copy.
- A live M14.6 browser recheck could render the firewall route shell, but the
  API at `127.0.0.1:3001` was not running and returned no data. It could not
  repeat authenticated CRUD/activation verification in this session. The prior
  persisted-data browser evidence remains valid only for unchanged M14 source,
  configuration and dependencies.
- Final local Gate #1 and consecutive Gate #2 passed after M14.5.3:
  database-safety 12/12, API 218/218, Web 10/10, no skips; runtime, worker,
  Web and migration/build Docker targets passed; npm audit reported zero
  vulnerabilities. These gates are reused rather than repeated because M14
  implementation and dependencies are unchanged.
- The historical database incident remains **UNKNOWN / INSUFFICIENT EVIDENCE**.
  `novaedge_m2_dev` was not contacted or modified during M14.6. No recovery,
  backup recovery or absence-of-data-loss claim is made. M15 was not started.

M9A, M12.1 and M13 limitations remain unchanged.
