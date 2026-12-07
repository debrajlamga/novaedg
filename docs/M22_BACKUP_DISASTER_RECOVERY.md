# M22 — Backup, Disaster Recovery & Database Resilience

## Status and boundaries

This design adds an opt-in PostgreSQL backup agent and recovery workflow to the
existing single-primary Compose topology. Local backup and isolated restore
tests do not establish production disaster recovery. No production service,
remote object store, or `novaedge_m2_dev` database may be used for acceptance.
The M14 incident remains **UNKNOWN / INSUFFICIENT EVIDENCE**; this milestone
does not imply an older backup exists or can recover that incident.

## Architecture

- Use PostgreSQL-native `pg_basebackup` for a consistent full physical backup,
  `pg_verifybackup` for manifest verification, and PostgreSQL WAL archiving for
  point-in-time recovery. Do not copy a live data directory.
- Encrypt completed base backups and individual archived WAL files with age
  before they leave the PostgreSQL host. Only the public recipient is available
  to the archiver; the private age identity is supplied separately to the
  recovery operator. Neither key is stored with the repository.
- A scheduled, opt-in backup agent verifies each encrypted artifact, records a
  credential-free manifest and audit event, and writes it through a storage
  adapter. The local adapter is for development. The S3 adapter uses the AWS
  SDK credential chain and a configured bucket/region/optional endpoint; it
  must read back and verify uploaded bytes. No remote protection is claimed
  until an operator configures and verifies a real destination.
- The WAL spool is shared only by PostgreSQL and the backup agent. Retention
  preserves archived WAL needed by retained base backups. The protected
  restore profile mounts local backup objects read-only and uses separate
  read-only S3 credentials when configured. It loads the private age identity
  only in a one-shot recovery runner.
- The backup agent exposes bounded, bearer-protected Prometheus metrics for
  backup age, duration, bytes, errors, archive backlog, storage availability
  and base/PITR restore-test status. Grafana's operator dashboard and M21
  Prometheus rules consume these actual metrics. It never labels metrics with
  database credentials, hostnames, tenant identifiers or object keys.

## Operational workflow

1. Provision a dedicated PostgreSQL backup role with only replication and
   read/monitor privileges, and grant access via a root-owned secret file.
   PostgreSQL host-based authentication must allow that role from the private
   backup-agent network for both the configured backup database and physical
   replication, using SCRAM. Do not use `trust` or a broad public CIDR. Keep
   separate password-file matches for the database and `replication`
   connection.
2. Generate an age recipient/identity pair outside the backup destination.
   Keep the private identity in the operator secret manager and mount it only
   for verified recovery.
3. Configure and validate storage. Local mode writes encrypted files to a
   protected local directory. S3 mode requires an existing bucket, an
   authenticated AWS credential provider, versioning and an explicit
   retention policy.
4. Enable the separate backup Compose overlay. It configures WAL archiving,
   schedules full backups (24-hour default), verifies object read-back, and
   enforces the 30-day default retention. WAL archiving is configured with a
   300-second default `archive_timeout`; local spool-to-storage delay and real
   workload behavior must be measured independently.
5. Verify an encrypted base backup with `verify`, then run `restore-test` in
   the one-shot read-only recovery profile. For PITR, `restore-pitr-test`
   requires a UTC target and fixtures on both sides of that time; it verifies
   WAL checksums, starts an isolated PostgreSQL recovery cluster, confirms the
   expected before/after state and stops the cluster before cleanup. See
   [backup/RESTORE.md](../backup/RESTORE.md) for commands and operator-led
   separate-host recovery steps.

## Local acceptance evidence

The local acceptance run used a uniquely identified, disposable PostgreSQL 17
cluster and the local storage adapter only. A 41,125,368-byte encrypted base
backup passed manifest/checksum verification and `pg_verifybackup`; the latest
measured full-backup run took 1.975 seconds. An isolated base restore took
0.807 seconds. PITR to `2026-12-07T14:46:33.000Z` took 1.470 seconds and
preserved fixture `m22-before-001` while excluding `m22-after-001`. These are
single-host, small-fixture observations, not production recovery objectives.

Local storage failure/retry and interrupted-work cleanup were exercised.
Recent backups and the WAL needed by retained backups were preserved. No
age-expired backup was available, so actual deletion of an expired base backup
was not demonstrated. The final status recorded seven backup failures across
setup and deliberate failure tests, zero WAL failures, zero WAL backlog, and
successful base/PITR restore tests; failed attempts remain in the ignored
`.m16-local/current-m22/backup-audit.jsonl` evidence.

Two consecutive, unchanged-source full `npm run check` gates passed. Each
reported database-safety 12/12, API 270/270, release-manifest 4/4, Web 11/11,
zero skips, and passing typecheck, lint and production builds. Each isolated
primary/shadow pair had all 36 migrations current and a clean guarded schema
diff. Prometheus rule validation covered 29 rules and alert tests passed.

## Recovery objectives

No achieved production RPO or RTO is claimed. The default backup schedule is
24 hours, retention is 30 days, and WAL `archive_timeout` is 300 seconds; these
are configuration defaults, not measured objectives or guarantees. Local
acceptance records the measured local backup/restore timings and tested PITR
fixture boundary above only. A production objective requires a configured
remote destination, representative data volume, successful off-host restore
drills and verified dependency/access arrangements. The S3 adapter and
off-server protection were not configured or tested.

## Known limitations

- The normal production Compose file does not enable the backup overlay.
- A local directory is not off-host protection. S3-compatible configuration
  remains operator-supplied; no credentials or provider are assumed.
- S3 bucket versioning is checked before writes, and read-back integrity is
  verified. Operators must provide a retention/lifecycle policy and
  least-privilege credentials that cannot suspend versioning or permanently
  delete object versions. No object-lock/WORM policy is claimed.
- Although local recent-object retention was exercised, deletion of an
  age-expired base backup was not observed in the available test window.
- The current deployment remains a single PostgreSQL primary and single-host
  Compose failure domain. Backups are not replication or automatic failover.
- Recovery depends on the PostgreSQL-compatible image/toolchain, retained
  base backup plus continuous WAL, encryption identity, storage credentials,
  network access and enough isolated disk space.
- An inaccessible or undeclared external backup cannot be inferred. No M14
  incident recovery or historical data restoration is established here.
- The disposable restore commands verify the PostgreSQL data/fixture in an
  isolated runner. They do not provision a production recovery host, perform
  application-level consistency approval, or cut over traffic.
