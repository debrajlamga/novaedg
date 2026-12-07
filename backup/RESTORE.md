# PostgreSQL Backup and Restore Operations

## Safety first

- Never restore over the running PostgreSQL data directory.
- Create a uniquely named, isolated target and confirm its PostgreSQL system
  identifier before any writes. Keep customer traffic disconnected until the
  restore is verified.
- The `backup-restore` Compose profile is a disposable local verification
  runner. It starts PostgreSQL only inside its container and does not connect
  to the application database. It cannot replace a production recovery plan.
- Configure PostgreSQL HBA with SCRAM rules for the dedicated backup role from
  the private backup-agent network, covering both the configured backup
  database and physical `replication` connection. The `pg_basebackup`
  replication connection also needs a matching password-file entry. Never
  use `trust`, a public-wide CIDR, or the application's general-purpose DB
  credential.
- Keep the age identity outside the backup repository and mount it only for
  recovery. Do not copy it into a backup, image, Compose environment, or log.
- Local storage is not off-host protection. The S3 adapter requires an
  operator-configured, versioned bucket and separate least-privilege
  credentials. The backup identity should be unable to suspend versioning or
  permanently delete object versions.

## Verify and test an isolated base-backup restore

Use the same Compose project name and protected environment file as the stack
that owns the backup volumes. Use a recent encrypted key from the verified
manifest; never substitute a database URL from an application `.env` file.

```sh
docker compose --env-file "$NOVAEDGE_BACKUP_ENV" \
  -p "$NOVAEDGE_COMPOSE_PROJECT" \
  -f docker-compose.production.yml -f backup/compose.yml \
  --profile restore run --rm --no-deps backup-restore \
  node apps/api/scripts/backup-agent.mjs verify base/<backup-id>.tar.age

docker compose --env-file "$NOVAEDGE_BACKUP_ENV" \
  -p "$NOVAEDGE_COMPOSE_PROJECT" \
  -f docker-compose.production.yml -f backup/compose.yml \
  --profile restore run --rm --no-deps backup-restore \
  node apps/api/scripts/backup-agent.mjs restore-test base/<backup-id>.tar.age
```

Verification checks the encrypted-object SHA-256 against its manifest, decrypts
to a private temporary directory, and runs `pg_verifybackup`. The isolated
restore test additionally starts PostgreSQL on loopback inside the one-shot
runner, confirms the restored system identifier, and removes its temporary
cluster after a confirmed shutdown. If shutdown cannot be confirmed, cleanup
fails rather than deleting files underneath a running server.

## Point-in-time recovery verification

The acceptance harness requires one fixture committed before the requested
target and another committed after it. Both identifiers must exist in the
`m22_restore_fixture` table; the runner verifies that the earlier row remains
and the later row is absent after recovery.

```sh
docker compose --env-file "$NOVAEDGE_BACKUP_ENV" \
  -p "$NOVAEDGE_COMPOSE_PROJECT" \
  -f docker-compose.production.yml -f backup/compose.yml \
  --profile restore run --rm --no-deps backup-restore \
  node apps/api/scripts/backup-agent.mjs restore-pitr-test \
  base/<backup-id>.tar.age 2026-12-08T12:00:00.000Z
```

The target must be an exact UTC ISO timestamp later than the base backup's
`earliestWalRequired`. The runner verifies every retained WAL object's
manifest checksum, decrypts WAL only into its isolated work area, sets
`restore_command` and recovery target settings, and promotes only the
disposable recovery cluster. It never writes to the source PostgreSQL volume.

## Operator-led recovery to a separate host

The one-shot commands above are validation tools, not a fully automated
production restore. For a real incident, select an isolated recovery host and
new PostgreSQL data volume; record its identity and confirm it is not the
current application database. Retrieve a verified base backup plus the
continuous encrypted WAL interval, and retrieve the private age identity
through the approved secret manager. Verify the base backup before startup.

Decrypt the base archive to the new, empty PostgreSQL data directory. Place the
required encrypted WAL objects in a protected read-only spool accessible to
the PostgreSQL recovery process, configure
`BACKUP_RESTORE_WAL_DIRECTORY` and `BACKUP_AGE_IDENTITY_FILE`, and use the
provided `restore-wal.sh` as PostgreSQL's `restore_command`. Add a
`recovery.signal` file, set `recovery_target_time` to the approved UTC target,
and set `recovery_target_action = 'promote'`. Start the isolated instance,
confirm PostgreSQL reached the requested recovery point, run application
integrity checks, and obtain explicit operational approval before directing
traffic to it. Preserve the original source and failed recovery artifacts.

This repository does not automate host provisioning, traffic cutover, DNS
changes, application-level consistency approval, or production rollback.
Production recovery has not been exercised or declared complete.

## Local acceptance record

The 2026-12-07 local drill used a disposable PostgreSQL 17 source and local
storage. The 41,125,368-byte encrypted full backup passed `pg_verifybackup`.
The isolated base restore took 0.807 seconds; fixture-based PITR to
`2026-12-07T14:46:33.000Z` took 1.470 seconds and verified the expected
before/after rows. The latest full-backup run took 1.975 seconds. These
small-fixture local timings are not production RPO/RTO. Recent backup/WAL
retention, storage-failure retry and interrupted-work cleanup were exercised;
no age-expired backup was available to verify deletion. S3/off-site storage
was not configured or tested.

## Retention and deletion

`BACKUP_RETENTION_DAYS` defaults to 30. A base backup and its manifest are
eligible only after expiry; WAL is retained while it may be needed by a
retained base backup. If a manifest is invalid, retention stops and records a
failure instead of deleting based on ambiguous metadata. S3 versioned
deletions create delete markers; configure bucket policy to deny
`s3:DeleteObjectVersion` and deny changing/suspending versioning. The local
development adapter has no versioning or off-host deletion protection.
