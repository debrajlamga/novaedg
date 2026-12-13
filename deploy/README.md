# NOVAEDGE — Native Deployment (no containers)

NOVAEDGE runs **natively** on a Linux host: Node.js processes under systemd,
PostgreSQL 17 and ClamAV as system services, Caddy as a native binary.
There is no container runtime anywhere in this deployment model.

## Host prerequisites

- Debian/Ubuntu (systemd) host
- Node.js 22 or 24 + npm 10+
- PostgreSQL 17 (system package, `postgresql.service`)
- Caddy binary (`caddy` in PATH)
- ClamAV (`clamd` + `clamdscan`, virus DB updated)
- `age` / `age-keygen` (backup encryption)
- `rsync`

## Install

```sh
# as root, from a checkout of this repository:
deploy/scripts/install-native.sh
```

This creates the `novaedge` system user, copies the app to `/opt/novaedge`,
runs `npm ci && npm run build`, and installs systemd units from
`deploy/systemd/`.

## Configure

1. Create protected secret files (mode `0600`, owner `novaedge`):
   `/etc/novaedge/secrets/database-url`, `jwt-secret`, `metrics-token`,
   `dnssec-master-key`, `age-recipient.txt`, `backup-db-password`, TLS keys.
2. Copy env templates and fill real values (mode `0600`):
   `deploy/env/*.env.example` → `/etc/novaedge/<service>.env`.
3. PostgreSQL: create role/database natively (`createuser`/`createdb` or
   `psql`), plus the dedicated `novaedge_backup` role for the backup agent.
   Enable WAL archiving natively:
   `wal_level=replica`, `archive_mode=on`,
   `archive_command='/opt/novaedge/apps/api/scripts/archive-wal.sh %p %f'`
   with `BACKUP_AGE_RECIPIENT_FILE` set in the PostgreSQL service environment.
4. ClamAV: run `freshclam` once, ensure `clamd` listens on `127.0.0.1:3310`.

## Migrate + start

```sh
# guarded production migrations (refuses test/dev databases):
PRODUCTION_DATABASE_URL=... PRODUCTION_MIGRATIONS_AUTHORIZED=true \
  deploy/scripts/migrate-native.sh

systemctl enable --now novaedge-api novaedge-worker novaedge-web novaedge-caddy
# optional services:
systemctl enable --now novaedge-proxy novaedge-smtp novaedge-backup-agent
systemctl enable --now novaedge-storage-node novaedge-origin-shield  # per storage/shield host
```

Health: `curl http://127.0.0.1:3001/health/ready` (API),
`curl http://127.0.0.1:3000/` (web). Caddy terminates public HTTPS using
`Caddyfile.production` (native binary, automatic certificates).

## Without systemd (development / small hosts)

```sh
npm ci && npm run build
deploy/scripts/run-native.sh api      # or worker|web|proxy|smtp|shield|storage-node
```

## Monitoring (native binaries)

Prometheus, Grafana, blackbox-exporter and node-exporter run as native
binaries/services using the configs in `monitoring/` (`prometheus.yml`,
`alerts.yml`, `blackbox.yml`, `grafana/` provisioning). Scrape targets use
loopback addresses (`127.0.0.1:9090` etc.) — see `monitoring/prometheus.yml`.

## Backup (native)

`novaedge-backup-agent.service` runs `apps/api/scripts/backup-agent.mjs`
directly on the host. Restore uses `apps/api/scripts/restore-wal.sh` with
`BACKUP_AGE_IDENTITY_FILE` pointing at the separately protected age identity.
See `backup/restore.md`.

## Rollback

Native rollback = redeploy previous release directory + forward-fix
migrations (expand-contract). Keep the previous `/opt/novaedge` copy (or a
release snapshot with its `release-manifest.json`) before upgrading;
restart units in order: migrate → api/worker → web → proxy → caddy.
