#!/bin/sh
# NOVAEDGE native installer (no containers).
# Run as root on a Debian/Ubuntu host with Node.js 22/24, PostgreSQL 17,
# Caddy, ClamAV and age installed natively. See deploy/README.md.
set -eu

APP_DIR=${NOVAEDGE_APP_DIR:-/opt/novaedge}
APP_USER=${NOVAEDGE_APP_USER:-novaedge}
APP_GROUP=${NOVAEDGE_APP_GROUP:-novaedge}
SOURCE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

if [ "$(id -u)" -ne 0 ]; then
  echo "install-native.sh must run as root" >&2
  exit 1
fi

command -v node >/dev/null 2>&1 || { echo "node not found (install Node 22 or 24)" >&2; exit 1; }
command -v npm >/dev/null 2>&1 || { echo "npm not found" >&2; exit 1; }
command -v psql >/dev/null 2>&1 || { echo "psql not found (install PostgreSQL 17)" >&2; exit 1; }
command -v caddy >/dev/null 2>&1 || { echo "caddy not found (install Caddy natively)" >&2; exit 1; }
command -v age >/dev/null 2>&1 || { echo "age not found (install age for backup encryption)" >&2; exit 1; }
command -v clamdscan >/dev/null 2>&1 || { echo "clamdscan not found (install ClamAV)" >&2; exit 1; }

id "$APP_USER" >/dev/null 2>&1 || useradd --system --home-dir "$APP_DIR" --shell /usr/sbin/nologin "$APP_USER"

mkdir -p "$APP_DIR" /etc/novaedge /var/log/novaedge \
  "$APP_DIR/storage" /var/lib/novaedge-backups /var/lib/novaedge-backup-state \
  /var/lib/novaedge-backup-work /var/lib/novaedge-wal /var/lib/caddy

# Copy application (exclude VCS, deps, build caches, local env/secrets).
rsync -a --delete \
  --exclude '.git/' --exclude 'node_modules/' --exclude 'apps/*/node_modules/' \
  --exclude 'apps/api/dist/' --exclude 'apps/api/.test-dist/' \
  --exclude 'apps/web/.next/' --exclude 'apps/web/.next-*/' \
  --exclude '.m16-local/' --exclude '.env' --exclude '.env.*' \
  --exclude 'backlog/' \
  "$SOURCE_DIR/" "$APP_DIR/"

cd "$APP_DIR"
npm ci
npm run build

chown -R "$APP_USER:$APP_GROUP" "$APP_DIR/storage" /var/log/novaedge
chown -R postgres:postgres /var/lib/novaedge-backups /var/lib/novaedge-backup-state \
  /var/lib/novaedge-backup-work /var/lib/novaedge-wal 2>/dev/null || true
chmod 0700 /etc/novaedge

for unit in "$APP_DIR"/deploy/systemd/novaedge-*.service; do
  name=$(basename "$unit")
  cp "$unit" "/etc/systemd/system/$name"
done
systemctl daemon-reload

echo "Installed to $APP_DIR."
echo "Next: create /etc/novaedge/*.env from deploy/env/*.example (mode 0600),"
echo "run migrations (deploy/scripts/migrate-native.sh), then:"
echo "  systemctl enable --now novaedge-api novaedge-worker novaedge-web novaedge-caddy"
