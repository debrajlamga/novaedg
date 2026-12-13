#!/bin/sh
# Run NOVAEDGE services natively without systemd (development/small hosts).
# Usage: deploy/scripts/run-native.sh <api|worker|web|proxy|smtp|shield|storage-node>
# Environment files are loaded from /etc/novaedge/<service>.env when present,
# otherwise from the repo-root .env (development only).
set -eu

APP_DIR=${NOVAEDGE_APP_DIR:-$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)}
cd "$APP_DIR"

service=${1:?usage: run-native.sh <api|worker|web|proxy|smtp|shield|storage-node>}

load_env() {
  file=$1
  if [ -f "$file" ]; then
    set -a
    # shellcheck disable=SC1090
    . "$file"
    set +a
  fi
}

case "$service" in
  api)
    load_env /etc/novaedge/api.env
    exec node apps/api/dist/server.js
    ;;
  worker)
    load_env /etc/novaedge/worker.env
    exec node apps/api/dist/worker.js
    ;;
  web)
    load_env /etc/novaedge/web.env
    cd apps/web/.next/standalone
    exec node server.js
    ;;
  proxy)
    load_env /etc/novaedge/proxy.env
    exec node apps/api/dist/proxy-server.js
    ;;
  smtp)
    load_env /etc/novaedge/smtp.env
    exec node apps/api/dist/smtp-server.js
    ;;
  shield)
    load_env /etc/novaedge/origin-shield.env
    exec node apps/api/dist/origin-shield-main.js
    ;;
  storage-node)
    load_env /etc/novaedge/storage-node.env
    exec node apps/api/dist/native-storage-node-process.js
    ;;
  *)
    echo "unknown service: $service" >&2
    exit 1
    ;;
esac
