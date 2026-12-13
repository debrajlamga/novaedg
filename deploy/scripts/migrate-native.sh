#!/bin/sh
# Run guarded production migrations natively (no containers).
# Requires PRODUCTION_DATABASE_* + PRODUCTION_MIGRATIONS_AUTHORIZED=true
# in the environment (see deploy/env/api.env.example). Refuses test/dev DBs.
set -eu

APP_DIR=${NOVAEDGE_APP_DIR:-/opt/novaedge}
cd "$APP_DIR"
exec npm run db:production-deploy --workspace @novaedge/api
