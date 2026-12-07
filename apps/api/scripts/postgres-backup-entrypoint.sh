#!/bin/sh
set -eu
umask 077

source=${BACKUP_AGE_RECIPIENT_FILE:?BACKUP_AGE_RECIPIENT_FILE is required}
directory=/run/novaedge-backup-secrets
mkdir -p "$directory"
cp "$source" "$directory/age-recipient"
chown postgres:postgres "$directory/age-recipient"
chmod 0400 "$directory/age-recipient"
export BACKUP_AGE_RECIPIENT_FILE="$directory/age-recipient"

exec /usr/local/bin/docker-entrypoint.sh "$@"
