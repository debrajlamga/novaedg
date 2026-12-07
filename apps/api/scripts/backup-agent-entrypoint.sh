#!/bin/sh
set -eu
umask 077

secrets_directory=/tmp/novaedge-secrets
mkdir -p "$secrets_directory"
chmod 0711 "$secrets_directory"

copy_secret() {
  name=$1
  source="/run/secrets/$name"
  if [ -f "$source" ]; then
    destination="$secrets_directory/$name"
    cp "$source" "$destination"
    chmod 0444 "$destination"
  fi
}

for secret in \
  m22_age_recipient \
  m22_age_identity \
  m22_database_password \
  m22_metrics_token \
  m22_s3_credentials \
  m22_restore_s3_credentials
do
  copy_secret "$secret"
done

export BACKUP_AGE_RECIPIENT_FILE="$secrets_directory/m22_age_recipient"
export BACKUP_AGE_IDENTITY_FILE="$secrets_directory/m22_age_identity"
export BACKUP_DATABASE_PASSWORD_FILE="$secrets_directory/m22_database_password"
export METRICS_TOKEN_FILE="$secrets_directory/m22_metrics_token"
export AWS_SHARED_CREDENTIALS_FILE="$secrets_directory/m22_s3_credentials"
if [ -f "$secrets_directory/m22_restore_s3_credentials" ]; then
  export AWS_SHARED_CREDENTIALS_FILE="$secrets_directory/m22_restore_s3_credentials"
fi

exec gosu postgres "$@"
