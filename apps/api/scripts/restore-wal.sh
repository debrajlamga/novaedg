#!/bin/sh
set -eu
umask 077

segment=${1:?WAL segment required}
destination=${2:?WAL destination required}
if ! printf '%s' "$segment" | grep -Eq '^([A-Fa-f0-9]{24}|[A-Fa-f0-9]{8}\.history|[A-Fa-f0-9]{24}\.[A-Fa-f0-9]{8}\.backup)$'; then
  exit 1
fi

archive_directory=${BACKUP_RESTORE_WAL_DIRECTORY:-}
identity_file=${BACKUP_AGE_IDENTITY_FILE:-}
if [ -z "$archive_directory" ] || [ -z "$identity_file" ] || [ ! -r "$identity_file" ]; then
  exit 1
fi
encrypted="$archive_directory/$segment.age"
if [ ! -r "$encrypted" ]; then exit 1; fi
age -d -i "$identity_file" -o "$destination" "$encrypted"
