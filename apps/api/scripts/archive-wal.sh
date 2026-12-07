#!/bin/sh
set -eu
umask 077

source_path=${1:?WAL source path required}
segment=${2:?WAL segment required}
if ! printf '%s' "$segment" | grep -Eq '^([A-Fa-f0-9]{24}|[A-Fa-f0-9]{8}\.history|[A-Fa-f0-9]{24}\.[A-Fa-f0-9]{8}\.backup)$'; then
  exit 1
fi

archive_directory=${BACKUP_WAL_DIRECTORY:-/var/lib/novaedge-wal}
recipient_file=${BACKUP_AGE_RECIPIENT_FILE:-}
if [ -z "$recipient_file" ] || [ ! -r "$recipient_file" ]; then exit 1; fi
if [ ! -r "$source_path" ] || [ ! -s "$source_path" ]; then exit 1; fi

mkdir -p "$archive_directory"
chmod 0700 "$archive_directory"
target="$archive_directory/$segment.age"
if [ -e "$target" ]; then
  if [ -s "$target" ]; then exit 0; fi
  exit 1
fi
temporary="$target.$$.partial"
trap 'rm -f "$temporary"' EXIT HUP INT TERM
age -R "$recipient_file" -o "$temporary" "$source_path"
test -s "$temporary"
mv -n "$temporary" "$target"
test -s "$target"
