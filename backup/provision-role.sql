\set ON_ERROR_STOP on

DO $create_backup_role$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'novaedge_backup') THEN
    CREATE ROLE novaedge_backup LOGIN REPLICATION;
  END IF;
END
$create_backup_role$;

ALTER ROLE novaedge_backup
  WITH LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT;

GRANT pg_read_all_data, pg_monitor TO novaedge_backup;
\password novaedge_backup
