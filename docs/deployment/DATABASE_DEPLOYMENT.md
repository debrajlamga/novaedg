# Database Deployment

## Policy

- Never use `prisma db push` in production.
- Never reset or delete production databases.
- Never use `docker compose down -v` without an explicitly authorized disposable
  environment.
- Use `prisma migrate deploy` only after a backup.
- Record migration output and database name.

## Pre-deployment backup

Example:

```sh
pg_dump --format=custom --no-owner --no-acl \
  "$DATABASE_URL" > novaedge-pre-deploy.dump
```

Store the dump in encrypted backup storage. Test restore procedures separately;
a file existing is not restoration evidence.

## Migration

```sh
npm run db:deploy --workspace @novaedge/api
npm exec --workspace @novaedge/api -- prisma migrate status
```

The M4.2 migration adds verification lifecycle columns and enum states. If it
fails, stop deployment, inspect Prisma migration status and restore or repair
in a controlled maintenance window. Do not rerun reset commands.

## Rollback limitation

Prisma migrations are forward-oriented. SQL rollback procedures must be
reviewed per migration. Restore from backup if application compatibility
requires reversing data/schema changes.
