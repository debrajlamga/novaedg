# Database Deployment

## Policy

- Never use `prisma db push` in production.
- Never reset or delete production databases.
- Never use `docker compose down -v` without an explicitly authorized disposable
  environment.
- Never invoke raw `prisma migrate` or `prisma db` commands. Prisma config blocks
  unwrapped database commands; use only the explicit safe wrappers.
- Before a migration, verify host, port, database name, PostgreSQL system
  identifier and intended environment. Production changes also require
  explicit migration authorization and a verified backup.
- Record sanitized migration output and database identity; never log URLs or
  credentials.

## Pre-deployment backup

Example:

```sh
pg_dump --format=custom --no-owner --no-acl \
  "$DATABASE_URL" > novaedge-pre-deploy.dump
```

Store the dump in encrypted backup storage. Test restore procedures separately;
a file existing is not restoration evidence.

## Isolated test migration

```sh
npm run db:deploy --workspace @novaedge/api
npm run db:status --workspace @novaedge/api
```

These commands are test-only and require a unique disposable PostgreSQL
database per run, with matching `TEST_DATABASE_URL`, `TEST_DATABASE_NAME`,
`TEST_DATABASE_HOST`, `TEST_DATABASE_PORT`,
`TEST_DATABASE_SYSTEM_IDENTIFIER`, `TEST_DATABASE_ENVIRONMENT=test`,
`TEST_DATABASE_DISPOSABLE=true` and `TEST_DATABASE_RUN_ID`. `DATABASE_URL` must
match that target or be unset. `db:diff` also requires a distinct verified
disposable shadow database.

Development migration command:

```sh
npm run db:dev-deploy --workspace @novaedge/api
```

Set `NODE_ENV=development`, a local development `DEPLOYMENT_ENVIRONMENT`, all
`DEVELOPMENT_DATABASE_*` identity fields, a target URL matching `DATABASE_URL`,
and `DEVELOPMENT_MIGRATIONS_AUTHORIZED=true`. The wrapper refuses missing,
ambiguous or mismatched identity.

Production Compose migration uses `db:production-deploy` and requires
`PRODUCTION_DATABASE_*` identity settings, `NODE_ENV=production`,
`DEPLOYMENT_ENVIRONMENT=production`, a URL matching the application target,
and `PRODUCTION_MIGRATIONS_AUTHORIZED=true`. Compose validation alone does not
perform a migration.

The M4.2 migration adds verification lifecycle columns and enum states. If a
guarded migration fails, stop and inspect status through the matching wrapper;
do not rerun reset or resolve commands.

## Rollback limitation

Prisma migrations are forward-oriented. SQL rollback procedures must be
reviewed per migration. Restore from backup if application compatibility
requires reversing data/schema changes.
