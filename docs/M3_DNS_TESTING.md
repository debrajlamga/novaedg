# M3 DNS Testing and Verification

## Test areas

- `dns-validation.test.ts`: normalization, all nine record types, invalid
  addresses/TTL/type fields, apex CNAME and owner conflicts.
- `dns-zonefile.test.ts`: supported BIND records, SOA/TTL/TXT parsing,
  unsupported directives/types, invalid records, and atomic conflict checks.
- `dns-lookup.test.ts`: configured resolver reporting, NXDOMAIN/no-data,
  timeout/cancellation/fallback, and all eight diagnostics query types.
- `config.test.ts`: resolver IP/uniqueness and timeout configuration.
- `server.test.ts`: PostgreSQL-backed zone/record CRUD, roles and tenant
  isolation, filters, import preview/apply/export, audit/history, activation
  semantics, diagnostics request protection, rate limits and OpenAPI.

The PostgreSQL API integration suite refuses non-local/non-dedicated test
database names. Set `TEST_DATABASE_URL` only to an isolated local database
ending in `_test` and distinct from the `DATABASE_URL` database; the
integration suite clears that database. Prefer a disposable PostgreSQL
container for destructive integration runs.

## Commands

```sh
npm run typecheck
npm run lint
npm test
npm run build
npm run db:deploy --workspace @novaedge/api
npm exec --workspace @novaedge/api -- prisma migrate status
docker compose --env-file .env.example config --quiet
```

The suite's resolver unit tests use controlled fakes. The API integration test
uses the local loopback resolver to validate error/input handling; it does not
prove successful resolution through a public recursive resolver. Record any
successful real recursive lookup separately, including resolver and time.
Container startup and remote CI must be reported separately from Compose
configuration validation.

## Dashboard verification

The DNS pages use the real API and have loading, empty, error, role, and
confirmation states. Verify zone creation/listing, record CRUD, import
preview/apply, export download, audit history, diagnostics, and responsive
layout against the local API after running the build. Do not use fabricated
zones or DNS answers as evidence.

## Evidence recorded

- `npm run check` passed: API/web TypeScript, ESLint, 26 API tests, 6 web
  tests, and API/web production builds. Next.js generated 73 pages/routes,
  including `/dashboard/dns` and `/dashboard/dns/zones/[zoneId]`.
- `npm audit --audit-level=low` reported 0 known vulnerabilities.
- `npm run db:deploy --workspace @novaedge/api` reported no pending migrations;
  `npm exec --workspace @novaedge/api -- prisma migrate status` reported the
  database schema up to date with both migrations applied.
- `docker compose --env-file .env.example config --quiet` passed. This checks
  configuration only; the Docker daemon/container runtime was not run.
- A real recursive A query for `example.com` through configured resolver
  `9.9.9.9` returned `NOERROR`, two records and a 192 ms API lookup duration.
  The dashboard made a separate live query successfully. This confirms
  recursive resolver reachability only, not NOVAEDGE authoritative service.
- Browser verification used the real local API and isolated test database:
  signed up/logged in, created an organization, created a Pending zone and an
  A record, viewed retained history, and ran a recursive DNS lookup. An
  activation attempt returned the expected unavailable response and left the
  zone Pending. Dashboard screenshots were captured during this check.
- At viewport widths 360, 390, 768, 1024, 1440 and 1920 pixels, the tested DNS
  pages had no horizontal document overflow. Browser verification did not
  exercise every editor/import/export action; those are covered by API tests
  where applicable, not by an automated end-to-end suite.
- Remote CI, Docker container startup, a public authoritative DNS deployment,
  and DNSSEC signing were not run or claimed.
