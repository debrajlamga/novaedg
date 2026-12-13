# Architecture Decisions

## 2026-11-27 — Minimal TypeScript API foundation

- **Decision:** Start with an npm workspace and a small native Node.js HTTP API
  using strict TypeScript. Keep the application modular and add larger
  framework/database dependencies only when a milestone requires them.
- **Reason:** The supplied architecture recommends TypeScript and a modular
  monolith, while the repository had no code or dependency/tooling baseline.
  The local Node/npm versions support this foundation.
- **Consequences:** The initial API has no database, auth framework, queue or
  provider adapter. M0 uses Node's built-in HTTP server and test runner.
- **Revisit:** Before M2, decide the production API framework, persistence
  layer, migration tooling and tenant-isolation strategy.

## 2026-11-27 — Local development stays loopback-bound

- **Decision:** The API defaults to `127.0.0.1`; Compose explicitly binds its
  published port to host loopback and sets the container bind address.
- **Reason:** Avoid unintentionally exposing a development service to the
  network.
- **Consequence:** Direct Docker users can access the local API at
  `http://127.0.0.1:3001`; a future deployment must configure network binding
  deliberately.

## 2026-11-27 — No product capability claims in M0

- **Decision:** Health routes report process status only; no simulated product
  traffic, provider status or security capability is shown.
- **Reason:** The requirements prohibit fake data and unsupported service
  claims.

## 2026-11-27 — M2 modular Fastify API and PostgreSQL persistence

- **Decision:** Preserve the npm workspace and evolve the native HTTP API to
  Fastify with versioned routes; use PostgreSQL/Prisma, Zod validation and
  Argon2id password hashes.
- **Reason:** The approved M2 request specifies this stack and the M0 decision
  explicitly deferred its framework and persistence selection.
- **Consequences:** Preserve existing health behavior and add DB-aware
  readiness. Authentication/session state and tenant authorization are
  server-side. API contracts are versioned and documented.

## 2026-11-27 — PostgreSQL-backed authentication throttling

- **Decision:** Use atomic PostgreSQL rate-limit buckets for M2 instead of
  Redis.
- **Reason:** Redis is not installed or available in the inspected environment;
  adding a hard runtime dependency without a verified service would block local
  development. PostgreSQL is already the required system of record.
- **Consequences:** Rate limits can be shared across API instances using the
  same database. Redis remains a future optimization, not an asserted M2
  dependency.
