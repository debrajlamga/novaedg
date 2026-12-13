# Prompt 38 — KV / SQL database product ⏸ DEFERRED (expansion)

## Context

Registry NE-0044–0047: object storage is Implemented locally (Phase 5);
KV namespaces, SQL DB product, vector/durable-state/queues-as-product are
Not Started. Note the internal persistent job queue is infrastructure, not
a customer KV/queue product — do not confuse the two in docs or marketing.

## Preconditions

- Core platform production-live; object storage hardened (prompts 18/19/22
  decisions taken).
- Per-service tenant-isolation test plan (registry NE-0102) written first.

## Task outline (when unblocked) — one service at a time

### KV (suggested first)
1. Design: namespace per org, key/value limits, TTL semantics, eventual vs
   strong consistency statement (honest, measured), bulk ops bounds.
2. Implement on existing PostgreSQL (new tables) or native store — decide
   by consistency/latency targets; API + dashboard CRUD + usage metering.
3. Tests: cross-tenant isolation, TTL expiry, bulk-op bounds, quota errors.

### SQL DB (separate chunk, harder)
1. Design: provisioned PostgreSQL instances per tenant (or schema-per-tenant
   with hard isolation proof), connection pooling, backup/restore per tenant
   (reuse M22 patterns), migration tooling story.
2. Only start after KV proves the product pattern (metering, dashboard,
   support runbooks).

### Later (NE-0047)
Vector store, durable objects/state, queues/pubsub as products — each needs
its own design prompt; do not bundle.

## Acceptance criteria (per service)

- Isolated, metered, backed-up service with dashboard + API + tests.
- Registry rows updated per service; marketing claims match reality.

## Out of scope

- Multi-region replication for KV/SQL (needs prompt 24 topology first).
