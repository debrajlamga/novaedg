# Architecture — NOVAEDGE

## Architectural approach
Start with a modular monolith for core application services plus a separate background worker and a separately controlled proxy/DNS integration layer. Avoid premature microservices. Split services only when load, security boundary, team ownership, or operational needs justify it.

## Implemented stack (synced 2026-12-13)

The original recommendation below was superseded during M2/M8 implementation.
Actual stack in this repository:

- Monorepo: npm workspaces (`apps/api`, `apps/web`, `apps/migration` stub)
- Web: Next.js 16 + React 19 + TypeScript (custom CSS design system, no Tailwind/shadcn)
- API: Fastify 5 + TypeScript strict + Zod validation + OpenAPI (Swagger UI)
- DB: PostgreSQL 17; Prisma 7 migrations (58 migrations, 154 models)
- Queue: PostgreSQL-backed persistent job queue with leases (no Redis/BullMQ;
  intentional — see Phase 6 risk register)
- Worker: TypeScript worker process in `apps/api/src/worker.ts` (domain monitor,
  proxy sync, origin health, TLS, persistent queue, email/support jobs)
- Proxy layer: native TypeScript reverse proxy (`proxy-runtime.ts`) with
  versioned config snapshots, atomic runtime sync, cache and Origin Shield;
  Caddy fronts production topology
- DNS: native authoritative DNS server + DNSSEC signing (P-256, AES-GCM key
  encryption); no external provider adapter in production path
- TLS: ACME lifecycle with encrypted key storage/rotation; public issuance
  remains externally unverified
- Storage: native object store + storage nodes with replication; optional
  S3-compatible adapter for shared cache tier only
- Observability: structured logs, Prometheus metrics, Grafana dashboards,
  host metrics and alerting (local)
- CI: GitHub Actions (`.github/workflows/ci.yml`)
- Runtime: native systemd units (`deploy/systemd/`) with system PostgreSQL/
  ClamAV and native Caddy; no container runtime (removed 2026-12-13)

## Monorepo (actual)
apps/
  web/       Next.js public site and customer dashboard
  api/       Fastify API + worker + proxy + SMTP + storage-node processes
  migration/ Migration-only workspace stub (no runtime code)
monitoring/  Prometheus, Grafana, blackbox exporter, alert rules
backup/      PostgreSQL backup/restore tooling
docs/        architecture, decisions, security, API, deployment, status, tasks

## Request flow
Browser/mobile client → edge/reverse proxy → web/API → auth & authorization → application service → database or provider adapter. Long-running jobs are enqueued to the PostgreSQL persistent queue; worker executes with leases, retries, backoff, idempotency and job visibility. Provider credentials are server-side only.

## Module boundaries
- Identity: user, sessions, verification, MFA.
- Organizations: workspaces, memberships, roles.
- Sites: domain lifecycle, verification.
- DNS: provider adapters, record operations, synchronization.
- Certificates: certificate metadata, ACME operations, renewals.
- Proxy: origin configuration, proxy rules, health and safe reload.
- Security: firewall/rate rules, event handling.
- Analytics: ingest, aggregate, query, retention.
- Billing: plans, entitlements, payment adapter, webhook processing.
- Admin: privileged operations, support and audit.
- Notifications: email and in-app.
- Operations: jobs, metrics, alerts, backups.

## Tenant isolation
Every tenant-owned entity references organization/workspace. Backend derives permitted org IDs from authenticated membership; never trusts arbitrary client org ID. Enforce authorization at API/service boundary and database constraints. Consider PostgreSQL RLS for defense in depth. Tests must attempt cross-tenant access.

## Data design (initial)
Users, sessions, organizations, memberships, invitations, websites, domain verification challenges, DNS zones/records/provider credentials (encrypted), certificate metadata, proxy origins/config versions, security rules, usage aggregates, analytics events (privacy-minimized), subscriptions, invoices, API keys, audit logs, notifications, tickets, system integration configuration, background job metadata.

## DNS adapter
Define provider interface; initial provider must be selected based on API access, reliability, pricing and user setup. Adapter must implement capabilities and record supported types. Do not expose credentials. Add test adapter only for automated tests/demo; visibly distinguish it from production integrations.

## Proxy safety
Origin configuration is high-risk. Validate hostnames, resolve at connection time, reject private/reserved/loopback/link-local/multicast/metadata ranges by default for IPv4 and IPv6. Guard redirects and re-resolutions. Avoid shell injection; do not pass raw user values into shell/config templates. Generate constrained config, validate with proxy binary, reload safely, retain previous version for rollback, and log change metadata without secrets.

## Background processing
Queues for domain verification, DNS sync, propagation sampling, certificate issue/renew, proxy config validate/deploy, analytics aggregation, billing reconciliation, email and cleanup. Use idempotency keys, retries/backoff, dead-letter/failure visibility, concurrency controls and timeouts.

## Environments
Local → CI → staging → production. Separate database, secrets, provider credentials, domains, billing mode and telemetry per environment. Never use production secrets or real billing in local test environments.

## Initial deployment model
Start with a documented, small, secure staging deployment. Production should use separate services where warranted, managed PostgreSQL if practical, backups, monitoring, restricted admin access and tested rollback. Do not use a single VM as if it provides global CDN/DDoS capacity. Network design, sizing and cloud costs must be reviewed before production.

> Original recommendation (superseded): pnpm/Turborepo, NestJS, Redis+BullMQ,
> Nginx/HAProxy, provider DNS adapter, S3 storage. Kept for history; do not
> implement against this paragraph.
