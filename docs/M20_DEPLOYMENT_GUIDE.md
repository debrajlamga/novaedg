# M20 Deployment Guide

**Status: design and local verification only. No public deployment was
performed.** This guide describes guarded operator procedures and current
limitations; it does not automate or authorize deployment.

## Local topology and configuration

`docker-compose.production.yml` describes API instances `api` and `api-2`,
web, Caddy, a PostgreSQL container, a one-shot migration service and a queue
worker. The two API instances use separate instance IDs and bounded PostgreSQL
pools. Caddy health-checks `/health/ready` and routes among the two API
services. In the supplied Compose topology all services still share one host
and one PostgreSQL primary.

Validate Compose without starting services:

```sh
docker compose --env-file .env.example -f docker-compose.production.yml config --quiet
```

The production file has required values that must be supplied through a
protected environment-specific configuration. Do not copy `.env.example`
placeholders into a public deployment. Never commit secrets, print secret
values, or pass SSH credentials through logs.

## ClamAV startup and health

The development Compose scanner bootstraps genuine signatures into a
project-scoped named volume before starting clamd. The support integration
tests run on the host and connect to `127.0.0.1:3310`; only the development
Compose service publishes that port, bound to loopback. Before running support
integration or full acceptance checks, start a uniquely named scanner project:

```sh
docker compose --env-file .env.example -p m20local_a1b2c3d4 -f compose.yaml up -d --wait --wait-timeout 600 clamav
docker compose --env-file .env.example -p m20local_a1b2c3d4 -f compose.yaml logs clamav-bootstrap clamav
```

Choose a new project identifier for each disposable run and verify the
container/volume labels before cleanup. A failed bootstrap prevents clamd from
starting; do not skip the bootstrap or treat an open port as readiness. The
Compose health check uses clamd's ping-and-scan command. API and queue-worker
readiness also issue a bounded PING/PONG probe; scanner failure makes those
readiness checks return 503 while liveness remains available. Attachment
results stay unavailable unless a complete ClamAV scan response is received.

The scanner has a 1 GiB CPU quota, 2 GiB memory ceiling, process limit, dropped
capabilities, read-only root filesystem and bounded tmpfs. The earlier 1.5
GiB limit was observed to OOM; a healthy M20.1 local instance used about
949 MiB at observation time. That is not a peak-memory or production capacity
measurement. Production Compose uses the internal `clamav` service name and
does not publish its port; no production deployment or scanner replication
was performed.

## Optional internal monitoring overlay

The overlay in `monitoring/compose.yml` enables authenticated metrics on both
API processes and the worker and provisions Prometheus, Grafana,
blackbox_exporter and node_exporter. It adds protected readiness and ingress
probes, host-level resource collection and Prometheus alert rules. Before
using it, provide:

- `METRICS_TOKEN_FILE`: absolute path to a protected file containing a
  32–256-character URL-safe bearer token.
- `PROMETHEUS_IMAGE`, `GRAFANA_IMAGE`, `BLACKBOX_EXPORTER_IMAGE` and
  `NODE_EXPORTER_IMAGE`: immutable digest-pinned images.
- `GRAFANA_ADMIN_PASSWORD`: injected from a secret store.
- `NOVAEDGE_API_DOMAIN`: the API hostname already configured for Caddy.

Prometheus and Grafana are bound to `127.0.0.1:9091` and `127.0.0.1:3005`;
they are not intended to be exposed directly to the public Internet. API and
worker metrics bind on their internal network and require the bearer token.
Grafana anonymous access and signup are disabled. The host exporter mounts
`/proc`, `/sys` and `/` read-only and stays on the internal network. See
[M21 observability](M21_OBSERVABILITY.md) for signal provenance, alert
thresholds and telemetry gaps.

Prometheus evaluates the rules in `monitoring/alerts.yml` and displays firing
state, severity, source and actionable annotations. No Alertmanager receiver
or notification destination is configured. The services are optional and
must be validated without starting the production Compose stack. Local
configuration checks are not production deployment or alert-delivery
evidence.

## Release, migration, rollout and rollback

`apps/api/scripts/release-manifest.mjs` supports offline validation:

```sh
node apps/api/scripts/release-manifest.mjs validate <manifest.json>
```

The validator requires complete lowercase source commit identity,
digest-pinned API/web/worker/edge-proxy images, a declared
expand/contract-compatible migration range, manual rollout and rollback, a
readiness path and a bounded drain delay. It validates declarations only; no
release artifact was generated and no deploy or rollback automation exists.

For a future controlled deployment:

1. Build and verify one immutable release artifact in a trusted CI process;
   record its source commit and image digests. Inject environment-specific
   secrets separately.
2. Review migration compatibility against both the currently running and
   candidate versions. Use expand/contract changes; run migrations once through
   an audited, explicitly authorized coordinator, not independently on every
   application host.
3. Deploy one application instance at a time only after health checks and
   draining behavior are proven on the actual topology. Confirm enough healthy
   capacity remains before each manual step.
4. Verify `/health/live`, `/health/ready`, instance identity, authenticated
   metrics, queue health and representative application behavior before
   proceeding to another node.
5. Roll back only to a recorded immutable release after checking database
   compatibility. Rollback requires operator approval; the manifest rejects
   automatic rollback.

These steps are a future operational procedure, not implemented rollout
automation. The current Compose migration service defaults to unauthorized
production migration settings; do not enable it without the repository's
explicit production identity and authorization safeguards. Running separate
Compose stacks on several hosts is not a migration coordination strategy.

## Shutdown and health behavior

API liveness is separate from readiness. Readiness includes PostgreSQL and
scanner availability and becomes unhealthy during drain. Worker readiness
includes queue heartbeat and scanner availability. `SERVER_DRAIN_DELAY_MS`
defaults to 3000 ms; tune it against actual upstream health detection and
request duration. API shutdown closes its HTTP server and PostgreSQL pool.
Worker readiness does not claim that email, DNS or all other downstream
providers are healthy.

Caddy's production configuration probes each API every two seconds with a
one-second timeout and one failed check. Its retry window is disabled. Local
Caddy tests verified failover/rejoin and no replay of a POST with a lost
response. No public deployment, TLS issuance, long-lived connection draining
or zero-downtime rollout was tested.

## Rollback, recovery and known blockers

- PostgreSQL remains a single primary with no M20 replication/failover,
  connection pooler, backup restore or PITR evidence.
- Compose uses mutable base image tags; production release image digests are
  not yet generated or consumed by the deployment files.
- The release manifest is not signed or stored in an audit service.
- Cross-host migration coordination, release compatibility enforcement and
  automated health-gated rollout/rollback are absent.
- Caddy, ClamAV, monitoring and the custom proxy runtime have no verified
  production replication or recovery.
- No remote deployment, public VPS, firewall, SSH or system configuration was
  changed.

Do not treat local Compose validation, a manifest validator or test
acknowledgements as public runtime evidence.

## M20.2 acceptance status

Real local ClamAV bootstrap, clean/EICAR scanning, outage fail-closed behavior,
restart recovery and scanner-aware API readiness were verified. M20.2
reproduced the queue recovery failure as Prisma `P2010` with adapter cause
`DatabaseNotReachable`, added bounded transient classification and verified
worker lease recovery/fencing against a real PostgreSQL stop/restart. The
historical failed M20.1 log contains only the P2010 code, not the nested
adapter metadata.

Both complete M20.2 gates passed without source changes between them. Each
reported API 269/269, Web 11/11, database-safety 12/12 and release-manifest
4/4 with zero skips; typecheck, lint and production builds passed. Independent
guarded primary/shadow pairs had 36 migrations current and clean schema
diffs. The logs, failed attempts, identities and focused ClamAV/M19/M20
evidence are in the Git-ignored `.m16-local/current-m20/` registry. These are
local verification results only; do not interpret them as production scanner
operation, multi-host HA or deployment authorization.
