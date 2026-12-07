# M20 Infrastructure Architecture

**Status: PASS — M20.2 local acceptance gates passed; production availability
and deployment are not established.** The 50–70 million customer figure is a
long-term design target, not a measured or supported capacity claim.

## Current architecture

The repository is a Node.js/TypeScript API and Next.js web application using
PostgreSQL through Prisma. The production Compose topology now describes two
API containers, a web container, one Caddy proxy, one PostgreSQL container and
one persistent-queue worker. The API containers share PostgreSQL and have
separate instance IDs and bounded pools. This is a useful local multi-process
topology, but a single Compose host, database, proxy and storage domain remain
failure domains.

| Area | Existing behavior and M20 change | Remaining constraint |
|---|---|---|
| API and authentication | API processes identify themselves in health responses; persisted authentication, refresh-token and tenant state is shared through PostgreSQL. Readiness is distinct from liveness and becomes unavailable while draining. | No deployed multi-host fleet, shared external session cache or measured horizontal capacity. |
| Database access | API and worker use explicit pool bounds and application names. Defaults are 10 connections per API and 5 per worker; production Compose has two APIs and one worker. | Sum all process maxima, migrations and operational clients against PostgreSQL capacity. There is no pooler, replica routing, automatic failover or M20 backup/restore proof. |
| Rate limits and jobs | Existing rate-limit state, queue jobs, leases and worker heartbeats are coordinated through PostgreSQL rather than a process-local correctness lock. | PostgreSQL remains a shared single point of failure; queue throughput and connection limits need workload-specific testing. |
| Proxy | Production Caddy config has two API upstreams, active `/health/ready` checks, round-robin selection and no configured retry window. | Caddy is one process. The separate custom proxy runtime, its local cache and synchronization directory are not deployed in production Compose and are not replicated by this change. |
| Email and attachments | Existing M18 queue/email worker is shared through the persistent queue. M20.1 adds a signature-bootstrap service, health-gated ClamAV service and explicit scanner-aware API/worker readiness. | The Compose topology still has one scanner instance and one signature volume; public deployment, scanner HA and external operation are unverified. |
| Monitoring | Optional Prometheus/Grafana overlay scrapes protected API/worker metrics, probes API/worker/Caddy ingress and ClamAV health, provisions Prometheus alert rules, and uses node_exporter for host resources. API metrics cover request rate/latency/errors, DB pool/readiness, queue/attempts/workers, email outcomes, persisted proxy traffic/origin/purge state, bounded persisted security event counts, scanner readiness and optional in-process authoritative DNS state. | No configured alert notification receiver, central logs/tracing, direct Caddy traffic counters, deployed custom-proxy/CDN telemetry, public DNS/provider checks or external monitor failover. Host resource collection observes only the Compose host. See [M21 observability](M21_OBSERVABILITY.md). |
| Deployment | An offline release-manifest validator requires immutable image digests, declared expand/contract compatibility and manual health-gated rollout/rollback fields. | It does not build/sign artifacts, perform a rollout, coordinate migrations across hosts or execute rollback. Compose still builds mutable `node:22-alpine` and `postgres:17-alpine` tags. |

API shutdown marks readiness as draining, waits `SERVER_DRAIN_DELAY_MS`
(default 3 seconds), then closes Fastify and the database pool. Worker readiness
requires both a running queue heartbeat and ClamAV PING readiness. API readiness
requires PostgreSQL and a ClamAV PING response. Metrics require a bearer token; the
monitoring overlay does not publish API metrics to the host, and Prometheus and
Grafana host ports bind to loopback.

## M20.1 ClamAV lifecycle reliability

The M20 Gate #1 failure was caused by a test/runtime boundary mismatch: the
host-run support integration targets `127.0.0.1:3310`, while the Compose
scanner was only reachable on its private Compose network, had no loopback
port mapping, and was not started by the gate. The final failed scanner
container's exit logs were not retained, so its specific exit cause remains
unknown. Separate earlier diagnostics did record an OOM-killed scanner with a
1.5 GiB limit. In M20.1, the first clean bootstrap attempt failed for a
different, directly observed reason: the read-only container had no writable
`/run/clamav`; adding bounded tmpfs mounts fixed it.

Development Compose now runs an isolated `freshclam` bootstrap before clamd,
uses genuine signature downloads, exposes scanner TCP only on loopback for
host-run integration tests, and applies a 2 GiB memory ceiling (the prior
1.5 GiB limit was observed to OOM). The production Compose topology includes
the same bootstrap/scanner services on its private network and does not
publish port 3310. Both services retain read-only roots, dropped capabilities,
bounded tmpfs, process limits and persistent signature storage. If bootstrap
does not complete or clamd fails its health check, dependent API/worker
containers do not start; there is no dependency cycle.

Compose health runs `clamdscan --ping=1 --wait` against a real file, while API
and worker readiness use ClamAV's PING/PONG protocol with a one-second maximum
probe. API readiness reports `attachmentScanner: unavailable` and HTTP 503
when the scanner is unavailable; worker readiness similarly requires scanner
availability. Liveness remains independent. Attachment scans accept only a
complete, exact ClamAV response; only recognized transient socket failures,
timeouts and interrupted connections are retryable. Other protocol/configuration
errors remain inaccessible and are not retried as connection failures.

The guarded M20.1 run used real signatures and returned CLEAN/OK for the
existing PDF fixture and INFECTED/Eicar-Test-Signature for EICAR. Stopping the
scanner produced a fail-closed `clamav_unavailable`; restart restored health
and both scan results. A live API check observed readiness 200 -> 503 -> 200.
The existing support integration additionally verifies persisted quarantine,
authorized clean-file download and tenant isolation. These are local results,
not evidence of a deployed or replicated production scanner.

M20.2 reproduced Prisma `P2010` during an actual PostgreSQL outage. Its
metadata identified the adapter cause as `DatabaseNotReachable`; the bounded
queue retry classifier now recognizes only known transient adapter causes
and wrapped transient SQLSTATEs, while permanent SQL errors remain
non-retryable. Pool logs retain safe PostgreSQL code/syscall metadata. The
restart test now verifies a fresh Prisma connection and system identity after
restart, and asserts one recovery, stale-worker fencing and the final attempt
state. The historical M20.1 log did not retain nested P2010 metadata, so this
is a reproduction of the same failure class, not a claim about unavailable
historical metadata.

The complete M20.2 Gate #1 and immediate unchanged-source Gate #2 both passed:
each reported API 269/269, Web 11/11, database-safety 12/12 and
release-manifest 4/4 with zero skips; typecheck, lint and production builds
passed. Both fresh disposable primary/shadow pairs had all 36 migrations
current and clean guarded schema diffs. The outage recovery, M19 support and
ClamAV checks used real local PostgreSQL/ClamAV services. Earlier failed gate
attempts are retained in the ignored current testing registry. This local
acceptance does not establish deployed availability or production operation.

## Three-server logical target

These are service roles, not a claim that three machines alone provide HA.
Replicas should be placed across independent failure domains and connected over
private, authenticated networks.

1. **Application/API role:** stateless web/API replicas, authentication and
   tenant services. Keep durable user/session/refresh state in shared services;
   allocate a unique instance identity and explicit connection-pool budget to
   every replica.
2. **Data/coordination role:** PostgreSQL primary with a verified replication,
   fencing and recovery design; connection pooling; shared coordination where
   justified; persistent queue state; encrypted backup and tested restore.
   Redis is not currently required for correctness and should be introduced
   only with an explicit use case and failure model.
3. **Proxy/background role:** replicated ingress/proxy nodes, independently
   supervised queue and email workers, security scanning, metrics collection
   and alerting. ClamAV, monitoring and proxy state need independent service
   health and capacity planning.

The placement may change as services are independently scaled. A production
design must avoid making any single VPS, proxy, database, DNS path, storage
volume, monitoring collector or credential store a hidden singleton.

## Single points of failure and growth constraints

| Component | Current failure mode | Future requirement |
|---|---|---|
| PostgreSQL | One primary/container and one storage volume; an outage stops API readiness and shared queue work. | Replication with tested fencing and promotion, connection management, PITR backups, restore drills and explicit RPO/RTO. |
| Caddy ingress | One proxy container and host-published ports. | At least two independently routed ingress nodes or an external HA load balancer; health-aware membership and certificate/config distribution. |
| API host | Current Compose API replicas share one host and network. | Place replicas across hosts/fault domains and test node loss, not merely process loss. |
| Queue worker | Queue is durable, but workers depend on PostgreSQL and currently share one deployment host. | Multiple independent workers, bounded concurrency, capacity/lease monitoring and recovery tests on the deployed topology. |
| Proxy/cache state | Custom proxy cache and some runtime state are local; aggregate analytics may buffer before persistence. | Shared/object storage or explicit cache affinity/invalidation; per-node runtime acknowledgements and recovery. |
| ClamAV and monitoring | Not included as replicated production services. | Isolated, resource-limited replicas, monitoring of their own availability, and fail-closed attachment handling. |
| Deployment/migrations | Compose migration service is a single-stack mechanism, not a cross-host coordinator. | One audited migration coordinator, compatibility policy and rollback-safe expand/contract rollout. |

## Local evidence and capacity

The M20 two-process integration test ran two independent API processes against
one guarded disposable PostgreSQL database. It verified registration on one
process, organization access and refresh-token use across processes, tenant
isolation, database readiness and protected metrics. The local Caddy harness
verified unhealthy-backend exclusion, backend rejoin and that a POST whose
response was lost was not replayed. Those are local behavior checks, not a
multi-host outage exercise.

No M20 throughput, saturation, network, storage-growth or multi-server
benchmark was run. Historical M16/M17 fixture measurements remain scoped to
their documented workloads and are not extrapolated. The 50–70 million target
requires measured workload models, database partitioning/sharding design,
network/CDN capacity, queue and storage budgets, cost modeling and staged
failure/load tests before any capacity statement.

See [M20 deployment guide](M20_DEPLOYMENT_GUIDE.md) and
[M20 high-availability assessment](M20_HIGH_AVAILABILITY.md).
