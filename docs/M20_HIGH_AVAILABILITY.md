# M20 High-Availability Assessment

**Verdict: LOCAL ACCEPTANCE PASS; production HA remains unverified.** Local
process-level behavior is verified, but no production high availability, zero
downtime, disaster recovery or customer capacity is claimed.

## What was verified

| Check | Result | What it does not establish |
|---|---|---|
| Two independent API processes | Passed against one identity-verified disposable PostgreSQL database. Registration, organization reads, refresh-token rotation across processes, tenant isolation, database readiness and authenticated metrics worked across instances. | Different hosts, host/network partition handling, sustained load, replica scaling or database HA. |
| Caddy backend health behavior | Passed local harness checks for initial health, unhealthy backend exclusion, recovered backend rejoin and no replay of a POST whose upstream response was lost. | Caddy process/host failover, TLS/public ingress, long-lived connections, production latency or zero downtime. The harness used test backends, not the application instances. |
| Worker/queue recovery | M20.2 reran independent workers, lease expiry, stale-result fencing and real disposable PostgreSQL stop/restart recovery. A stale completion was rejected and one recovered attempt reached SUCCEEDED. | This verifies local process recovery, not PostgreSQL HA, deployed workers or email-provider availability. |
| Monitoring configuration | Compose overlay validation and Prometheus v3.6.0 `promtool check config` passed. | Monitoring services were not started; there is no alert-routing, external monitoring failover or host disk/network coverage. |
| Release manifest | Offline validator tests passed for immutable image and manual rollout/rollback declarations. | No artifact generation/signing, deployment, compatibility enforcement, audit service or automated rollback. |

M20.1 verified real local ClamAV restart and fail-closed recovery; this does
not add scanner HA. M20.2 reproduced P2010 with Prisma adapter metadata
`DatabaseNotReachable`, corrected bounded transient classification, and
verified recovery and fencing. Both complete M20.2 gates passed with no
source changes between them. Each reported API 269/269, Web 11/11,
database-safety 12/12 and release-manifest 4/4, with zero skips; typecheck,
lint and production builds passed. These checks do not demonstrate host,
network, database-primary or proxy-process failover in a deployed topology.

The API processes shared PostgreSQL-backed state without sticky sessions in
the integration check. Their PostgreSQL pool limits are explicit. This
supports a local multi-process deployment shape; it does not establish
unbounded statelessness. Process-local caches, local proxy cache/runtime
state and buffered analytics still require explicit placement or sharing
before the corresponding services can be replicated safely.

## Availability limitations

| Component | Current topology | Availability status |
|---|---|---|
| API | Two production Compose services, same host/network/database. | Process-level readiness and proxy routing tested locally; host failure is a common-mode outage. |
| Caddy | One production Compose service. | Single ingress point; no independent proxy failover verified. |
| PostgreSQL | One Compose primary and one volume. | Single point of failure; no M20 replica promotion/fencing or restore drill. |
| Queue/email worker | Shared PostgreSQL queue, one production Compose worker service. | Durable queue mechanisms exist; no M20 deployment-scale worker placement/recovery test. |
| Custom proxy/cache | Separate runtime is not in production Compose; cache/state is local. | No production replication, cluster-wide consistency or global cache claim. |
| ClamAV | Local Compose now bootstraps signatures and health-gates one scanner; API/worker readiness report scanner loss, and attachment handling fails closed. Production Compose has one internal scanner instance. | Scanner replication/failover, independent signature storage, capacity and production operation remain unverified; this remains a support-workflow single point of failure. |
| Monitoring | Optional Prometheus/Grafana overlay. | Local configuration only; collector/host failure and alert delivery are untested. |

No recovery-time objective or recovery-point objective has been defined or
verified. There is no M20 evidence of PostgreSQL replication lag, automated
promotion, backup consistency, point-in-time recovery, restore time, loss
limits, split-brain prevention or multi-region disaster recovery. Automatic
database failover must not be added without fencing and a tested recovery
procedure.

## Future acceptance criteria

Before calling a deployment highly available:

1. Place API and ingress replicas in independent failure domains and test
   process, host, network and configuration failures while recording request
   outcomes and recovery times.
2. Define database replication, fencing, promotion and client reconnection
   policies. Test primary loss, network partitions, replication lag, recovery
   and backup restore against explicit RPO/RTO objectives.
3. Demonstrate workers on independent hosts with bounded concurrency,
   idempotent handlers, lease fencing, graceful shutdown, retries and recovery
   under database and provider interruption.
4. Replicate and acknowledge proxy configuration per runtime instance; define
   cache/object storage consistency and invalidation behavior.
5. Make monitoring and alert delivery external to the monitored failure
   domain. Test loss of a collector and secret rotation.
6. Exercise a manually approved immutable-image rollout and rollback with
   migration compatibility, health gating, connection draining and an audit
   trail.
7. Measure the actual workload, bottlenecks and cost at each scale step.
   Design the 50–70 million target only after this evidence exists.

No public deployment or zero-downtime claim is made by this milestone.
