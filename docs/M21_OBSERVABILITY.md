# M21 Production Observability & Monitoring Foundation

**Status: local monitoring foundation implemented; production deployment,
notification delivery, external provider telemetry, and high availability are
not established.** No production service was started or changed.

## Collected signals

The optional Prometheus/Grafana overlay reuses NOVAEDGE's protected API and
worker metrics endpoint. Application metrics are collected only when the
metrics endpoint is enabled and authorized with the shared bearer token.
Database-backed collectors return an explicit success gauge and log bounded,
redacted failure metadata rather than taking down customer-facing request
handling.

| Signal | Actual source |
|---|---|
| API requests, status classes and latency | Fastify request/response hooks; route templates and bounded method/status labels |
| Process CPU/memory and Node.js runtime | Prometheus Node.js client default collectors |
| PostgreSQL availability, pool state and connections | Readiness query, pg pool state and current-database `pg_stat_activity` |
| Queue depth, oldest queued age, worker heartbeat and recent attempts | Persistent PostgreSQL job/attempt and worker heartbeat records |
| Email queue states and recent delivery attempts | Persisted email messages and delivery attempts |
| Support-ticket backlog and recent SLA events | Persisted support ticket status and support SLA event tables |
| Proxy/cache response classes | Existing persisted `ProxyTrafficMinute` aggregates, queried over a five-minute window |
| Origin health and cache purge outcomes | Existing persisted origin health and purge request state |
| WAF, firewall, rate-limit and DDoS events | Existing persisted event tables; only bounded source categories and counts are exported |
| Attachment scanner health | Bounded ClamAV PING/PONG probe performed during collection |
| Authoritative DNS runtime | Listener state and process-local counters, exported only when that listener is enabled |
| Host CPU, memory, filesystem and network | Optional node_exporter with host paths mounted read-only |
| API, worker, ingress and scanner probes | Internal blackbox-exporter probes; ingress is reached through the Caddy service's private-network alias |

No organization IDs, customer hostnames, request paths, source addresses,
email addresses, credentials or per-tenant labels are exported. Repeated API
processes may scrape the same persisted database aggregates; dashboard
expressions use `max` for these shared snapshot values and `sum` only for
per-process request counters.

## Dashboards and access

Grafana provisions the NOVAEDGE service-operations dashboard from
`monitoring/grafana/dashboards/novaedge-overview.json`. It covers API error
ratio/latency, readiness and ingress, proxy cache/response analytics, database,
queue/worker, email, origin and purge status, security events, DNS listener
state, support-ticket status and SLA events, collector health, host resources,
and (when the optional M22 backup agent is enabled) backup age/duration,
encrypted WAL backlog and isolated base/PITR restore-test status.

The optional Compose overlay disables anonymous Grafana access and signup,
requires an administrator password, and binds Grafana and Prometheus host
ports to loopback. Keep them behind an authenticated operator access path;
do not publish these ports. API and worker metrics require the bearer token
stored in the configured secret file. The Grafana dashboard is operator-only;
customer-facing dashboards and tenant-specific monitoring APIs are not added.

The overlay requires digest-pinned images supplied by the operator:
`PROMETHEUS_IMAGE`, `GRAFANA_IMAGE`, `BLACKBOX_EXPORTER_IMAGE` and
`NODE_EXPORTER_IMAGE`. `METRICS_TOKEN_FILE`, `GRAFANA_ADMIN_PASSWORD`, and
`NOVAEDGE_API_DOMAIN` must also be set in the protected deployment
environment. Never put real values in `.env.example` or commit secrets.

## Alerts

Prometheus evaluates `monitoring/alerts.yml`. Rules include stable `severity`
and `source` labels, a concise summary, an actionable description and
Prometheus' firing timestamp. Conditions cover unavailable API/ingress,
failed readiness/database/scanner probes, repeated API errors, high API
latency, missing workers, queue backlog/age, failed email delivery, unhealthy
origins, failed purges, enabled authoritative DNS listener failure, elevated
security event volume, collector errors, host disk/memory pressure, and backup
agent/storage/WAL/restore failures when M22 is enabled.

Thresholds are conservative starting values and need workload-specific tuning
before operations use. Prometheus stores and displays firing alert state; no
Alertmanager receiver, paging destination, email alert transport, or
notification delivery is configured. A configured and tested on-call route is
required before alerts can be considered operationally delivered.

## Boundaries and known telemetry gaps

- The custom M8 proxy runtime is not deployed in the M20 production Compose
  topology. Proxy traffic, origin health and purge charts represent real
  persisted NOVAEDGE database records when present; they do not represent
  Caddy request counters or a third-party CDN's global cache.
- Caddy is monitored through an internal HTTPS readiness probe, but direct
  Caddy traffic counters, upstream timing histograms and load-balancer
  selection metrics are not exposed. The Caddy admin API is deliberately not
  opened to the monitoring network because it can change proxy configuration.
- Scanner probes verify the same ClamAV PING/PONG operation used by API and
  worker readiness. The separate TCP probe only verifies reachability and is
  not a substitute for application health.
- Authoritative DNS metrics describe the optional in-process listener only.
  Public DNS delegation, resolver reachability, DNS provider health and
  external authoritative-service availability are not tested.
- Email metrics represent persisted NOVAEDGE queue outcomes, not inbound SMTP,
  public MX reachability, inbox placement, bounce/complaint feeds or
  third-party delivery-provider status.
- Security metrics represent persisted application-level detector events.
  They do not measure host firewall/kernel counters, upstream DDoS scrubbing,
  external WAF/CDN events, L3/L4 attacks or a provider's rate limits.
- node_exporter observes the single Docker host where the overlay runs. This
  does not aggregate multiple hosts, container-level usage, disk durability,
  or network/provider telemetry.
- Centralized logs, tracing, deploy/change events, incident timelines,
  postmortem workflows and alert notification routing remain unimplemented.

## Local verification and operations

The M21 acceptance checks use a uniquely named, guarded disposable PostgreSQL
test database when an integration database is required. They must never use
`novaedge_m2_dev`; no schema migration is required for these metrics.

Validate the Grafana JSON and monitoring YAML before deployment. If Docker
Compose and Prometheus `promtool` are available, also validate the merged
production/monitoring Compose configuration and alert rules. Do not start the
production Compose stack as a validation shortcut. Local test results and
configuration validation do not establish that Prometheus/Grafana were
deployed or that alerts reached an operator.
