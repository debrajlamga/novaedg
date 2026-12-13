import { createServer, type Server } from "node:http";
import { timingSafeEqual } from "node:crypto";
import { performance } from "node:perf_hooks";
import {
  collectDefaultMetrics,
  Counter,
  Gauge,
  Histogram,
  Registry,
} from "@prometheus-io/client";
import type { FastifyInstance, FastifyRequest } from "fastify";
import type { PrismaClient } from "./generated/prisma/client.js";
import { getDatabasePoolMetrics } from "./database.js";
import { log } from "./logger.js";

export interface ServiceMetrics {
  readonly registry: Registry;
  observeHttpRequest(
    method: string,
    route: string | undefined,
    statusCode: number,
    durationSeconds: number,
  ): void;
}

export interface MetricsServerOptions {
  readonly host: string;
  readonly port: number;
  readonly token: string;
  readonly service: string;
  readonly instanceId: string;
}

export interface RuntimeHealthMetrics {
  readonly storageHealth?: () => Promise<{
    readonly available: boolean | null;
    readonly utilizationPercent: number | null;
    readonly usedBytes: number | null;
    readonly corruptObjects: number | null;
    readonly missingObjects: number | null;
    readonly interruptedMultipart: number | null;
  }>;
  readonly hostMetrics?: () => Promise<{
    readonly cpuPercent: number | null;
    readonly memoryPercent: number | null;
    readonly diskPercent: number | null;
    readonly containerMemoryPercent: number | null;
    readonly processCpuPercent: number | null;
    readonly processRssBytes: number | null;
    readonly collectionLagMinutes: number | null;
  }>;
  readonly attachmentScannerReady: () => Promise<boolean>;
  readonly authoritativeDnsStatus: () => {
    readonly listening: boolean;
    readonly queryCount: number;
    readonly refusedPacketCount: number;
    readonly malformedPacketCount: number;
    readonly rateLimitedPacketCount: number;
  } | null;
}

const knownMethods = new Set([
  "GET",
  "HEAD",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "OPTIONS",
]);

export function createServiceMetrics(
  service: string,
  instanceId: string,
  prisma: PrismaClient,
  runtimeHealth: RuntimeHealthMetrics,
): ServiceMetrics {
  const registry = new Registry();
  registry.setDefaultLabels({ service, instance_id: instanceId });
  collectDefaultMetrics({ register: registry, prefix: "novaedge_" });

  const collectorHealth = new Gauge({
    name: "novaedge_metrics_collector_success",
    help: "Whether the latest database-backed metrics collection succeeded.",
    labelNames: ["collector"],
    registers: [registry],
  });
  const lastCollectorErrorLog = new Map<string, number>();
  const collectSafely = async (
    collector: string,
    collect: () => Promise<void>,
  ): Promise<void> => {
    try {
      await collect();
      collectorHealth.set({ collector }, 1);
    } catch (error) {
      collectorHealth.set({ collector }, 0);
      const now = Date.now();
      const lastLoggedAt = lastCollectorErrorLog.get(collector) ?? 0;
      if (now - lastLoggedAt >= 60_000) {
        lastCollectorErrorLog.set(collector, now);
        log("error", "Prometheus metrics collector failed", {
          service,
          instanceId,
          collector,
          errorType: error instanceof Error ? error.name : "UnknownError",
        });
      }
    }
  };

  const requests = new Counter({
    name: "novaedge_http_requests_total",
    help: "Completed HTTP requests served by this process.",
    labelNames: ["method", "route", "status_class"],
    registers: [registry],
  });
  const duration = new Histogram({
    name: "novaedge_http_request_duration_seconds",
    help: "HTTP request duration in seconds.",
    labelNames: ["method", "route"],
    buckets: [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10],
    registers: [registry],
  });
  new Gauge({
    name: "novaedge_database_pool_connections",
    help: "PostgreSQL connections held by this process pool.",
    labelNames: ["state"],
    registers: [registry],
    collect() {
      const current = getDatabasePoolMetrics(prisma);
      if (!current) return;
      this.set({ state: "max" }, current.max);
      this.set({ state: "total" }, current.total);
      this.set({ state: "idle" }, current.idle);
      this.set({ state: "waiting" }, current.waiting);
    },
  });
  new Gauge({
    name: "novaedge_database_connections",
    help: "PostgreSQL client connections for the current database by state.",
    labelNames: ["state"],
    registers: [registry],
    async collect() {
      this.reset();
      await collectSafely("database_connections", async () => {
        const rows = await prisma.$queryRaw<
          { state: string | null; total: bigint }[]
        >`SELECT state, COUNT(*)::bigint AS total
          FROM pg_stat_activity
          WHERE datname = current_database() AND backend_type = 'client backend'
          GROUP BY state`;
        for (const row of rows) {
          const state = row.state && row.state.length <= 32 ? row.state : "other";
          this.set({ state }, Number(row.total));
        }
      });
    },
  });
  const databaseQueryDuration = new Gauge({
    name: "novaedge_database_probe_duration_seconds",
    help: "Duration of the latest successful database probe.",
    registers: [registry],
  });
  new Gauge({
    name: "novaedge_database_ready",
    help: "Whether the process can complete a database readiness query.",
    registers: [registry],
    async collect() {
      this.set(0);
      databaseQueryDuration.set(0);
      await collectSafely("database_readiness", async () => {
        const startedAt = performance.now();
        await prisma.$queryRaw`SELECT 1`;
        this.set(1);
        databaseQueryDuration.set(
          Math.max(0, performance.now() - startedAt) / 1_000,
        );
      });
    },
  });
  new Gauge({
    name: "novaedge_queue_jobs",
    help: "Persistent queue jobs by status.",
    labelNames: ["status"],
    registers: [registry],
    async collect() {
      this.reset();
      await collectSafely("queue_jobs", async () => {
        const rows = await prisma.persistentJob.groupBy({
          by: ["status"],
          _count: { _all: true },
        });
        for (const row of rows) {
          this.set({ status: row.status }, row._count._all);
        }
      });
    },
  });
  new Gauge({
    name: "novaedge_proxy_origins",
    help: "Enabled proxy origins by persisted health state.",
    labelNames: ["state"],
    registers: [registry],
    async collect() {
      this.reset();
      await collectSafely("proxy_origin_health", async () => {
        const rows = await prisma.proxyOrigin.groupBy({
          by: ["healthStatus"],
          where: { enabled: true, removedAt: null },
          _count: { _all: true },
        });
        for (const row of rows) {
          this.set({ state: row.healthStatus }, row._count._all);
        }
      });
    },
  });
  new Gauge({
    name: "novaedge_queue_oldest_queued_job_age_seconds",
    help: "Age of the oldest queued persistent job.",
    registers: [registry],
    async collect() {
      this.set(0);
      await collectSafely("queue_oldest_job", async () => {
        const oldest = await prisma.persistentJob.findFirst({
          where: { status: "QUEUED" },
          orderBy: { createdAt: "asc" },
          select: { createdAt: true },
        });
        this.set(
          oldest
            ? Math.max(0, (Date.now() - oldest.createdAt.getTime()) / 1_000)
            : 0,
        );
      });
    },
  });
  new Gauge({
    name: "novaedge_queue_workers",
    help: "Queue workers with a recent running heartbeat.",
    labelNames: ["state"],
    registers: [registry],
    async collect() {
      this.reset();
      await collectSafely("queue_workers", async () => {
        const recentSince = new Date(Date.now() - 3 * 60_000);
        const [running, active] = await Promise.all([
          prisma.queueWorkerHeartbeat.count({
            where: {
              status: "RUNNING",
              lastHeartbeatAt: { gte: recentSince },
            },
          }),
          prisma.queueWorkerHeartbeat.aggregate({
            where: {
              status: "RUNNING",
              lastHeartbeatAt: { gte: recentSince },
            },
            _sum: { activeJobs: true },
          }),
        ]);
        this.set({ state: "running" }, running);
        this.set({ state: "active_jobs" }, active._sum.activeJobs ?? 0);
      });
    },
  });
  new Gauge({
    name: "novaedge_email_messages",
    help: "Persisted email messages by delivery status.",
    labelNames: ["status"],
    registers: [registry],
    async collect() {
      this.reset();
      await collectSafely("email_messages", async () => {
        const rows = await prisma.emailMessage.groupBy({
          by: ["status"],
          _count: { _all: true },
        });
        for (const row of rows) {
          this.set({ status: row.status }, row._count._all);
        }
      });
    },
  });
  new Gauge({
    name: "novaedge_support_tickets",
    help: "Persisted support tickets by status.",
    labelNames: ["status"],
    registers: [registry],
    async collect() {
      this.reset();
      await collectSafely("support_tickets", async () => {
        const rows = await prisma.supportTicket.groupBy({
          by: ["status"],
          _count: { _all: true },
        });
        for (const row of rows) {
          this.set({ status: row.status }, row._count._all);
        }
      });
    },
  });
  new Gauge({
    name: "novaedge_support_sla_events_recent",
    help: "Support SLA events recorded in the last 15 minutes by event type.",
    labelNames: ["type"],
    registers: [registry],
    async collect() {
      this.reset();
      await collectSafely("support_sla_events", async () => {
        const rows = await prisma.supportSlaEvent.groupBy({
          by: ["type"],
          where: { recordedAt: { gte: new Date(Date.now() - 15 * 60_000) } },
          _count: { _all: true },
        });
        for (const row of rows) {
          this.set({ type: row.type }, row._count._all);
        }
      });
    },
  });
  new Gauge({
    name: "novaedge_queue_attempts_recent",
    help: "Persistent job attempts started during the last 15 minutes by outcome.",
    labelNames: ["status"],
    registers: [registry],
    async collect() {
      this.reset();
      await collectSafely("queue_attempts", async () => {
        const rows = await prisma.$queryRaw<
          { status: string; total: bigint }[]
        >`SELECT status::text, COUNT(*)::bigint AS total
          FROM "PersistentJobAttempt"
          WHERE "startedAt" >= NOW() - INTERVAL '15 minutes'
          GROUP BY status`;
        const knownStatuses = new Set([
          "RUNNING",
          "SUCCEEDED",
          "RETRY_SCHEDULED",
          "FAILED",
          "DEAD_LETTER",
          "LEASE_EXPIRED",
          "CANCELLED",
        ]);
        for (const row of rows) {
          this.set(
            { status: knownStatuses.has(row.status) ? row.status : "other" },
            Number(row.total),
          );
        }
      });
    },
  });
  new Gauge({
    name: "novaedge_email_delivery_attempts_recent",
    help: "Email delivery attempts started during the last 15 minutes by outcome.",
    labelNames: ["status"],
    registers: [registry],
    async collect() {
      this.reset();
      await collectSafely("email_delivery_attempts", async () => {
        const rows = await prisma.$queryRaw<
          { status: string; total: bigint }[]
        >`SELECT status::text, COUNT(*)::bigint AS total
          FROM "EmailDeliveryAttempt"
          WHERE "createdAt" >= NOW() - INTERVAL '15 minutes'
          GROUP BY status`;
        const knownStatuses = new Set([
          "PROCESSING",
          "ACCEPTED",
          "DEFERRED",
          "BOUNCED",
          "FAILED",
        ]);
        for (const row of rows) {
          this.set(
            { status: knownStatuses.has(row.status) ? row.status : "other" },
            Number(row.total),
          );
        }
      });
    },
  });
  new Gauge({
    name: "novaedge_proxy_cache_purges_recent",
    help: "Persisted cache purge requests created in the last 15 minutes by outcome and scope.",
    labelNames: ["status", "scope"],
    registers: [registry],
    async collect() {
      this.reset();
      await collectSafely("proxy_cache_purges", async () => {
        const rows = await prisma.proxyCachePurgeRequest.groupBy({
          by: ["status", "scope"],
          where: { createdAt: { gte: new Date(Date.now() - 15 * 60_000) } },
          _count: { _all: true },
        });
        for (const row of rows) {
          this.set(
            { status: row.status, scope: row.scope },
            row._count._all,
          );
        }
      });
    },
  });
  new Gauge({
    name: "novaedge_proxy_cache_shared_state",
    help: "Committed shared cache objects, bytes, active fill leases and pending object cleanup.",
    labelNames: ["state"],
    registers: [registry],
    async collect() {
      this.reset();
      await collectSafely("proxy_cache_shared", async () => {
        const now = new Date();
        const [objects, activeLeases, pendingCleanup] = await Promise.all([
          prisma.proxyCacheObject.aggregate({
            _count: { _all: true },
            _sum: { bodyLength: true },
          }),
          prisma.proxyCacheFillLease.count({
            where: { ownerToken: { not: null }, leaseUntil: { gt: now } },
          }),
          prisma.proxyCacheObjectCleanup.count(),
        ]);
        this.set({ state: "objects" }, objects._count._all);
        this.set({ state: "bytes" }, objects._sum.bodyLength ?? 0);
        this.set({ state: "active_fill_leases" }, activeLeases);
        this.set({ state: "pending_cleanup" }, pendingCleanup);
      });
    },
  });
  new Gauge({
    name: "novaedge_proxy_requests_recent",
    help: "Persisted proxy requests in the last five minutes by bounded cache and status classes.",
    labelNames: ["cache_state", "status_class"],
    registers: [registry],
    async collect() {
      this.reset();
      await collectSafely("proxy_traffic", async () => {
        const rows = await prisma.$queryRaw<
          {
            cacheState: string;
            statusClass: string;
            total: bigint;
          }[]
        >`SELECT
            CASE WHEN "cacheStatus" IN ('HIT', 'MISS', 'BYPASS', 'EXPIRED')
              THEN "cacheStatus" ELSE 'OTHER' END AS "cacheState",
            CASE WHEN "statusCode" BETWEEN 100 AND 599
              THEN ("statusCode" / 100)::text || 'xx'
              ELSE 'other' END AS "statusClass",
            COALESCE(SUM("requestCount"), 0)::bigint AS total
          FROM "ProxyTrafficMinute"
          WHERE "bucketAt" >= NOW() - INTERVAL '5 minutes'
          GROUP BY 1, 2`;
        for (const row of rows) {
          this.set(
            { cache_state: row.cacheState, status_class: row.statusClass },
            Number(row.total),
          );
        }
      });
    },
  });
  new Gauge({
    name: "novaedge_security_events_recent",
    help: "Persisted security events in the last five minutes by fixed source category.",
    labelNames: ["category"],
    registers: [registry],
    async collect() {
      this.reset();
      await collectSafely("security_events", async () => {
        const since = new Date(Date.now() - 5 * 60_000);
        const [wafBlocks, firewallBlocks, rateLimits, ddosEvents] =
          await Promise.all([
            prisma.wafSecurityEvent.count({
              where: { createdAt: { gte: since }, action: "BLOCK" },
            }),
            prisma.firewallSecurityEvent.count({
              where: { createdAt: { gte: since }, action: "BLOCK" },
            }),
            prisma.rateLimitEvent.count({
              where: { createdAt: { gte: since }, exceeded: true },
            }),
            prisma.ddosProtectionEvent.count({
              where: { firstSeenAt: { gte: since } },
            }),
          ]);
        this.set({ category: "waf_block" }, wafBlocks);
        this.set({ category: "firewall_block" }, firewallBlocks);
        this.set({ category: "rate_limit" }, rateLimits);
        this.set({ category: "ddos_detection" }, ddosEvents);
      });
    },
  });
  if (runtimeHealth.hostMetrics) {
    const hostGauges: Array<{
      readonly name: string;
      readonly help: string;
      readonly pick: (m: Awaited<ReturnType<NonNullable<RuntimeHealthMetrics["hostMetrics"]>>>) => number | null;
    }> = [
      { name: "novaedge_host_cpu_percent", help: "Host CPU utilization percent (latest persisted sample).", pick: (m) => m.cpuPercent },
      { name: "novaedge_host_memory_percent", help: "Host memory utilization percent (latest persisted sample).", pick: (m) => m.memoryPercent },
      { name: "novaedge_host_disk_percent", help: "Storage filesystem utilization percent (latest persisted sample).", pick: (m) => m.diskPercent },
      { name: "novaedge_container_memory_percent", help: "Container memory utilization percent vs cgroup limit (latest persisted sample).", pick: (m) => m.containerMemoryPercent },
      { name: "novaedge_process_cpu_percent", help: "Process CPU utilization percent (latest persisted sample).", pick: (m) => m.processCpuPercent },
      { name: "novaedge_process_memory_rss_bytes", help: "Process resident set size bytes (latest persisted sample).", pick: (m) => m.processRssBytes },
      { name: "novaedge_host_collection_lag_minutes", help: "Minutes since last successful host metrics collection.", pick: (m) => m.collectionLagMinutes },
    ];
    for (const gauge of hostGauges) {
      new Gauge({
        name: gauge.name,
        help: gauge.help,
        registers: [registry],
        async collect() {
          await collectSafely(gauge.name, async () => {
            const metrics = await runtimeHealth.hostMetrics!();
            const value = gauge.pick(metrics);
            // Unavailable measurements are absent, never fake-zero.
            if (value !== null && Number.isFinite(value)) this.set(value);
          });
        },
      });
    }
  }
  if (runtimeHealth.storageHealth) {
    const storageGauges: Array<{
      readonly name: string;
      readonly help: string;
      readonly pick: (m: Awaited<ReturnType<NonNullable<RuntimeHealthMetrics["storageHealth"]>>>) => number | null;
    }> = [
      { name: "novaedge_storage_available", help: "Native storage availability from latest health snapshot (1=available).", pick: (m) => (m.available === null ? null : m.available ? 1 : 0) },
      { name: "novaedge_storage_utilization_percent", help: "Native storage utilization percent (latest health snapshot).", pick: (m) => m.utilizationPercent },
      { name: "novaedge_storage_used_bytes", help: "Native storage used bytes (latest health snapshot).", pick: (m) => m.usedBytes },
      { name: "novaedge_storage_corrupt_objects", help: "Corrupt native objects (latest health snapshot).", pick: (m) => m.corruptObjects },
      { name: "novaedge_storage_missing_objects", help: "Missing native objects (latest completed integrity scan).", pick: (m) => m.missingObjects },
      { name: "novaedge_storage_interrupted_multipart", help: "Stale INITIATED multipart uploads (latest health snapshot).", pick: (m) => m.interruptedMultipart },
    ];
    for (const gauge of storageGauges) {
      new Gauge({
        name: gauge.name,
        help: gauge.help,
        registers: [registry],
        async collect() {
          await collectSafely(gauge.name, async () => {
            const metrics = await runtimeHealth.storageHealth!();
            const value = gauge.pick(metrics);
            if (value !== null && Number.isFinite(value)) this.set(value);
          });
        },
      });
    }
  }
  new Gauge({
    name: "novaedge_attachment_scanner_ready",
    help: "Whether the attachment scanner completed its bounded readiness probe.",
    registers: [registry],
    async collect() {
      this.set(0);
      await collectSafely("attachment_scanner", async () => {
        this.set(await runtimeHealth.attachmentScannerReady() ? 1 : 0);
      });
    },
  });
  const dnsMetricNames = [
    "listening",
    "queries",
    "refused_packets",
    "malformed_packets",
    "rate_limited_packets",
  ] as const;
  if (runtimeHealth.authoritativeDnsStatus()) {
    for (const metric of dnsMetricNames) {
      new Gauge({
        name: `novaedge_authoritative_dns_${metric}`,
        help: "Authoritative DNS runtime state and process-local counters when the listener is enabled.",
        registers: [registry],
        collect() {
          const status = runtimeHealth.authoritativeDnsStatus();
          if (!status) return;
          const values = {
            listening: status.listening ? 1 : 0,
            queries: status.queryCount,
            refused_packets: status.refusedPacketCount,
            malformed_packets: status.malformedPacketCount,
            rate_limited_packets: status.rateLimitedPacketCount,
          };
          this.set(values[metric]);
        },
      });
    }
  }

  return {
    registry,
    observeHttpRequest(method, route, statusCode, durationSeconds) {
      const safeMethod = knownMethods.has(method) ? method : "OTHER";
      const safeRoute = route && route.length <= 160 ? route : "unmatched";
      const statusClass =
        statusCode >= 100 && statusCode <= 599
          ? `${Math.floor(statusCode / 100)}xx`
          : "other";
      requests.inc({
        method: safeMethod,
        route: safeRoute,
        status_class: statusClass,
      });
      duration.observe(
        { method: safeMethod, route: safeRoute },
        Math.max(0, durationSeconds),
      );
    },
  };
}

const serviceMetrics = new WeakMap<FastifyInstance, ServiceMetrics>();

export function instrumentFastifyServer(
  server: FastifyInstance,
  metrics: ServiceMetrics,
): void {
  const requestStartedAt = new WeakMap<FastifyRequest, bigint>();
  serviceMetrics.set(server, metrics);
  server.addHook("onRequest", async (request) => {
    requestStartedAt.set(request, process.hrtime.bigint());
  });
  server.addHook("onResponse", async (request, reply) => {
    const startedAt = requestStartedAt.get(request);
    if (startedAt === undefined) return;
    const durationSeconds =
      Number(process.hrtime.bigint() - startedAt) / 1_000_000_000;
    metrics.observeHttpRequest(
      request.method,
      request.routeOptions.url,
      reply.statusCode,
      durationSeconds,
    );
  });
}

export function getServiceMetrics(
  server: FastifyInstance,
): ServiceMetrics | null {
  return serviceMetrics.get(server) ?? null;
}

export function startMetricsServer(
  metrics: ServiceMetrics,
  options: MetricsServerOptions,
): Promise<Server> {
  return new Promise((resolve, reject) => {
    const server = createServer((request, response) => {
      if (request.method !== "GET" || request.url !== "/metrics") {
        response.writeHead(404).end();
        return;
      }
      const expected = Buffer.from(`Bearer ${options.token}`);
      const supplied = Buffer.from(request.headers.authorization ?? "");
      if (
        supplied.length !== expected.length ||
        !timingSafeEqual(supplied, expected)
      ) {
        response.writeHead(401, { "WWW-Authenticate": "Bearer" }).end();
        return;
      }
      void metrics.registry.metrics().then(
        (body) => {
          response.writeHead(200, {
            "Content-Type": metrics.registry.contentType,
            "Cache-Control": "no-store",
          });
          response.end(body);
        },
        (error: unknown) => {
          log("error", "Prometheus metrics collection failed", {
            service: options.service,
            instanceId: options.instanceId,
            errorType: error instanceof Error ? error.name : "UnknownError",
          });
          response.writeHead(503, { "Cache-Control": "no-store" }).end();
        },
      );
    });
    server.once("error", reject);
    server.listen(options.port, options.host, () => {
      server.off("error", reject);
      resolve(server);
    });
  });
}

export async function closeMetricsServer(server: Server): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
}
