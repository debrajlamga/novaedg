import { statfs } from "node:fs/promises";
import { cpus, totalmem, freemem } from "node:os";
import type { PrismaClient } from "./generated/prisma/client.js";
import { Prisma } from "./generated/prisma/client.js";
import { getDatabasePoolMetrics } from "./database.js";

/**
 * Phase 6 Step 3 — alert signal catalog.
 *
 * Every signal is computed from real persisted telemetry or live host
 * measurements. A signal that cannot be measured returns
 * `{ available: false }` — the evaluator records it as unavailable and
 * never fabricates a value or fires from invented data.
 */

export type AlertScope = "PLATFORM" | "ORGANIZATION";
export type AlertSeverity = "WARNING" | "CRITICAL";
export type AlertComparator = "GT" | "GTE" | "LT" | "LTE" | "EQ" | "NEQ";

export interface SignalDefinition {
  readonly id: string;
  readonly scope: AlertScope;
  readonly unit: string;
  readonly description: string;
  readonly defaultComparator: AlertComparator;
}

export const ALERT_SIGNALS: readonly SignalDefinition[] = [
  { id: "database_unavailable", scope: "PLATFORM", unit: "bool", description: "Database readiness probe failed (1 = unavailable)", defaultComparator: "EQ" },
  { id: "worker_unavailable", scope: "PLATFORM", unit: "bool", description: "No queue worker heartbeat in the last 3 minutes (1 = unavailable)", defaultComparator: "EQ" },
  { id: "api_process_unavailable", scope: "PLATFORM", unit: "bool", description: "API process loopback /health/live probe failed (1 = unavailable; unavailable when no probe is wired)", defaultComparator: "EQ" },
  { id: "queue_dead_letter_jobs", scope: "PLATFORM", unit: "count", description: "Persistent jobs in DEAD_LETTER status", defaultComparator: "GT" },
  { id: "queue_oldest_age_seconds", scope: "PLATFORM", unit: "seconds", description: "Age of the oldest QUEUED persistent job", defaultComparator: "GT" },
  { id: "email_failed_messages", scope: "PLATFORM", unit: "count", description: "Email messages in FAILED status", defaultComparator: "GT" },
  { id: "email_dead_letter_messages", scope: "PLATFORM", unit: "count", description: "Email messages in DEAD_LETTER-equivalent terminal failure (FAILED older than 1h)", defaultComparator: "GT" },
  { id: "storage_capacity_percent", scope: "PLATFORM", unit: "percent", description: "Native object store used bytes as percent of configured maximum (latest health snapshot; unavailable when storage unconfigured)", defaultComparator: "GT" },
  { id: "storage_corrupt_objects", scope: "PLATFORM", unit: "count", description: "Corrupt objects from latest health snapshot / integrity findings", defaultComparator: "GT" },
  { id: "storage_unavailable", scope: "PLATFORM", unit: "bool", description: "Native storage unavailable in latest health snapshot (1 = unavailable)", defaultComparator: "EQ" },
  { id: "storage_missing_objects", scope: "PLATFORM", unit: "count", description: "Missing native objects from latest integrity scan findings", defaultComparator: "GT" },
  { id: "storage_metadata_mismatches", scope: "PLATFORM", unit: "count", description: "DB↔native metadata mismatches from latest integrity scan findings", defaultComparator: "GT" },
  { id: "storage_interrupted_multipart", scope: "PLATFORM", unit: "count", description: "INITIATED multipart uploads older than 24h (interrupted accumulation)", defaultComparator: "GT" },
  { id: "storage_version_inconsistencies", scope: "PLATFORM", unit: "count", description: "Keys without exactly one latest live version (latest health snapshot)", defaultComparator: "GT" },
  { id: "storage_integrity_scan_stale_minutes", scope: "PLATFORM", unit: "minutes", description: "Minutes since last completed integrity scan (scan freshness)", defaultComparator: "GT" },
  { id: "storage_replication_pending", scope: "PLATFORM", unit: "count", description: "Pending/in-progress customer replication tasks (unavailable when no nodes registered)", defaultComparator: "GT" },
  { id: "storage_replication_dead_letter", scope: "PLATFORM", unit: "count", description: "Dead-letter customer replication tasks", defaultComparator: "GT" },
  { id: "storage_replication_lag_minutes", scope: "PLATFORM", unit: "minutes", description: "Age of oldest pending replication task (replication lag)", defaultComparator: "GT" },
  { id: "storage_nodes_unhealthy", scope: "PLATFORM", unit: "count", description: "Registered storage nodes currently UNHEALTHY", defaultComparator: "GT" },
  { id: "storage_nodes_down", scope: "PLATFORM", unit: "count", description: "Storage nodes at/over the consecutive-failure threshold (confirmed down, Step 7)", defaultComparator: "GT" },
  { id: "storage_recovery_pending", scope: "PLATFORM", unit: "count", description: "Pending/in-progress replica recovery tasks (unavailable when no nodes registered)", defaultComparator: "GT" },
  { id: "storage_recovery_dead_letter", scope: "PLATFORM", unit: "count", description: "Dead-letter replica recovery tasks", defaultComparator: "GT" },
  { id: "storage_recovery_lag_minutes", scope: "PLATFORM", unit: "minutes", description: "Age of oldest pending recovery task (recovery lag)", defaultComparator: "GT" },
  { id: "host_cpu_percent", scope: "PLATFORM", unit: "percent", description: "Host CPU utilization from /proc/stat deltas (Step 4); falls back to load-average estimate, unavailable when neither is measurable", defaultComparator: "GT" },
  { id: "host_memory_percent", scope: "PLATFORM", unit: "percent", description: "Host memory utilization from /proc/meminfo (MemAvailable-based); falls back to os.totalmem/freemem", defaultComparator: "GT" },
  { id: "host_disk_percent", scope: "PLATFORM", unit: "percent", description: "Filesystem utilization of the storage directory (unavailable when storage unconfigured)", defaultComparator: "GT" },
  { id: "host_disk_available_percent", scope: "PLATFORM", unit: "percent", description: "Filesystem available capacity percent of the storage directory (low = disk pressure)", defaultComparator: "LT" },
  { id: "host_swap_percent", scope: "PLATFORM", unit: "percent", description: "Swap utilization from /proc/meminfo (unavailable without swap telemetry)", defaultComparator: "GT" },
  { id: "network_errors_total", scope: "PLATFORM", unit: "count", description: "Total network interface errors+drops from /proc/net/dev (cumulative counters)", defaultComparator: "GT" },
  { id: "container_memory_percent", scope: "PLATFORM", unit: "percent", description: "Container (cgroup) memory utilization vs limit (unavailable without a cgroup limit)", defaultComparator: "GT" },
  { id: "container_cpu_throttled_periods", scope: "PLATFORM", unit: "count", description: "Container CPU throttled periods from cgroup cpu.stat (cumulative)", defaultComparator: "GT" },
  { id: "process_cpu_percent", scope: "PLATFORM", unit: "percent", description: "API process CPU utilization from resourceUsage deltas (latest persisted sample)", defaultComparator: "GT" },
  { id: "process_memory_rss_bytes", scope: "PLATFORM", unit: "bytes", description: "API process resident set size from resourceUsage (latest persisted sample)", defaultComparator: "GT" },
  { id: "host_metrics_stale_minutes", scope: "PLATFORM", unit: "minutes", description: "Minutes since the last successful host-metrics collection (collection failure visibility)", defaultComparator: "GT" },
  { id: "db_pool_waiting", scope: "PLATFORM", unit: "count", description: "PostgreSQL pool connections waiting (process-local; unavailable without a pool)", defaultComparator: "GT" },
  { id: "db_connections_active", scope: "PLATFORM", unit: "count", description: "Active client backends for the current database (pg_stat_activity)", defaultComparator: "GT" },
  { id: "security_events_waf_blocks", scope: "PLATFORM", unit: "count", description: "WAF BLOCK events in the last 5 minutes (all tenants)", defaultComparator: "GT" },
  { id: "security_events_firewall_blocks", scope: "PLATFORM", unit: "count", description: "Firewall BLOCK events in the last 5 minutes (all tenants)", defaultComparator: "GT" },
  { id: "security_events_rate_limits", scope: "PLATFORM", unit: "count", description: "Rate-limit exceedances in the last 5 minutes (all tenants)", defaultComparator: "GT" },
  { id: "security_events_ddos", scope: "PLATFORM", unit: "count", description: "DDoS protection detections in the last 5 minutes (all tenants)", defaultComparator: "GT" },
  { id: "auth_failures", scope: "PLATFORM", unit: "count", description: "Failed authentication audit events in the last 15 minutes", defaultComparator: "GT" },
  { id: "proxy_error_ratio_percent", scope: "ORGANIZATION", unit: "percent", description: "Proxy 5xx share of requests in the last 5 minutes for the organization", defaultComparator: "GT" },
  { id: "dns_failure_ratio_percent", scope: "ORGANIZATION", unit: "percent", description: "DNS SERVFAIL/REFUSED share of queries in the last 5 minutes for the organization", defaultComparator: "GT" },
  { id: "api_latency_avg_ms", scope: "ORGANIZATION", unit: "milliseconds", description: "Average own-API latency in the last 5 minutes for the organization", defaultComparator: "GT" },
  { id: "api_error_ratio_percent", scope: "ORGANIZATION", unit: "percent", description: "Own-API 4xx/5xx share in the last 5 minutes for the organization", defaultComparator: "GT" },
  { id: "storage_quota_percent", scope: "ORGANIZATION", unit: "percent", description: "Customer storage bytes as percent of the smallest bucket quota (unavailable without buckets)", defaultComparator: "GT" },
  { id: "queue_dead_letter_jobs_org", scope: "ORGANIZATION", unit: "count", description: "DEAD_LETTER persistent jobs owned by the organization", defaultComparator: "GT" },
  { id: "security_events_waf_blocks_org", scope: "ORGANIZATION", unit: "count", description: "WAF BLOCK events in the last 5 minutes for the organization", defaultComparator: "GT" },
] as const;

export const signalById = new Map(ALERT_SIGNALS.map((signal) => [signal.id, signal]));

export interface SignalContext {
  readonly prisma: PrismaClient;
  readonly storageDirectory: string | null;
  readonly storageMaximumBytes: number;
  readonly storageStatistics: (() => Promise<{
    readonly usedBytes: number;
    readonly objectCount: number;
    readonly corruptObjectCount: number;
  } | null>) | null;
  /**
   * L3-02: loopback liveness probe for the API process. Returns true
   * when GET /health/live answers 200. Null when no probe is wired
   * (signal reports unavailable rather than fabricating).
   */
  readonly apiHealthProbe: (() => Promise<boolean>) | null;
}

export type SignalResult =
  | { readonly available: true; readonly value: number }
  | { readonly available: false; readonly reason: string };

function available(value: number): SignalResult {
  return Number.isFinite(value) ? { available: true, value } : { available: false, reason: "non_finite_value" };
}

function unavailable(reason: string): SignalResult {
  return { available: false, reason };
}

async function latestHostSample(
  prisma: PrismaClient,
  scope: string,
  subject: string,
  metric: string,
): Promise<number | null> {
  const row = await prisma.hostMetricSample.findFirst({
    where: { scope, subject, metric },
    orderBy: { collectedAt: "desc" },
    select: { value: true },
  });
  return row ? Number(row.value) : null;
}

async function latestStorageSnapshot(prisma: PrismaClient) {
  return prisma.storageHealthSnapshot.findFirst({
    orderBy: { collectedAt: "desc" },
    select: {
      available: true,
      utilizationPercent: true,
      corruptObjectCount: true,
      staleMultipartCount: true,
      versionInconsistentCount: true,
    },
  });
}

async function latestCompletedScan(prisma: PrismaClient) {
  return prisma.storageIntegrityScan.findFirst({
    where: { status: "COMPLETED" },
    orderBy: { completedAt: "desc" },
    select: { missingCount: true, metadataMismatchCount: true, completedAt: true },
  });
}

async function latestProcessSample(
  prisma: PrismaClient,
  metric: string,
): Promise<number | null> {
  const row = await prisma.hostMetricSample.findFirst({
    where: { scope: "PROCESS", metric },
    orderBy: { collectedAt: "desc" },
    select: { value: true },
  });
  return row ? Number(row.value) : null;
}

export function compareSignal(
  value: number,
  comparator: AlertComparator,
  threshold: number,
): boolean {
  switch (comparator) {
    case "GT": return value > threshold;
    case "GTE": return value >= threshold;
    case "LT": return value < threshold;
    case "LTE": return value <= threshold;
    case "EQ": return value === threshold;
    case "NEQ": return value !== threshold;
  }
}

export function recoverySatisfied(
  value: number,
  comparator: AlertComparator,
  threshold: number,
  recoveryThreshold: number | null,
): boolean {
  if (recoveryThreshold !== null) {
    // Hysteresis: recovery uses the configured recovery threshold with
    // the inverse direction of the firing comparator.
    switch (comparator) {
      case "GT": return value <= recoveryThreshold;
      case "GTE": return value < recoveryThreshold;
      case "LT": return value >= recoveryThreshold;
      case "LTE": return value > recoveryThreshold;
      case "EQ": return value !== recoveryThreshold;
      case "NEQ": return value === recoveryThreshold;
    }
  }
  return !compareSignal(value, comparator, threshold);
}

export async function measureSignal(
  context: SignalContext,
  signalId: string,
  organizationId: string | null,
): Promise<SignalResult> {
  const { prisma } = context;
  const fiveMinutesAgo = new Date(Date.now() - 5 * 60_000);
  switch (signalId) {
    case "database_unavailable": {
      try {
        await prisma.$queryRaw`SELECT 1`;
        return available(0);
      } catch {
        return available(1);
      }
    }
    case "worker_unavailable": {
      const recent = await prisma.queueWorkerHeartbeat.count({
        where: { status: "RUNNING", lastHeartbeatAt: { gte: new Date(Date.now() - 3 * 60_000) } },
      });
      return available(recent === 0 ? 1 : 0);
    }
    case "api_process_unavailable": {
      if (!context.apiHealthProbe) return unavailable("api_probe_not_configured");
      try {
        return available((await context.apiHealthProbe()) ? 0 : 1);
      } catch {
        return available(1);
      }
    }
    case "queue_dead_letter_jobs": {
      return available(await prisma.persistentJob.count({ where: { status: "DEAD_LETTER" } }));
    }
    case "queue_oldest_age_seconds": {
      const oldest = await prisma.persistentJob.findFirst({
        where: { status: "QUEUED" },
        orderBy: { createdAt: "asc" },
        select: { createdAt: true },
      });
      return available(oldest ? Math.max(0, (Date.now() - oldest.createdAt.getTime()) / 1_000) : 0);
    }
    case "email_failed_messages": {
      return available(await prisma.emailMessage.count({ where: { status: "FAILED" } }));
    }
    case "email_dead_letter_messages": {
      return available(await prisma.emailMessage.count({
        where: { status: "FAILED", updatedAt: { lt: new Date(Date.now() - 3_600_000) } },
      }));
    }
    case "storage_capacity_percent": {
      const snapshot = await latestStorageSnapshot(prisma);
      if (snapshot?.utilizationPercent !== null && snapshot?.utilizationPercent !== undefined) {
        return available(Number(snapshot.utilizationPercent));
      }
      if (!context.storageStatistics) return unavailable("storage_not_configured");
      const stats = await context.storageStatistics();
      if (!stats || context.storageMaximumBytes <= 0) return unavailable("storage_not_configured");
      return available((stats.usedBytes / context.storageMaximumBytes) * 100);
    }
    case "storage_corrupt_objects": {
      const snapshot = await latestStorageSnapshot(prisma);
      if (snapshot) return available(Number(snapshot.corruptObjectCount));
      if (!context.storageStatistics) return unavailable("storage_not_configured");
      const stats = await context.storageStatistics();
      if (!stats) return unavailable("storage_not_configured");
      return available(stats.corruptObjectCount);
    }
    case "storage_unavailable": {
      const snapshot = await latestStorageSnapshot(prisma);
      if (snapshot) return available(snapshot.available ? 0 : 1);
      if (!context.storageStatistics) return available(1);
      const stats = await context.storageStatistics();
      return available(stats ? 0 : 1);
    }
    case "storage_missing_objects": {
      const scan = await latestCompletedScan(prisma);
      if (!scan) return unavailable("no_completed_scan");
      return available(scan.missingCount);
    }
    case "storage_metadata_mismatches": {
      const scan = await latestCompletedScan(prisma);
      if (!scan) return unavailable("no_completed_scan");
      return available(scan.metadataMismatchCount);
    }
    case "storage_interrupted_multipart": {
      const snapshot = await latestStorageSnapshot(prisma);
      if (snapshot) return available(Number(snapshot.staleMultipartCount));
      return available(await prisma.storageMultipartUpload.count({
        where: { status: "INITIATED", createdAt: { lt: new Date(Date.now() - 86_400_000) } },
      }));
    }
    case "storage_version_inconsistencies": {
      const snapshot = await latestStorageSnapshot(prisma);
      if (!snapshot) return unavailable("no_health_snapshot");
      return available(Number(snapshot.versionInconsistentCount));
    }
    case "storage_integrity_scan_stale_minutes": {
      const scan = await latestCompletedScan(prisma);
      if (!scan?.completedAt) return available(Number.MAX_SAFE_INTEGER);
      return available(Math.max(0, (Date.now() - scan.completedAt.getTime()) / 60_000));
    }
    case "storage_replication_pending": {
      const nodes = await prisma.storageNode.count({ where: { enabled: true } });
      if (nodes === 0) return unavailable("no_replication_nodes");
      return available(await prisma.storageReplicationTask.count({
        where: { status: { in: ["PENDING", "IN_PROGRESS", "ACKNOWLEDGED"] } },
      }));
    }
    case "storage_replication_dead_letter": {
      const nodes = await prisma.storageNode.count({ where: { enabled: true } });
      if (nodes === 0) return unavailable("no_replication_nodes");
      return available(await prisma.storageReplicationTask.count({ where: { status: "DEAD_LETTER" } }));
    }
    case "storage_replication_lag_minutes": {
      const oldest = await prisma.storageReplicationTask.findFirst({
        where: { status: { in: ["PENDING", "IN_PROGRESS", "ACKNOWLEDGED"] } },
        orderBy: { createdAt: "asc" },
        select: { createdAt: true },
      });
      if (!oldest) return available(0);
      return available(Math.max(0, (Date.now() - oldest.createdAt.getTime()) / 60_000));
    }
    case "storage_nodes_unhealthy": {
      return available(await prisma.storageNode.count({
        where: { enabled: true, status: "UNHEALTHY" },
      }));
    }
    case "storage_nodes_down": {
      return available(await prisma.storageNode.count({
        where: { enabled: true, status: "UNHEALTHY", consecutiveFailures: { gte: 3 } },
      }));
    }
    case "storage_recovery_pending": {
      const nodes = await prisma.storageNode.count({ where: { enabled: true } });
      if (nodes === 0) return unavailable("no_replication_nodes");
      return available(await prisma.storageRecoveryTask.count({
        where: { status: { in: ["PENDING", "IN_PROGRESS"] } },
      }));
    }
    case "storage_recovery_dead_letter": {
      const nodes = await prisma.storageNode.count({ where: { enabled: true } });
      if (nodes === 0) return unavailable("no_replication_nodes");
      return available(await prisma.storageRecoveryTask.count({ where: { status: "DEAD_LETTER" } }));
    }
    case "storage_recovery_lag_minutes": {
      const oldest = await prisma.storageRecoveryTask.findFirst({
        where: { status: { in: ["PENDING", "IN_PROGRESS"] } },
        orderBy: { createdAt: "asc" },
        select: { createdAt: true },
      });
      if (!oldest) return available(0);
      return available(Math.max(0, (Date.now() - oldest.createdAt.getTime()) / 60_000));
    }
    case "host_cpu_percent": {
      const persisted = await latestHostSample(prisma, "HOST", "host", "cpu_utilization_percent");
      if (persisted !== null) return available(persisted);
      const cores = cpus().length;
      if (cores === 0) return unavailable("cpu_count_unavailable");
      const load = process.platform === "win32" ? 0 : (await import("node:os")).loadavg()[0] ?? 0;
      if (load <= 0) return unavailable("load_average_unavailable");
      return available(Math.min(100, (load / cores) * 100));
    }
    case "host_memory_percent": {
      const persisted = await latestHostSample(prisma, "HOST", "host", "memory_utilization_percent");
      if (persisted !== null) return available(persisted);
      const total = totalmem();
      if (total <= 0) return unavailable("memory_unavailable");
      return available(((total - freemem()) / total) * 100);
    }
    case "host_disk_percent": {
      if (!context.storageDirectory) return unavailable("storage_not_configured");
      try {
        const stats = await statfs(context.storageDirectory);
        if (stats.blocks <= 0) return unavailable("disk_unavailable");
        const used = stats.blocks - stats.bfree;
        return available((used / stats.blocks) * 100);
      } catch {
        return unavailable("disk_unavailable");
      }
    }
    case "host_disk_available_percent": {
      if (!context.storageDirectory) return unavailable("storage_not_configured");
      try {
        const stats = await statfs(context.storageDirectory);
        if (stats.blocks <= 0) return unavailable("disk_unavailable");
        return available((stats.bavail / stats.blocks) * 100);
      } catch {
        return unavailable("disk_unavailable");
      }
    }
    case "host_swap_percent": {
      const persisted = await latestHostSample(prisma, "HOST", "host", "swap_utilization_percent");
      if (persisted !== null) return available(persisted);
      return unavailable("swap_telemetry_unavailable");
    }
    case "network_errors_total": {
      const persisted = await latestHostSample(prisma, "HOST", "host", "network_errors_total");
      if (persisted !== null) return available(persisted);
      return unavailable("network_telemetry_unavailable");
    }
    case "container_memory_percent": {
      const persisted = await latestHostSample(prisma, "CONTAINER", "container", "memory_utilization_percent");
      if (persisted !== null) return available(persisted);
      return unavailable("container_limit_unavailable");
    }
    case "container_cpu_throttled_periods": {
      const persisted = await latestHostSample(prisma, "CONTAINER", "container", "cpu_throttled_periods_total");
      if (persisted !== null) return available(persisted);
      return unavailable("container_telemetry_unavailable");
    }
    case "process_cpu_percent": {
      const persisted = await latestProcessSample(prisma, "process_cpu_percent");
      if (persisted !== null) return available(persisted);
      return unavailable("process_telemetry_unavailable");
    }
    case "process_memory_rss_bytes": {
      const persisted = await latestProcessSample(prisma, "process_memory_rss_bytes");
      if (persisted !== null) return available(persisted);
      return available(process.memoryUsage().rss);
    }
    case "host_metrics_stale_minutes": {
      const latest = await prisma.hostCollectionRun.findFirst({
        where: { status: { in: ["SUCCEEDED", "PARTIAL"] } },
        orderBy: { startedAt: "desc" },
        select: { startedAt: true },
      });
      if (!latest) return available(Number.MAX_SAFE_INTEGER);
      return available(Math.max(0, (Date.now() - latest.startedAt.getTime()) / 60_000));
    }
    case "db_pool_waiting": {
      const pool = getDatabasePoolMetrics(prisma);
      if (!pool) return unavailable("pool_metrics_unavailable");
      return available(pool.waiting);
    }
    case "db_connections_active": {
      const rows = await prisma.$queryRaw<Array<{ total: bigint }>>`
        SELECT COUNT(*)::bigint AS total FROM pg_stat_activity
        WHERE datname = current_database() AND backend_type = 'client backend' AND state = 'active'`;
      return available(Number(rows[0]?.total ?? 0n));
    }
    case "security_events_waf_blocks": {
      return available(await prisma.wafSecurityEvent.count({ where: { createdAt: { gte: fiveMinutesAgo }, action: "BLOCK" } }));
    }
    case "security_events_firewall_blocks": {
      return available(await prisma.firewallSecurityEvent.count({ where: { createdAt: { gte: fiveMinutesAgo }, action: "BLOCK" } }));
    }
    case "security_events_rate_limits": {
      return available(await prisma.rateLimitEvent.count({ where: { createdAt: { gte: fiveMinutesAgo }, exceeded: true } }));
    }
    case "security_events_ddos": {
      return available(await prisma.ddosProtectionEvent.count({ where: { firstSeenAt: { gte: fiveMinutesAgo } } }));
    }
    case "auth_failures": {
      const since = new Date(Date.now() - 15 * 60_000);
      return available(await prisma.auditLog.count({
        where: {
          createdAt: { gte: since },
          action: { in: ["auth.login_failed", "auth.mfa.login_failed", "auth.otp_failed", "auth.mfa.otp_failed"] },
        },
      }));
    }
    case "proxy_error_ratio_percent": {
      if (!organizationId) return unavailable("organization_required");
      const rows = await prisma.$queryRaw<Array<{ total: string; errors: string }>>(Prisma.sql`
        SELECT COALESCE(SUM("requestCount"),0)::text AS total,
          COALESCE(SUM("requestCount") FILTER (WHERE "statusCode" >= 500),0)::text AS errors
        FROM "ProxyTrafficMinute"
        WHERE "organizationId" = ${organizationId}::uuid AND "bucketAt" >= ${fiveMinutesAgo}`);
      const total = BigInt(rows[0]?.total ?? "0");
      if (total === 0n) return unavailable("no_proxy_traffic");
      return available((Number(BigInt(rows[0]!.errors)) / Number(total)) * 100);
    }
    case "dns_failure_ratio_percent": {
      if (!organizationId) return unavailable("organization_required");
      const rows = await prisma.$queryRaw<Array<{ total: string; failed: string }>>(Prisma.sql`
        SELECT COALESCE(SUM("queryCount"),0)::text AS total,
          COALESCE(SUM("queryCount") FILTER (WHERE "rcode" IN ('SERVFAIL','REFUSED')),0)::text AS failed
        FROM "DnsQueryMinute"
        WHERE "organizationId" = ${organizationId}::uuid AND "bucketAt" >= ${fiveMinutesAgo}`);
      const total = BigInt(rows[0]?.total ?? "0");
      if (total === 0n) return unavailable("no_dns_queries");
      return available((Number(BigInt(rows[0]!.failed)) / Number(total)) * 100);
    }
    case "api_latency_avg_ms": {
      if (!organizationId) return unavailable("organization_required");
      const rows = await prisma.$queryRaw<Array<{ totalMs: string; count: string }>>(Prisma.sql`
        SELECT COALESCE(SUM("latencyTotalMs"),0)::text AS "totalMs",
          COALESCE(SUM("latencyCount"),0)::text AS "count"
        FROM "ApiUsageMinute"
        WHERE "organizationId" = ${organizationId}::uuid AND "bucketAt" >= ${fiveMinutesAgo}`);
      const count = BigInt(rows[0]?.count ?? "0");
      if (count === 0n) return unavailable("no_api_requests");
      return available(Number(BigInt(rows[0]!.totalMs)) / Number(count));
    }
    case "api_error_ratio_percent": {
      if (!organizationId) return unavailable("organization_required");
      const rows = await prisma.$queryRaw<Array<{ total: string; errors: string }>>(Prisma.sql`
        SELECT COALESCE(SUM("requestCount"),0)::text AS total,
          COALESCE(SUM("requestCount") FILTER (WHERE "statusClass" IN ('4xx','5xx')),0)::text AS errors
        FROM "ApiUsageMinute"
        WHERE "organizationId" = ${organizationId}::uuid AND "bucketAt" >= ${fiveMinutesAgo}`);
      const total = BigInt(rows[0]?.total ?? "0");
      if (total === 0n) return unavailable("no_api_requests");
      return available((Number(BigInt(rows[0]!.errors)) / Number(total)) * 100);
    }
    case "storage_quota_percent": {
      if (!organizationId) return unavailable("organization_required");
      const buckets = await prisma.storageBucket.findMany({
        where: { organizationId, deletedAt: null },
        select: { quotaBytes: true },
      });
      if (buckets.length === 0) return unavailable("no_storage_buckets");
      const smallestQuota = buckets.reduce((min, b) => (b.quotaBytes < min ? b.quotaBytes : min), buckets[0]!.quotaBytes);
      if (smallestQuota <= 0n) return unavailable("quota_unavailable");
      const aggregate = await prisma.storageObject.aggregate({
        where: { organizationId, deletedAt: null },
        _sum: { sizeBytes: true },
      });
      return available((Number(aggregate._sum.sizeBytes ?? 0n) / Number(smallestQuota)) * 100);
    }
    case "queue_dead_letter_jobs_org": {
      if (!organizationId) return unavailable("organization_required");
      return available(await prisma.persistentJob.count({ where: { organizationId, status: "DEAD_LETTER" } }));
    }
    case "security_events_waf_blocks_org": {
      if (!organizationId) return unavailable("organization_required");
      return available(await prisma.wafSecurityEvent.count({
        where: { organizationId, createdAt: { gte: fiveMinutesAgo }, action: "BLOCK" },
      }));
    }
    default:
      return unavailable("unknown_signal");
  }
}
