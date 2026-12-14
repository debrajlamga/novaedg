"use client";

import { useCallback, useEffect, useState } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { ApiError, apiBlob, apiJson, apiRequest } from "@/lib/api";

interface AnalyticsSummary {
  readonly range: { readonly from: string; readonly to: string };
  readonly traffic: {
    readonly requests: string;
    readonly outgoingBytes: string;
    readonly cacheHits: string;
    readonly cacheMisses: string;
    readonly hitRatio: number | null;
    readonly rollupLagMinutes: number | null;
    readonly processingLatency?: {
      readonly p50Ms: number | null;
      readonly p95Ms: number | null;
      readonly p99Ms: number | null;
      readonly sampleCount: number;
      readonly estimated: boolean;
    };
  };
  readonly dns: { readonly queries: string; readonly failedQueries: string };
  readonly api: { readonly requests: string; readonly errorRequests: string };
  readonly storage: { readonly objectCount: number; readonly totalBytes: string };
}

interface TrafficSeries {
  readonly granularity: string;
  readonly series: ReadonlyArray<{
    readonly periodStart: string;
    readonly requests: string;
    readonly outgoingBytes: string;
    readonly incomingBytes: string;
    readonly cacheHits: string;
    readonly cacheMisses: string;
    readonly serverErrors: string;
  }>;
}

interface DnsAnalytics {
  readonly byZone: ReadonlyArray<{ readonly zoneName: string; readonly queries: string; readonly failedQueries: string }>;
  readonly byType: ReadonlyArray<{ readonly queryType: string; readonly queries: string }>;
  readonly byRcode: ReadonlyArray<{ readonly rcode: string; readonly queries: string }>;
}

interface ApiAnalytics {
  readonly byRouteGroup: ReadonlyArray<{ readonly routeGroup: string; readonly requests: string; readonly averageLatencyMs: number | null }>;
  readonly byStatusClass: ReadonlyArray<{ readonly statusClass: string; readonly requests: string }>;
}

interface StorageAnalytics {
  readonly snapshots: ReadonlyArray<{
    readonly bucketId: string;
    readonly capturedAt: string;
    readonly objectCount: string;
    readonly totalBytes: string;
    readonly versionCount: string;
  }>;
  readonly transfers: ReadonlyArray<{ readonly operation: string; readonly requests: string; readonly bytes: string }>;
  readonly multipartByStatus: Record<string, number>;
}

function formatBytes(value: string): string {
  let bytes = 0;
  try {
    bytes = Number(BigInt(value));
  } catch {
    return "0 B";
  }
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let size = bytes;
  let unit = "B";
  for (const candidate of units) {
    size /= 1024;
    unit = candidate;
    if (size < 1024) break;
  }
  return `${size.toFixed(2)} ${unit}`;
}

function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) return error.message;
  return "The request could not be completed.";
}

export function OrganizationAnalyticsDashboard() {
  const { selectedOrganizationId, loading: dashboardLoading } = useDashboard();
  const [days, setDays] = useState(30);
  const [summary, setSummary] = useState<AnalyticsSummary | null>(null);
  const [traffic, setTraffic] = useState<TrafficSeries | null>(null);
  const [dns, setDns] = useState<DnsAnalytics | null>(null);
  const [api, setApi] = useState<ApiAnalytics | null>(null);
  const [storage, setStorage] = useState<StorageAnalytics | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const basePath = `/organizations/${selectedOrganizationId}/analytics`;

  const loadAll = useCallback(async () => {
    if (!selectedOrganizationId) return;
    setLoading(true);
    setError("");
    try {
      const query = `?days=${days}`;
      const [summaryResult, trafficResult, dnsResult, apiResult, storageResult] =
        await Promise.all([
          apiRequest<{ summary: AnalyticsSummary }>(`${basePath}/summary${query}`),
          apiRequest<TrafficSeries>(`${basePath}/traffic${query}&granularity=HOUR`),
          apiRequest<DnsAnalytics>(`${basePath}/dns${query}`),
          apiRequest<ApiAnalytics>(`${basePath}/api${query}`),
          apiRequest<StorageAnalytics>(`${basePath}/storage${query}`),
        ]);
      setSummary(summaryResult.summary);
      setTraffic(trafficResult);
      setDns(dnsResult);
      setApi(apiResult);
      setStorage(storageResult);
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setLoading(false);
    }
  }, [basePath, days, selectedOrganizationId]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function runRollup() {
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `${basePath}/rollup`,
        apiJson("POST", { granularity: "HOUR" }),
      );
      setNotice("Rollups updated from persisted measurements.");
      await loadAll();
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  async function downloadCsv() {
    setError("");
    try {
      const blob = await apiBlob(`${basePath}/traffic.csv?days=${days}`);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = "traffic-rollups.csv";
      anchor.click();
      URL.revokeObjectURL(url);
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  if (dashboardLoading) {
    return <p role="status">Loading analytics…</p>;
  }
  if (!selectedOrganizationId) {
    return <p role="status">Select an organization to view analytics.</p>;
  }

  return (
    <section aria-labelledby="org-analytics-heading">
      <h2 id="org-analytics-heading">Organization analytics</h2>
      <p>
        Aggregated from persisted measurements only. Historical traffic comes
        from hourly rollups; DNS, API and storage figures come from their
        respective telemetry tables.
      </p>

      <label>
        Range{" "}
        <select value={days} onChange={(event) => setDays(Number(event.target.value))}>
          <option value={1}>Last 24 hours</option>
          <option value={7}>Last 7 days</option>
          <option value={30}>Last 30 days</option>
          <option value={90}>Last 90 days</option>
        </select>
      </label>{" "}
      <button type="button" onClick={() => void loadAll()} disabled={loading}>
        Refresh
      </button>{" "}
      <button type="button" onClick={() => void runRollup()}>
        Run rollups now
      </button>{" "}
      <button type="button" onClick={() => void downloadCsv()}>
        Export traffic CSV
      </button>

      {error ? (
        <p role="alert" className="form-error">
          {error}{" "}
          <button type="button" onClick={() => void loadAll()}>
            Retry
          </button>
        </p>
      ) : null}
      {notice ? (
        <p role="status" className="form-success">
          {notice}
        </p>
      ) : null}
      {loading && !summary ? <p role="status">Loading analytics…</p> : null}

      {summary ? (
        <dl>
          <dt>Requests (rolled up)</dt>
          <dd>{summary.traffic.requests}</dd>
          <dt>Bandwidth delivered</dt>
          <dd>{formatBytes(summary.traffic.outgoingBytes)}</dd>
          <dt>Cache HIT / MISS</dt>
          <dd>
            {summary.traffic.cacheHits} / {summary.traffic.cacheMisses}
            {summary.traffic.hitRatio !== null
              ? ` (${(summary.traffic.hitRatio * 100).toFixed(1)}% hit ratio)`
              : ""}
          </dd>
          <dt>Rollup lag</dt>
          <dd>
            {summary.traffic.rollupLagMinutes === null
              ? "no data"
              : `${summary.traffic.rollupLagMinutes} minutes`}
          </dd>
          <dt>Processing latency p50 / p95 / p99</dt>
          <dd>
            {summary.traffic.processingLatency &&
            summary.traffic.processingLatency.sampleCount > 0
              ? `${summary.traffic.processingLatency.p50Ms ?? "—"} / ${summary.traffic.processingLatency.p95Ms ?? "—"} / ${summary.traffic.processingLatency.p99Ms ?? "—"} ms (estimated from buckets, ${summary.traffic.processingLatency.sampleCount} samples)`
              : "no bucket data yet"}
          </dd>
          <dt>DNS queries</dt>
          <dd>
            {summary.dns.queries} ({summary.dns.failedQueries} failed)
          </dd>
          <dt>API requests</dt>
          <dd>
            {summary.api.requests} ({summary.api.errorRequests} errors)
          </dd>
          <dt>Storage objects / bytes</dt>
          <dd>
            {summary.storage.objectCount} / {formatBytes(summary.storage.totalBytes)}
          </dd>
        </dl>
      ) : null}

      {traffic && traffic.series.length > 0 ? (
        <section aria-labelledby="org-traffic-heading">
          <h3 id="org-traffic-heading">Traffic trend (hourly rollups)</h3>
          <table>
            <thead>
              <tr>
                <th>Period</th>
                <th>Requests</th>
                <th>Delivered</th>
                <th>HIT</th>
                <th>MISS</th>
                <th>5xx</th>
              </tr>
            </thead>
            <tbody>
              {traffic.series.slice(-24).map((row) => (
                <tr key={row.periodStart}>
                  <td>{new Date(row.periodStart).toLocaleString()}</td>
                  <td>{row.requests}</td>
                  <td>{formatBytes(row.outgoingBytes)}</td>
                  <td>{row.cacheHits}</td>
                  <td>{row.cacheMisses}</td>
                  <td>{row.serverErrors}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      ) : null}

      {dns && (dns.byZone.length > 0 || dns.byType.length > 0) ? (
        <section aria-labelledby="org-dns-heading">
          <h3 id="org-dns-heading">DNS queries</h3>
          {dns.byZone.length > 0 ? (
            <table>
              <thead>
                <tr>
                  <th>Zone</th>
                  <th>Queries</th>
                  <th>Failed</th>
                </tr>
              </thead>
              <tbody>
                {dns.byZone.map((row) => (
                  <tr key={row.zoneName}>
                    <td>{row.zoneName}</td>
                    <td>{row.queries}</td>
                    <td>{row.failedQueries}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : null}
          {dns.byType.length > 0 ? (
            <p>
              By type:{" "}
              {dns.byType.map((row) => `${row.queryType} ${row.queries}`).join(", ")}
            </p>
          ) : null}
          {dns.byRcode.length > 0 ? (
            <p>
              By response:{" "}
              {dns.byRcode.map((row) => `${row.rcode} ${row.queries}`).join(", ")}
            </p>
          ) : null}
        </section>
      ) : null}

      {api && api.byRouteGroup.length > 0 ? (
        <section aria-labelledby="org-api-heading">
          <h3 id="org-api-heading">API usage</h3>
          <table>
            <thead>
              <tr>
                <th>Route group</th>
                <th>Requests</th>
                <th>Avg latency</th>
              </tr>
            </thead>
            <tbody>
              {api.byRouteGroup.map((row) => (
                <tr key={row.routeGroup}>
                  <td>{row.routeGroup}</td>
                  <td>{row.requests}</td>
                  <td>
                    {row.averageLatencyMs === null
                      ? "—"
                      : `${row.averageLatencyMs.toFixed(1)} ms`}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {api.byStatusClass.length > 0 ? (
            <p>
              By status:{" "}
              {api.byStatusClass
                .map((row) => `${row.statusClass} ${row.requests}`)
                .join(", ")}
            </p>
          ) : null}
        </section>
      ) : null}

      {storage && (storage.snapshots.length > 0 || storage.transfers.length > 0) ? (
        <section aria-labelledby="org-storage-heading">
          <h3 id="org-storage-heading">Storage</h3>
          {storage.transfers.length > 0 ? (
            <p>
              Transfers:{" "}
              {storage.transfers
                .map((row) => `${row.operation} ${row.requests} (${formatBytes(row.bytes)})`)
                .join(", ")}
            </p>
          ) : null}
          {storage.snapshots.length > 0 ? (
            <table>
              <thead>
                <tr>
                  <th>Captured</th>
                  <th>Objects</th>
                  <th>Bytes</th>
                  <th>Versions</th>
                </tr>
              </thead>
              <tbody>
                {storage.snapshots.slice(-24).map((row) => (
                  <tr key={`${row.bucketId}-${row.capturedAt}`}>
                    <td>{new Date(row.capturedAt).toLocaleString()}</td>
                    <td>{row.objectCount}</td>
                    <td>{formatBytes(row.totalBytes)}</td>
                    <td>{row.versionCount}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : null}
          {Object.keys(storage.multipartByStatus).length > 0 ? (
            <p>
              Multipart uploads:{" "}
              {Object.entries(storage.multipartByStatus)
                .map(([status, count]) => `${status} ${count}`)
                .join(", ")}
            </p>
          ) : null}
        </section>
      ) : null}

      {!loading && !summary ? <p>No analytics data for this range yet.</p> : null}
    </section>
  );
}
