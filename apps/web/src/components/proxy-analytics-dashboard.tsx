"use client";

import { useEffect, useState, type FormEvent } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiRequest } from "@/lib/api";

type AnalyticsRange = "24h" | "7d" | "30d" | "custom";
type CacheStatus = "HIT" | "MISS" | "BYPASS" | "EXPIRED";
const cacheStatuses: readonly CacheStatus[] = ["HIT", "MISS", "BYPASS", "EXPIRED"];

function isAnalyticsRange(value: string): value is AnalyticsRange {
  return value === "24h" || value === "7d" || value === "30d" || value === "custom";
}

interface ProxyApplicationOption {
  readonly id: string;
  readonly name: string;
  readonly slug: string;
}

interface TrafficAnalytics {
  readonly range: {
    readonly type: AnalyticsRange;
    readonly from: string;
    readonly to: string;
    readonly bucket: string;
  };
  readonly overview: {
    readonly totalRequests: string;
    readonly incomingBytes: string;
    readonly outgoingBytes: string;
    readonly originResponseTimeMs: number | null;
    readonly processingLatencyMs: number | null;
  };
  readonly series: readonly {
    readonly bucketAt: string;
    readonly requests: string;
    readonly incomingBytes: string;
    readonly outgoingBytes: string;
    readonly originResponseTimeMs: number | null;
    readonly processingLatencyMs: number | null;
  }[];
  readonly cache: {
    readonly counts: Readonly<Record<CacheStatus, string>>;
    readonly hitRatio: number | null;
  };
  readonly statusDistribution: readonly {
    readonly statusCode: number;
    readonly requests: string;
  }[];
  readonly hostnames: {
    readonly limit: number;
    readonly offset: number;
    readonly hasMore: boolean;
    readonly items: readonly {
      readonly hostname: string;
      readonly requests: string;
      readonly incomingBytes: string;
      readonly outgoingBytes: string;
      readonly originResponseTimeMs: number | null;
    }[];
  };
}

interface ApplicationListResponse {
  readonly applications: readonly ProxyApplicationOption[];
  readonly pagination: { readonly nextCursor: string | null };
}

function parseCount(value: string): bigint | null {
  if (!/^\d+$/.test(value)) return null;
  try {
    return BigInt(value);
  } catch {
    return null;
  }
}

function formatCount(value: string): string {
  const parsed = parseCount(value);
  return parsed === null ? "—" : new Intl.NumberFormat().format(parsed);
}

function formatBytes(value: string): string {
  const parsed = parseCount(value);
  if (parsed === null) return "—";
  const units = ["B", "KB", "MB", "GB", "TB", "PB"] as const;
  let unitIndex = 0;
  let unit = BigInt(1);
  while (parsed >= unit * BigInt(1_024) && unitIndex < units.length - 1) {
    unit *= BigInt(1_024);
    unitIndex += 1;
  }
  if (unitIndex === 0) return `${parsed.toString()} B`;
  const whole = parsed / unit;
  const decimal = ((parsed % unit) * BigInt(100) / unit).toString().padStart(2, "0");
  return `${whole.toString()}.${decimal} ${units[unitIndex]}`;
}

function formatLatency(value: number | null): string {
  return value === null || !Number.isFinite(value)
    ? "—"
    : `${new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(value)} ms`;
}

function ratioPercent(value: number | null): string {
  return value === null || !Number.isFinite(value)
    ? "—"
    : `${new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(value * 100)}%`;
}

function percentOf(value: string, maximum: string): number {
  const numerator = parseCount(value);
  const denominator = parseCount(maximum);
  if (
    numerator === null ||
    denominator === null ||
    denominator === BigInt(0)
  ) return 0;
  return Number((numerator * BigInt(10_000)) / denominator) / 100;
}

function TrafficBars({
  title,
  bucketLabel,
  points,
  valueForPoint,
  labelForPoint,
}: {
  readonly title: string;
  readonly bucketLabel: string;
  readonly points: TrafficAnalytics["series"];
  readonly valueForPoint: (point: TrafficAnalytics["series"][number]) => string;
  readonly labelForPoint: (point: TrafficAnalytics["series"][number]) => string;
}) {
  const values = points.map(valueForPoint);
  const maximum = values.reduce((current, value) => {
    const parsed = parseCount(value);
    const currentValue = parseCount(current);
    return parsed !== null && currentValue !== null && parsed > currentValue
      ? value
      : current;
  }, "0");

  return (
    <section className="dashboard-card analytics-chart">
      <div className="dashboard-card__heading">
        <div>
          <h2>{title}</h2>
          <p>Bucket size: {bucketLabel}</p>
        </div>
      </div>
      {points.length === 0 ? (
        <p className="analytics-chart__empty">No traffic recorded for this period.</p>
      ) : (
        <div
          className="analytics-chart__bars"
          role="img"
          aria-label={`${title} over time`}
        >
          {points.map((point, index) => {
            const value = values[index] ?? "0";
            const height = percentOf(value, maximum);
            return (
              <span
                className="analytics-chart__bar"
                key={`${point.bucketAt}-${index}`}
                style={{ height: `${height}%` }}
                title={`${new Date(point.bucketAt).toLocaleString()}: ${labelForPoint(point)}`}
              />
            );
          })}
        </div>
      )}
      {points.length > 0 && (
        <p className="analytics-chart__caption">
          {new Date(points[0]!.bucketAt).toLocaleString()} —{" "}
          {new Date(points.at(-1)!.bucketAt).toLocaleString()}
        </p>
      )}
    </section>
  );
}

export function ProxyAnalyticsDashboard() {
  const { selectedOrganizationId, selectedProjectId } = useDashboard();
  const [applications, setApplications] = useState<readonly ProxyApplicationOption[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [applicationId, setApplicationId] = useState("");
  const [applicationsLoading, setApplicationsLoading] = useState(false);
  const [loadingMoreApplications, setLoadingMoreApplications] = useState(false);
  const [range, setRange] = useState<AnalyticsRange>("24h");
  const [customFrom, setCustomFrom] = useState("");
  const [customTo, setCustomTo] = useState("");
  const [appliedCustomRange, setAppliedCustomRange] = useState<{
    readonly from: string;
    readonly to: string;
  } | null>(null);
  const [hostnameOffset, setHostnameOffset] = useState(0);
  const [refreshVersion, setRefreshVersion] = useState(0);
  const [analytics, setAnalytics] = useState<TrafficAnalytics | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!selectedOrganizationId) {
      setApplications([]);
      setApplicationId("");
      setNextCursor(null);
      return;
    }
    let active = true;
    setApplicationsLoading(true);
    setError("");
    const query = new URLSearchParams({
      organizationId: selectedOrganizationId,
      limit: "100",
    });
    if (selectedProjectId) query.set("projectId", selectedProjectId);
    apiRequest<ApplicationListResponse>(`/proxy-applications?${query.toString()}`)
      .then((result) => {
        if (!active) return;
        setApplications(result.applications);
        setNextCursor(result.pagination.nextCursor);
        setApplicationId((current) =>
          result.applications.some((application) => application.id === current)
            ? current
            : result.applications[0]?.id ?? "",
        );
      })
      .catch((reason: unknown) => {
        if (active) {
          setApplications([]);
          setApplicationId("");
          setError(reason instanceof Error
            ? reason.message
            : "Could not load proxy applications.");
        }
      })
      .finally(() => {
        if (active) setApplicationsLoading(false);
      });
    return () => {
      active = false;
    };
  }, [selectedOrganizationId, selectedProjectId]);

  useEffect(() => {
    if (!applicationId || (range === "custom" && !appliedCustomRange)) {
      setAnalytics(null);
      setLoading(false);
      return;
    }
    let active = true;
    setLoading(true);
    setError("");
    const query = new URLSearchParams({
      range,
      hostnameLimit: "20",
      hostnameOffset: String(hostnameOffset),
    });
    if (range === "custom" && appliedCustomRange) {
      query.set("from", new Date(appliedCustomRange.from).toISOString());
      query.set("to", new Date(appliedCustomRange.to).toISOString());
    }
    apiRequest<TrafficAnalytics>(
      `/proxy-applications/${applicationId}/analytics?${query.toString()}`,
    )
      .then((result) => {
        if (active) setAnalytics(result);
      })
      .catch((reason: unknown) => {
        if (active) {
          setAnalytics(null);
          setError(reason instanceof Error
            ? reason.message
            : "Could not load proxy analytics.");
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [
    applicationId,
    range,
    appliedCustomRange,
    hostnameOffset,
    refreshVersion,
  ]);

  async function loadMoreApplications() {
    if (!selectedOrganizationId || !nextCursor || loadingMoreApplications) return;
    setLoadingMoreApplications(true);
    setError("");
    const query = new URLSearchParams({
      organizationId: selectedOrganizationId,
      limit: "100",
      cursor: nextCursor,
    });
    if (selectedProjectId) query.set("projectId", selectedProjectId);
    try {
      const result = await apiRequest<ApplicationListResponse>(
        `/proxy-applications?${query.toString()}`,
      );
      setApplications((current) => [...current, ...result.applications]);
      setNextCursor(result.pagination.nextCursor);
    } catch (reason) {
      setError(reason instanceof Error
        ? reason.message
        : "Could not load more proxy applications.");
    } finally {
      setLoadingMoreApplications(false);
    }
  }

  function applyRange(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setHostnameOffset(0);
    if (range !== "custom") {
      setAppliedCustomRange(null);
      return;
    }
    const from = new Date(customFrom);
    const to = new Date(customTo);
    if (
      !customFrom ||
      !customTo ||
      !Number.isFinite(from.getTime()) ||
      !Number.isFinite(to.getTime()) ||
      from >= to ||
      to.getTime() > Date.now() ||
      to.getTime() - from.getTime() > 30 * 24 * 60 * 60 * 1_000
    ) {
      setError("Choose a valid custom range ending now or earlier and spanning no more than 30 days.");
      return;
    }
    setAppliedCustomRange({ from: customFrom, to: customTo });
  }

  if (!selectedOrganizationId) {
    return (
      <div className="dashboard-page">
        <div className="dashboard-page__heading">
          <p className="eyebrow">PROXY OBSERVABILITY</p>
          <h1>Traffic analytics</h1>
        </div>
        <div className="dashboard-empty">
          <h2>Select or create an organization first</h2>
          <p>Analytics are private to the organization that owns each proxy application.</p>
        </div>
      </div>
    );
  }

  const totalBandwidth = analytics
    ? (parseCount(analytics.overview.incomingBytes) ?? BigInt(0)) +
      (parseCount(analytics.overview.outgoingBytes) ?? BigInt(0))
    : BigInt(0);
  const noTraffic = analytics?.overview.totalRequests === "0";

  return (
    <div className="dashboard-page">
      <div className="dashboard-page__heading">
        <p className="eyebrow">PROXY OBSERVABILITY</p>
        <h1>Traffic analytics</h1>
        <p>Request and payload aggregates collected from real proxy traffic.</p>
      </div>

      <section className="dashboard-card analytics-controls">
        <div className="analytics-controls__application">
          <label className="analytics-field" htmlFor="analytics-application">
            Proxy application
            <select
              id="analytics-application"
              value={applicationId}
              disabled={applicationsLoading || applications.length === 0}
              onChange={(event) => {
                setApplicationId(event.target.value);
                setHostnameOffset(0);
              }}
            >
              <option value="">
                {applicationsLoading ? "Loading applications…" : "Select application"}
              </option>
              {applications.map((application) => (
                <option key={application.id} value={application.id}>
                  {application.name} ({application.slug})
                </option>
              ))}
            </select>
          </label>
          {nextCursor && (
            <button
              className="button button--small button--quiet"
              type="button"
              onClick={() => void loadMoreApplications()}
              disabled={loadingMoreApplications}
            >
              {loadingMoreApplications ? "Loading…" : "Load more applications"}
            </button>
          )}
        </div>
        <form className="analytics-range-form" onSubmit={applyRange}>
          <label className="analytics-field" htmlFor="analytics-range">
            Time range
            <select
              id="analytics-range"
              value={range}
              onChange={(event) => {
                const nextRange = event.target.value;
                if (!isAnalyticsRange(nextRange)) return;
                setRange(nextRange);
                setAppliedCustomRange(null);
                setHostnameOffset(0);
              }}
            >
              <option value="24h">Last 24 hours</option>
              <option value="7d">Last 7 days</option>
              <option value="30d">Last 30 days</option>
              <option value="custom">Custom range</option>
            </select>
          </label>
          {range === "custom" && (
            <>
              <label className="analytics-field" htmlFor="analytics-from">
                From
                <input
                  id="analytics-from"
                  type="datetime-local"
                  required
                  value={customFrom}
                  onChange={(event) => setCustomFrom(event.target.value)}
                />
              </label>
              <label className="analytics-field" htmlFor="analytics-to">
                To
                <input
                  id="analytics-to"
                  type="datetime-local"
                  required
                  value={customTo}
                  onChange={(event) => setCustomTo(event.target.value)}
                />
              </label>
            </>
          )}
          <button className="button button--small button--outline" type="submit">
            Apply range
          </button>
        </form>
        <button
          className="button button--small button--outline analytics-refresh"
          type="button"
          onClick={() => setRefreshVersion((current) => current + 1)}
          disabled={loading || !applicationId}
        >
          {loading ? "Refreshing…" : "Refresh"}
        </button>
      </section>

      {error && <p className="form-alert" role="alert">{error}</p>}
      {applications.length === 0 && !applicationsLoading && !error && (
        <div className="dashboard-empty">
          <h2>No proxy applications available</h2>
          <p>Create or activate a proxy application to collect traffic analytics.</p>
        </div>
      )}
      {loading && <p className="analytics-loading" role="status">Loading traffic analytics…</p>}
      {!loading && analytics && noTraffic && (
        <div className="dashboard-empty">
          <h2>No proxy traffic recorded for this period</h2>
          <p>Analytics appear after requests are served by an application runtime.</p>
        </div>
      )}

      {!loading && analytics && !noTraffic && (
        <>
          <section className="analytics-metric-grid" aria-label="Traffic overview">
            <article className="analytics-metric">
              <span>Total requests</span>
              <strong>{formatCount(analytics.overview.totalRequests)}</strong>
            </article>
            <article className="analytics-metric">
              <span>Payload transferred</span>
              <strong>{formatBytes(totalBandwidth.toString())}</strong>
              <small>
                In {formatBytes(analytics.overview.incomingBytes)} · Out{" "}
                {formatBytes(analytics.overview.outgoingBytes)}
              </small>
            </article>
            <article className="analytics-metric">
              <span>Cache HIT ratio</span>
              <strong>{ratioPercent(analytics.cache.hitRatio)}</strong>
              <small>
                {formatCount(analytics.cache.counts.HIT)} HIT ·{" "}
                {formatCount(analytics.cache.counts.MISS)} MISS
              </small>
            </article>
            <article className="analytics-metric">
              <span>Origin response time</span>
              <strong>{formatLatency(analytics.overview.originResponseTimeMs)}</strong>
              <small>Requests served by an origin</small>
            </article>
          </section>

          <div className="analytics-chart-grid">
            <TrafficBars
              title="Requests over time"
              bucketLabel={analytics.range.bucket}
              points={analytics.series}
              valueForPoint={(point) => point.requests}
              labelForPoint={(point) => `${formatCount(point.requests)} requests`}
            />
            <TrafficBars
              title="Bandwidth over time"
              bucketLabel={analytics.range.bucket}
              points={analytics.series}
              valueForPoint={(point) =>
                ((parseCount(point.incomingBytes) ?? BigInt(0)) +
                  (parseCount(point.outgoingBytes) ?? BigInt(0))).toString()
              }
              labelForPoint={(point) =>
                `${formatBytes(point.incomingBytes)} in · ${formatBytes(point.outgoingBytes)} out`
              }
            />
          </div>

          <section className="dashboard-card analytics-details-grid">
            <div>
              <h2>Cache performance</h2>
              <dl className="analytics-breakdown">
                {cacheStatuses.map((status) => (
                  <div key={status}>
                    <dt>{status}</dt>
                    <dd>{formatCount(analytics.cache.counts[status])}</dd>
                  </div>
                ))}
              </dl>
            </div>
            <div>
              <h2>HTTP status distribution</h2>
              {analytics.statusDistribution.length === 0 ? (
                <p className="analytics-chart__empty">No status data for this period.</p>
              ) : (
                <dl className="analytics-breakdown">
                  {analytics.statusDistribution.map((status) => (
                    <div key={status.statusCode}>
                      <dt>{status.statusCode}</dt>
                      <dd>{formatCount(status.requests)}</dd>
                    </div>
                  ))}
                </dl>
              )}
            </div>
            <div>
              <h2>Processing latency</h2>
              <p className="analytics-latency">
                {formatLatency(analytics.overview.processingLatencyMs)}
              </p>
              <p className="analytics-chart__empty">
                Average end-to-end response processing time.
              </p>
            </div>
          </section>

          <section className="dashboard-card">
            <div className="dashboard-card__heading analytics-hostnames__heading">
              <div>
                <h2>Hostname traffic</h2>
                <p>Configured public hostnames; origin addresses are not collected.</p>
              </div>
              <div className="analytics-pagination">
                <button
                  className="button button--small button--quiet"
                  type="button"
                  onClick={() => setHostnameOffset((offset) => Math.max(0, offset - 20))}
                  disabled={hostnameOffset === 0 || loading}
                >
                  Previous
                </button>
                <button
                  className="button button--small button--quiet"
                  type="button"
                  onClick={() => setHostnameOffset((offset) => offset + 20)}
                  disabled={!analytics.hostnames.hasMore || loading}
                >
                  Next
                </button>
              </div>
            </div>
            {analytics.hostnames.items.length === 0 ? (
              <div className="dashboard-empty"><p>No hostname traffic in this period.</p></div>
            ) : (
              <div className="dashboard-table-wrap">
                <table className="dashboard-table analytics-hostnames">
                  <thead>
                    <tr>
                      <th scope="col">Hostname</th>
                      <th scope="col">Requests</th>
                      <th scope="col">Incoming</th>
                      <th scope="col">Outgoing</th>
                      <th scope="col">Origin avg.</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analytics.hostnames.items.map((hostname) => (
                      <tr key={hostname.hostname}>
                        <td>{hostname.hostname}</td>
                        <td>{formatCount(hostname.requests)}</td>
                        <td>{formatBytes(hostname.incomingBytes)}</td>
                        <td>{formatBytes(hostname.outgoingBytes)}</td>
                        <td>{formatLatency(hostname.originResponseTimeMs)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
          <p className="analytics-footnote">
            Counts and payload bytes come from completed proxy requests. Payload
            byte totals exclude HTTP headers. Data is retained for up to 90 days;
            queued aggregates can be lost if the proxy process terminates
            unexpectedly before a batch is persisted.
          </p>
        </>
      )}
    </div>
  );
}
