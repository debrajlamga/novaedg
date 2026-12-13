"use client";

import { useCallback, useEffect, useState } from "react";
import { apiJson, apiRequest } from "@/lib/api";

interface LatestMetric {
  readonly scope: string;
  readonly subject: string;
  readonly metric: string;
  readonly value: string;
  readonly unit: string;
  readonly collectedAt: string;
}

interface CollectionRun {
  readonly id: string;
  readonly status: string;
  readonly samplesWritten: number;
  readonly failures: Record<string, string>;
  readonly startedAt: string;
  readonly completedAt: string | null;
}

interface HostSummary {
  readonly lagMinutes: number | null;
  readonly lastRun: CollectionRun | null;
  readonly latest: LatestMetric[];
}

function formatDate(value: string | null): string {
  return value ? new Date(value).toLocaleString() : "—";
}

function findMetric(latest: LatestMetric[], scope: string, metric: string): LatestMetric | undefined {
  return latest.find((row) => row.scope === scope && row.metric === metric);
}

export function HostMetricsDashboard() {
  const [summary, setSummary] = useState<HostSummary | null>(null);
  const [runs, setRuns] = useState<CollectionRun[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [summaryData, runData] = await Promise.all([
        apiRequest<HostSummary>("/platform/host-metrics/summary"),
        apiRequest<{ runs: CollectionRun[] }>("/platform/host-metrics/runs?limit=10"),
      ]);
      setSummary(summaryData);
      setRuns(runData.runs);
    } catch {
      setError("Unable to load host metrics. Staff administrator access is required.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const collect = async () => {
    await apiRequest("/platform/host-metrics/collect", apiJson("POST", {}));
    await load();
  };

  const latest = summary?.latest ?? [];
  const cpu = findMetric(latest, "HOST", "cpu_utilization_percent");
  const memory = findMetric(latest, "HOST", "memory_utilization_percent");
  const disk = findMetric(latest, "HOST", "disk_utilization_percent");
  const containerMemory = findMetric(latest, "CONTAINER", "memory_utilization_percent");
  const processCpu = latest.find((row) => row.scope === "PROCESS" && row.metric === "process_cpu_percent");
  const processRss = latest.find((row) => row.scope === "PROCESS" && row.metric === "process_memory_rss_bytes");
  const failures = summary?.lastRun?.failures ?? {};

  return (
    <section>
      <h2>Host resources</h2>
      <p>
        Physical host, container, and process measurements collected from
        the server. Unavailable measurements are shown as unavailable —
        never estimated.
      </p>
      {error && <p className="form-alert" role="alert">{error}</p>}
      <div>
        <button type="button" onClick={() => void collect()} disabled={loading}>
          Collect now
        </button>{" "}
        <button type="button" onClick={() => void load()} disabled={loading}>
          Refresh
        </button>
      </div>
      <dl>
        <div><dt>Host CPU</dt><dd>{cpu ? `${cpu.value}%` : "Unavailable"}</dd></div>
        <div><dt>Host memory</dt><dd>{memory ? `${memory.value}%` : "Unavailable"}</dd></div>
        <div><dt>Disk utilization</dt><dd>{disk ? `${disk.value}%` : "Unavailable"}</dd></div>
        <div><dt>Container memory</dt><dd>{containerMemory ? `${containerMemory.value}%` : "Unavailable"}</dd></div>
        <div><dt>Process CPU</dt><dd>{processCpu ? `${processCpu.value}%` : "Unavailable"}</dd></div>
        <div><dt>Process RSS</dt><dd>{processRss ? `${processRss.value} bytes` : "Unavailable"}</dd></div>
        <div><dt>Collection lag</dt><dd>{summary?.lagMinutes === null || summary?.lagMinutes === undefined ? "No successful collection yet" : `${summary.lagMinutes} min`}</dd></div>
      </dl>
      {Object.keys(failures).length > 0 && (
        <>
          <h3>Collection failures (last run)</h3>
          <table>
            <thead><tr><th>Collector</th><th>Reason</th></tr></thead>
            <tbody>
              {Object.entries(failures).map(([name, reason]) => (
                <tr key={name}><td>{name}</td><td>{reason}</td></tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      <h3>Latest measurements</h3>
      {latest.length === 0 ? (
        <p>No host measurements recorded yet. Run a collection to populate.</p>
      ) : (
        <table>
          <thead>
            <tr><th>Scope</th><th>Subject</th><th>Metric</th><th>Value</th><th>Unit</th><th>Collected</th></tr>
          </thead>
          <tbody>
            {latest.map((row) => (
              <tr key={`${row.scope}:${row.subject}:${row.metric}`}>
                <td>{row.scope}</td>
                <td>{row.subject}</td>
                <td>{row.metric}</td>
                <td>{row.value}</td>
                <td>{row.unit}</td>
                <td>{formatDate(row.collectedAt)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h3>Collection runs</h3>
      {runs.length === 0 ? (
        <p>No collection runs recorded.</p>
      ) : (
        <table>
          <thead>
            <tr><th>Status</th><th>Samples</th><th>Started</th><th>Completed</th></tr>
          </thead>
          <tbody>
            {runs.map((run) => (
              <tr key={run.id}>
                <td>{run.status}</td>
                <td>{run.samplesWritten}</td>
                <td>{formatDate(run.startedAt)}</td>
                <td>{formatDate(run.completedAt)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
