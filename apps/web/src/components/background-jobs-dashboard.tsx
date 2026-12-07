"use client";

import { useCallback, useEffect, useState } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";

type JobStatus =
  | "QUEUED"
  | "RUNNING"
  | "RETRY_SCHEDULED"
  | "SUCCEEDED"
  | "FAILED"
  | "DEAD_LETTER"
  | "CANCELLED";

interface QueueJob {
  readonly id: string;
  readonly jobType: string;
  readonly schemaVersion: number;
  readonly payload: unknown;
  readonly priority: number;
  readonly status: JobStatus;
  readonly availableAt: string;
  readonly attemptCount: number;
  readonly maxAttempts: number;
  readonly reprocessCount: number;
  readonly startedAt: string | null;
  readonly completedAt: string | null;
  readonly lastErrorCode: string | null;
  readonly createdAt: string;
}

interface QueueAttempt {
  readonly id: string;
  readonly attemptNumber: number;
  readonly workerId: string;
  readonly status: string;
  readonly startedAt: string;
  readonly completedAt: string | null;
  readonly durationMs: number | null;
  readonly errorCode: string | null;
  readonly errorClass: string | null;
}

interface QueueOverview {
  readonly counts: Partial<Record<JobStatus, number>>;
  readonly workers: readonly {
    readonly id: string;
    readonly status: string;
    readonly concurrency: number;
    readonly activeJobs: number;
    readonly startedAt: string;
    readonly lastHeartbeatAt: string;
    readonly health: "HEALTHY" | "STALE";
  }[];
}

function canWriteJobs(role: string | undefined): boolean {
  return ["owner", "admin", "developer"].includes(role?.toLowerCase() ?? "");
}

function canReprocess(role: string | undefined): boolean {
  return ["owner", "admin"].includes(role?.toLowerCase() ?? "");
}

function formatDate(value: string | null): string {
  return value ? new Date(value).toLocaleString() : "—";
}

export function BackgroundJobsDashboard() {
  const { selectedOrganizationId, organizations } = useDashboard();
  const role = organizations.find((organization) =>
    organization.id === selectedOrganizationId
  )?.role;
  const [overview, setOverview] = useState<QueueOverview | null>(null);
  const [jobs, setJobs] = useState<readonly QueueJob[]>([]);
  const [selectedJob, setSelectedJob] = useState<{
    readonly job: QueueJob & { readonly attempts: readonly QueueAttempt[] };
  } | null>(null);
  const [statusFilter, setStatusFilter] = useState("");
  const [typeFilter, setTypeFilter] = useState("");
  const [error, setError] = useState("");
  const [busyJobId, setBusyJobId] = useState("");

  const load = useCallback(async () => {
    if (!selectedOrganizationId) {
      setOverview(null);
      setJobs([]);
      setSelectedJob(null);
      return;
    }
    const query = new URLSearchParams({ limit: "50" });
    if (statusFilter) query.set("status", statusFilter);
    if (typeFilter) query.set("jobType", typeFilter);
    try {
      const [nextOverview, nextJobs] = await Promise.all([
        apiRequest<QueueOverview>(
          `/organizations/${selectedOrganizationId}/jobs/overview`,
        ),
        apiRequest<{ jobs: QueueJob[] }>(
          `/organizations/${selectedOrganizationId}/jobs?${query.toString()}`,
        ),
      ]);
      setOverview(nextOverview);
      setJobs(nextJobs.jobs);
      setError("");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load background jobs.");
    }
  }, [selectedOrganizationId, statusFilter, typeFilter]);

  useEffect(() => {
    void load();
    const interval = window.setInterval(() => void load(), 15_000);
    return () => window.clearInterval(interval);
  }, [load]);

  const openJob = async (jobId: string) => {
    if (!selectedOrganizationId) return;
    try {
      const detail = await apiRequest<{
        job: QueueJob & { readonly attempts: readonly QueueAttempt[] };
      }>(`/organizations/${selectedOrganizationId}/jobs/${jobId}`);
      setSelectedJob(detail);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load job details.");
    }
  };

  const runAction = async (job: QueueJob, action: "reprocess" | "cancel") => {
    if (!selectedOrganizationId) return;
    setBusyJobId(job.id);
    try {
      await apiRequest(
        `/organizations/${selectedOrganizationId}/jobs/${job.id}/${action}`,
        apiJson("POST", {}),
      );
      if (selectedJob?.job.id === job.id) setSelectedJob(null);
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : `Could not ${action} this job.`);
    } finally {
      setBusyJobId("");
    }
  };

  if (!selectedOrganizationId) {
    return <section className="dashboard-card"><h1>Background jobs</h1><p>Select an organization to view its queue.</p></section>;
  }

  const statuses: readonly JobStatus[] = [
    "QUEUED",
    "RUNNING",
    "RETRY_SCHEDULED",
    "SUCCEEDED",
    "FAILED",
    "DEAD_LETTER",
    "CANCELLED",
  ];

  return (
    <div className="dashboard-page">
      <header className="dashboard-page__header">
        <div>
          <p className="eyebrow">Operations</p>
          <h1>Background jobs</h1>
          <p>Persisted queue state, worker heartbeats, and bounded execution history.</p>
        </div>
        <button className="button button--outline" type="button" onClick={() => void load()}>
          Refresh
        </button>
      </header>
      {error && <p className="form-alert" role="alert">{error}</p>}

      <section className="dashboard-card" aria-label="Queue overview">
        <div className="dashboard-card__heading"><h2>Queue overview</h2></div>
        <div className="analytics-metric-grid">
          {statuses.map((status) => (
            <article className="analytics-metric" key={status}>
              <span>{status.replaceAll("_", " ").toLowerCase()}</span>
              <strong>{overview?.counts[status] ?? "—"}</strong>
            </article>
          ))}
        </div>
      </section>

      <section className="dashboard-card" aria-label="Background workers">
        <div className="dashboard-card__heading"><h2>Workers</h2></div>
        {!overview ? (
          <p>Loading worker health...</p>
        ) : overview.workers.length === 0 ? (
          <p>No worker heartbeat has been recorded.</p>
        ) : (
          <ul>
            {overview.workers.map((worker) => (
              <li key={worker.id}>
                <strong>{worker.id.slice(0, 8)}</strong>
                {" — "}{worker.health.toLowerCase()} / {worker.status.toLowerCase()}
                {" · "}{worker.activeJobs}/{worker.concurrency} active
                {" · heartbeat "}{formatDate(worker.lastHeartbeatAt)}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="dashboard-card" aria-label="Job list">
        <div className="dashboard-card__heading">
          <h2>Jobs</h2>
          <div className="form-grid">
            <label>
              Status
              <select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}>
                <option value="">All statuses</option>
                {statuses.map((status) => <option key={status} value={status}>{status}</option>)}
              </select>
            </label>
            <label>
              Type
              <select value={typeFilter} onChange={(event) => setTypeFilter(event.target.value)}>
                <option value="">All types</option>
                <option value="DOMAIN_MONITOR">Domain monitor</option>
                <option value="DOMAIN_VERIFICATION">Domain verification</option>
                <option value="TLS_RENEWAL_DISPATCH">TLS renewal dispatch</option>
              </select>
            </label>
          </div>
        </div>
        {!overview ? (
          <p>Loading persisted jobs...</p>
        ) : jobs.length === 0 ? (
          <p>No persisted jobs match this filter.</p>
        ) : (
          <div className="dashboard-table-wrap">
            <table className="dashboard-table">
              <thead>
                <tr><th>Job</th><th>Type</th><th>Status</th><th>Attempts</th><th>Created</th><th>Actions</th></tr>
              </thead>
              <tbody>
                {jobs.map((job) => (
                  <tr key={job.id}>
                    <td><button className="button button--text" type="button" onClick={() => void openJob(job.id)}>{job.id.slice(0, 8)}</button></td>
                    <td>{job.jobType}</td>
                    <td>{job.status}</td>
                    <td>{job.attemptCount}/{job.maxAttempts}</td>
                    <td>{formatDate(job.createdAt)}</td>
                    <td>
                      {canReprocess(role) && ["FAILED", "DEAD_LETTER"].includes(job.status) && (
                        <button className="button button--small button--outline" type="button" disabled={busyJobId === job.id} onClick={() => void runAction(job, "reprocess")}>Reprocess</button>
                      )}
                      {canWriteJobs(role) && ["QUEUED", "RETRY_SCHEDULED"].includes(job.status) && (
                        <button className="button button--small button--outline" type="button" disabled={busyJobId === job.id} onClick={() => void runAction(job, "cancel")}>Cancel</button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selectedJob && (
        <section className="dashboard-card" aria-label="Job details">
          <div className="dashboard-card__heading">
            <h2>Job {selectedJob.job.id}</h2>
            <button className="button button--small button--outline" type="button" onClick={() => setSelectedJob(null)}>Close</button>
          </div>
          <dl>
            <dt>Type / schema</dt><dd>{selectedJob.job.jobType} / v{selectedJob.job.schemaVersion}</dd>
            <dt>Status</dt><dd>{selectedJob.job.status}</dd>
            <dt>Next scheduled</dt><dd>{formatDate(selectedJob.job.availableAt)}</dd>
            <dt>Last error code</dt><dd>{selectedJob.job.lastErrorCode ?? "—"}</dd>
            <dt>Payload</dt><dd><code>{JSON.stringify(selectedJob.job.payload)}</code></dd>
          </dl>
          <h3>Attempt history</h3>
          {selectedJob.job.attempts.length === 0 ? <p>No attempts have run.</p> : (
            <ul>
              {selectedJob.job.attempts.map((attempt) => (
                <li key={attempt.id}>
                  #{attempt.attemptNumber} {attempt.status} · {attempt.durationMs ?? "—"} ms
                  {" · "}{formatDate(attempt.startedAt)}
                  {attempt.errorCode ? ` · ${attempt.errorCode}` : ""}
                  {attempt.errorClass ? ` (${attempt.errorClass})` : ""}
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
    </div>
  );
}
