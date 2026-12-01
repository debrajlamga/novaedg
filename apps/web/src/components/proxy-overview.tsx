"use client";

import Link from "next/link";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";
import {
  proxyStatusLabel,
  type ProxySyncStatus,
} from "@/lib/proxy-dashboard";

interface ProxyApplicationSummary {
  readonly id: string;
  readonly organizationId: string;
  readonly projectId: string | null;
  readonly name: string;
  readonly slug: string;
  readonly description: string | null;
  readonly status: "DRAFT" | "ACTIVE" | "DISABLED" | "ARCHIVED";
  readonly hostnameCount: number;
  readonly originCount: number;
  readonly healthSummary: {
    readonly totalOrigins: number;
    readonly healthy: number;
    readonly degraded: number;
    readonly unhealthy: number;
    readonly unknown: number;
    readonly disabled: number;
  };
  readonly activeConfigurationVersion: {
    readonly id: string;
    readonly version: number;
    readonly snapshotHash: string;
  } | null;
  readonly synchronization: {
    readonly desiredVersion: number | null;
    readonly runtimeVersion: number | null;
    readonly status: ProxySyncStatus;
    readonly lastSuccessAt: string | null;
    readonly lastAttemptAt: string | null;
  } | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export function ProxyOverview() {
  const {
    organizations,
    projects,
    selectedOrganizationId,
    selectedProjectId,
  } = useDashboard();
  const selectedOrganization = organizations.find(
    (organization) => organization.id === selectedOrganizationId,
  );
  const canManage = ["owner", "admin", "developer"].includes(
    selectedOrganization?.role ?? "",
  );
  const [applications, setApplications] = useState<readonly ProxyApplicationSummary[]>([]);
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [description, setDescription] = useState("");
  const [projectId, setProjectId] = useState("");

  useEffect(() => setProjectId(selectedProjectId), [selectedOrganizationId, selectedProjectId]);

  const loadApplications = useCallback(async () => {
    if (!selectedOrganizationId) {
      setApplications([]);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const query = new URLSearchParams({
        organizationId: selectedOrganizationId,
        limit: "50",
      });
      if (projectId) query.set("projectId", projectId);
      const result = await apiRequest<{ applications: ProxyApplicationSummary[] }>(
        `/proxy-applications?${query.toString()}`,
      );
      setApplications(result.applications);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load proxy applications.");
    } finally {
      setLoading(false);
    }
  }, [selectedOrganizationId, projectId]);

  useEffect(() => {
    void loadApplications();
  }, [loadApplications]);

  async function createApplication(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedOrganizationId) return;
    setSubmitting(true);
    setError("");
    setNotice("");
    try {
      await apiRequest(
        "/proxy-applications",
        apiJson("POST", {
          organizationId: selectedOrganizationId,
          projectId: projectId || null,
          name,
          slug,
          description: description || null,
        }),
      );
      setName("");
      setSlug("");
      setDescription("");
      setNotice("Proxy application created as a draft.");
      await loadApplications();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not create the proxy application.");
    } finally {
      setSubmitting(false);
    }
  }

  if (!selectedOrganizationId) {
    return (
      <div className="dashboard-page">
        <div className="dashboard-page__heading">
          <p className="eyebrow">PROXY CONTROL PLANE</p>
          <h1>Proxy applications</h1>
        </div>
        <div className="dashboard-empty">
          <h2>Select or create an organization first</h2>
          <p>Proxy applications and runtime status are private to their organization.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="dashboard-page">
      <div className="dashboard-page__heading">
        <p className="eyebrow">PROXY CONTROL PLANE</p>
        <h1>Proxy applications</h1>
        <p>Manage local proxy configuration and compare desired versus acknowledged runtime state.</p>
      </div>
      {error && <p className="form-alert" role="alert">{error}</p>}
      {notice && <p className="form-success" role="status">{notice}</p>}

      {canManage && (
        <section className="dashboard-card">
          <div className="dashboard-card__heading">
            <h2>Create application</h2>
          </div>
          <form className="dashboard-form" onSubmit={createApplication}>
            <label>
              Name
              <input value={name} onChange={(event) => setName(event.target.value)} required />
            </label>
            <label>
              Slug
              <input value={slug} onChange={(event) => setSlug(event.target.value.toLowerCase())} pattern="[a-z0-9](?:[a-z0-9]|-(?:[a-z0-9]|-)*[a-z0-9])*" required />
            </label>
            <label>
              Project
              <select value={projectId} onChange={(event) => setProjectId(event.target.value)}>
                <option value="">No project</option>
                {projects.map((project) => (
                  <option key={project.id} value={project.id}>{project.name}</option>
                ))}
              </select>
            </label>
            <label>
              Description
              <textarea value={description} onChange={(event) => setDescription(event.target.value)} />
            </label>
            <button className="button button--primary" type="submit" disabled={submitting}>
              {submitting ? "Creating…" : "Create application"}
            </button>
          </form>
        </section>
      )}

      <section className="dashboard-card">
        <div className="dashboard-card__heading">
          <h2>Applications</h2>
          <button className="button button--outline button--small" type="button" onClick={() => void loadApplications()} disabled={loading}>
            {loading ? "Refreshing…" : "Refresh"}
          </button>
        </div>
        {loading ? (
          <p role="status">Loading proxy applications…</p>
        ) : applications.length === 0 ? (
          <div className="dashboard-empty">
            <h3>No proxy applications</h3>
            <p>Create an application to configure hostnames and origins.</p>
          </div>
        ) : (
          <div className="dashboard-table-wrap">
            <table className="dashboard-table proxy-table">
              <thead>
                <tr>
                  <th>Application</th>
                  <th>Status</th>
                  <th>Hostnames / origins</th>
                  <th>Origin health</th>
                  <th>Active</th>
                  <th>Desired / actual runtime</th>
                  <th>Synchronization</th>
                  <th>Last success</th>
                </tr>
              </thead>
              <tbody>
                {applications.map((application) => (
                  <tr key={application.id}>
                    <td>
                      <strong><Link href={`/dashboard/proxy/${application.id}`}>{application.name}</Link></strong>
                      <br /><code>{application.slug}</code>
                    </td>
                    <td><span className="dashboard-badge">{application.status}</span></td>
                    <td>{application.hostnameCount} / {application.originCount}</td>
                    <td>
                      <div className="proxy-health-overview">
                        <strong>{application.healthSummary.totalOrigins} total</strong>
                        <span>{application.healthSummary.healthy} healthy · {application.healthSummary.degraded} degraded</span>
                        <span>{application.healthSummary.unhealthy} unhealthy · {application.healthSummary.unknown} unknown</span>
                        <span>{application.healthSummary.disabled} monitoring off</span>
                      </div>
                    </td>
                    <td>{application.activeConfigurationVersion ? `v${application.activeConfigurationVersion.version}` : "None"}</td>
                    <td>
                      v{application.synchronization?.desiredVersion ?? "—"} / v{application.synchronization?.runtimeVersion ?? "—"}
                    </td>
                    <td>
                      <span className={`dashboard-badge proxy-status--${application.synchronization?.status?.toLowerCase() ?? "unknown"}`}>
                        {proxyStatusLabel(application.synchronization?.status)}
                      </span>
                    </td>
                    <td>{application.synchronization?.lastSuccessAt ? new Date(application.synchronization.lastSuccessAt).toLocaleString() : "Never"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
