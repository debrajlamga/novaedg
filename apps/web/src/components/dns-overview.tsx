"use client";

import Link from "next/link";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";

type DnsZoneStatus = "PENDING" | "ACTIVE" | "PAUSED" | "ERROR";

interface DnsZoneSummary {
  readonly id: string;
  readonly organizationId: string;
  readonly projectId: string | null;
  readonly domain: string;
  readonly status: DnsZoneStatus;
  readonly defaultTtl: number;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly _count: { readonly records: number };
}

interface DnsOverviewCounts {
  readonly totalZones: number;
  readonly activeZones: number;
  readonly pendingZones: number;
  readonly pausedZones: number;
  readonly errorZones: number;
  readonly totalRecords: number;
}

interface AuthoritativeStatus {
  readonly authoritative: {
    readonly mode: "LOCAL" | "SIMULATED" | "BLOCKED";
    readonly listening: boolean;
    readonly udpPort: number | null;
    readonly tcpPort: number | null;
    readonly loadedZoneCount: number;
    readonly queryCount: number;
    readonly publicOperational: false;
  };
}

function statusLabel(status: DnsZoneStatus): string {
  return status.charAt(0) + status.slice(1).toLowerCase();
}

export function DnsOverview() {
  const {
    organizations,
    projects,
    selectedOrganizationId,
    selectedProjectId,
  } = useDashboard();
  const selectedOrganization = organizations.find(
    (organization) => organization.id === selectedOrganizationId,
  );
  const canManageZones = ["owner", "admin"].includes(
    selectedOrganization?.role ?? "",
  );
  const [overview, setOverview] = useState<DnsOverviewCounts | null>(null);
  const [zones, setZones] = useState<readonly DnsZoneSummary[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [domain, setDomain] = useState("");
  const [projectId, setProjectId] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [authoritative, setAuthoritative] =
    useState<AuthoritativeStatus["authoritative"] | null>(null);

  useEffect(() => {
    setProjectId(selectedProjectId);
  }, [selectedOrganizationId, selectedProjectId]);

  const loadData = useCallback(async () => {
    if (!selectedOrganizationId) {
      setOverview(null);
      setZones([]);
      setNextCursor(null);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const zoneQuery = new URLSearchParams({
        organizationId: selectedOrganizationId,
        limit: "20",
      });
      if (search) zoneQuery.set("search", search);
      if (statusFilter) zoneQuery.set("status", statusFilter);
      const [summary, zonePage, auth] = await Promise.all([
        apiRequest<{ overview: DnsOverviewCounts }>(
          `/dns/overview?organizationId=${encodeURIComponent(selectedOrganizationId)}`,
        ),
        apiRequest<{
          zones: DnsZoneSummary[];
          pagination: { nextCursor: string | null };
        }>(`/dns/zones?${zoneQuery.toString()}`),
        apiRequest<AuthoritativeStatus>(
          "/authoritative/status",
        ).catch(() => null),
      ]);
      setOverview(summary.overview);
      setZones(zonePage.zones);
      setNextCursor(zonePage.pagination.nextCursor);
      setAuthoritative(auth?.authoritative ?? null);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load DNS zones.");
    } finally {
      setLoading(false);
    }
  }, [selectedOrganizationId, search, statusFilter]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  async function loadMore() {
    if (!selectedOrganizationId || !nextCursor) return;
    setLoadingMore(true);
    setError("");
    try {
      const query = new URLSearchParams({
        organizationId: selectedOrganizationId,
        limit: "20",
        cursor: nextCursor,
      });
      if (search) query.set("search", search);
      if (statusFilter) query.set("status", statusFilter);
      const result = await apiRequest<{
        zones: DnsZoneSummary[];
        pagination: { nextCursor: string | null };
      }>(`/dns/zones?${query.toString()}`);
      setZones((current) => [...current, ...result.zones]);
      setNextCursor(result.pagination.nextCursor);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load more DNS zones.");
    } finally {
      setLoadingMore(false);
    }
  }

  async function createZone(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedOrganizationId) return;
    setSubmitting(true);
    setError("");
    setNotice("");
    try {
      await apiRequest<{ zone: DnsZoneSummary }>(
        "/dns/zones",
        apiJson("POST", {
          organizationId: selectedOrganizationId,
          domain,
          projectId: projectId || null,
        }),
      );
      setDomain("");
      setNotice("Zone created as Pending. It is not published to authoritative DNS.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not create DNS zone.");
    } finally {
      setSubmitting(false);
    }
  }

  async function pauseZone(zone: DnsZoneSummary) {
    if (!window.confirm(`Pause control-plane changes for ${zone.domain}?`)) return;
    setError("");
    setNotice("");
    try {
      await apiRequest(`/dns/zones/${zone.id}/pause`, apiJson("POST"));
      setNotice(`${zone.domain} is paused in the control plane; no public authoritative DNS service is configured.`);
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not pause the DNS zone.");
    }
  }

  async function activateZone(zone: DnsZoneSummary) {
    setError("");
    setNotice("");
    try {
      await apiRequest<{ zone: DnsZoneSummary }>(
        `/dns/zones/${zone.id}/activate`,
        apiJson("POST"),
      );
      setNotice(`${zone.domain} is active in the local authoritative DNS server.`);
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Authoritative DNS is not configured.");
    }
  }

  async function deleteZone(zone: DnsZoneSummary) {
    if (!window.confirm(`Delete ${zone.domain} and all of its DNS records? This cannot be undone.`)) {
      return;
    }
    setError("");
    setNotice("");
    try {
      await apiRequest<void>(`/dns/zones/${zone.id}`, apiJson("DELETE"));
      setNotice(`${zone.domain} was deleted. Its audit history is retained.`);
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not delete the DNS zone.");
    }
  }

  if (!selectedOrganizationId) {
    return (
      <div className="dashboard-page">
        <div className="dashboard-page__heading">
          <p className="eyebrow">DNS CONTROL PLANE</p>
          <h1>DNS zones</h1>
          <p>Manage stored DNS configuration for an organization.</p>
        </div>
        <div className="dashboard-empty">
          <h2>Select or create an organization first</h2>
          <p>DNS zones are scoped to an organization and its members.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="dashboard-page">
      <div className="dashboard-page__heading">
        <p className="eyebrow">DNS CONTROL PLANE</p>
        <h1>DNS zones</h1>
        <p>
          Stored configuration for {selectedOrganization?.name ?? "your organization"}.
          NOVAEDGE is not publishing authoritative DNS.
        </p>
      </div>

      {error && <p className="form-alert" role="alert">{error}</p>}
      {notice && <p className="form-success" role="status">{notice}</p>}

      {authoritative && (
        <section className="dashboard-card" aria-label="Authoritative DNS status">
          <p className="eyebrow">AUTHORITATIVE DNS</p>
          <h2>{authoritative.listening ? "Local server listening" : "Not listening"}</h2>
          <p>
            Mode: {authoritative.mode} · Loaded zones: {authoritative.loadedZoneCount}
            · Queries: {authoritative.queryCount} · Public operational:
            {" "} {authoritative.publicOperational ? "Yes" : "No"}
          </p>
        </section>
      )}

      <section className="dns-stat-grid" aria-label="DNS zone totals">
        {[
          ["Total zones", overview?.totalZones],
          ["Active", overview?.activeZones],
          ["Pending", overview?.pendingZones],
          ["Paused", overview?.pausedZones],
          ["Total records", overview?.totalRecords],
        ].map(([label, count]) => (
          <div className="dns-stat" key={label}>
            <span>{label}</span>
            <strong>{loading && overview === null ? "…" : count ?? 0}</strong>
          </div>
        ))}
      </section>

      <section className="dashboard-card">
        <div className="dashboard-card__heading">
          <div>
            <p className="eyebrow">ZONE INVENTORY</p>
            <h2>Domains</h2>
          </div>
          <button
            className="button button--small button--outline"
            type="button"
            onClick={() => void loadData()}
            disabled={loading}
          >
            {loading ? "Loading…" : "Refresh"}
          </button>
        </div>

        <form
          className="dns-filter-form"
          onSubmit={(event) => {
            event.preventDefault();
            setSearch(searchInput.trim());
          }}
        >
          <label>
            <span>Search domain</span>
            <input
              value={searchInput}
              maxLength={253}
              onChange={(event) => setSearchInput(event.target.value)}
            />
          </label>
          <label>
            <span>Status</span>
            <select
              value={statusFilter}
              onChange={(event) => setStatusFilter(event.target.value)}
            >
              <option value="">All statuses</option>
              <option value="PENDING">Pending</option>
              <option value="ACTIVE">Active</option>
              <option value="PAUSED">Paused</option>
              <option value="ERROR">Error</option>
            </select>
          </label>
          <button className="button button--small button--outline" type="submit">
            Apply filters
          </button>
        </form>

        {loading && zones.length === 0 && <p role="status">Loading DNS zones…</p>}
        {!loading && zones.length === 0 && (
          <div className="dashboard-empty">
            <h3>No DNS zones found</h3>
            <p>Create a zone to manage its DNS records in the NOVAEDGE control plane.</p>
          </div>
        )}
        {zones.length > 0 && (
          <div className="dashboard-table-wrap">
            <table className="dashboard-table dns-table">
              <thead>
                <tr>
                  <th scope="col">Domain</th>
                  <th scope="col">Status</th>
                  <th scope="col">Records</th>
                  <th scope="col">Last modified</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {zones.map((zone) => (
                  <tr key={zone.id}>
                    <td>
                      <Link href={`/dashboard/dns/zones/${zone.id}`}>
                        <strong>{zone.domain}</strong>
                      </Link>
                    </td>
                    <td>
                      <span className={`dashboard-badge dns-status dns-status--${zone.status.toLowerCase()}`}>
                        {statusLabel(zone.status)}
                      </span>
                    </td>
                    <td>{zone._count.records}</td>
                    <td>{new Date(zone.updatedAt).toLocaleString()}</td>
                    <td>
                      <div className="dns-row-actions">
                        <Link className="button button--small button--outline" href={`/dashboard/dns/zones/${zone.id}`}>
                          Manage
                        </Link>
                        {canManageZones && zone.status !== "PAUSED" && (
                          <button
                            className="button button--small button--quiet"
                            type="button"
                            onClick={() => void pauseZone(zone)}
                          >
                            Pause
                          </button>
                        )}
                        {canManageZones && zone.status !== "ACTIVE" && (
                          <button
                            className="button button--small button--quiet"
                            type="button"
                            onClick={() => void activateZone(zone)}
                          >
                            Activate
                          </button>
                        )}
                        {canManageZones && (
                          <button
                            className="button button--small button--quiet dns-danger-action"
                            type="button"
                            onClick={() => void deleteZone(zone)}
                          >
                            Delete
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {nextCursor && (
          <button
            className="button button--small button--outline dns-load-more"
            type="button"
            onClick={() => void loadMore()}
            disabled={loadingMore}
          >
            {loadingMore ? "Loading…" : "Load more zones"}
          </button>
        )}
      </section>

      {canManageZones ? (
        <section className="dashboard-card">
          <p className="eyebrow">ADD A ZONE</p>
          <h2>Create a DNS zone</h2>
          <p className="dashboard-note">
            New zones are Pending until an authoritative DNS provider is integrated.
            Creating a zone does not publish DNS.
          </p>
          <form className="dashboard-form dns-zone-form" onSubmit={createZone}>
            <label htmlFor="dns-zone-domain">Domain name</label>
            <input
              id="dns-zone-domain"
              required
              maxLength={253}
              placeholder="example.com"
              value={domain}
              onChange={(event) => setDomain(event.target.value)}
            />
            <label htmlFor="dns-zone-project">Project (optional)</label>
            <select
              id="dns-zone-project"
              value={projectId}
              onChange={(event) => setProjectId(event.target.value)}
            >
              <option value="">No project</option>
              {projects.map((project) => (
                <option key={project.id} value={project.id}>
                  {project.name}
                </option>
              ))}
            </select>
            <button className="button button--primary" disabled={submitting}>
              {submitting ? "Creating…" : "Create zone"}
            </button>
          </form>
        </section>
      ) : (
        <p className="dashboard-note">
          Only organization owners and admins can create, pause or delete DNS zones.
          Developers can manage DNS records.
        </p>
      )}
    </div>
  );
}
