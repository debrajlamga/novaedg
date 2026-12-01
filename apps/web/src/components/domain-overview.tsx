"use client";

import Link from "next/link";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";

type DomainStatus =
  | "PENDING_VERIFICATION"
  | "VERIFICATION_FAILED"
  | "DNS_NOT_CONFIGURED"
  | "DNS_PENDING_ACTIVATION"
  | "DNS_ACTIVE"
  | "DNS_ERROR"
  | "PAUSED";

interface ManagedDomain {
  readonly id: string;
  readonly domain: string;
  readonly status: DomainStatus;
  readonly verificationStatus: string | null;
  readonly dnsStatus: string;
  readonly lastCheckedAt: string | null;
  readonly createdAt: string;
  readonly dnsZone: { readonly id: string; readonly status: string } | null;
}

interface DomainOverviewCounts {
  readonly totalDomains: number;
  readonly verifiedDomains: number;
  readonly pendingDomains: number;
  readonly failedVerifications: number;
  readonly dnsConfiguredDomains: number;
  readonly dnsActiveDomains: number;
}

const domainStatuses: readonly DomainStatus[] = [
  "PENDING_VERIFICATION",
  "VERIFICATION_FAILED",
  "DNS_NOT_CONFIGURED",
  "DNS_PENDING_ACTIVATION",
  "DNS_ACTIVE",
  "DNS_ERROR",
  "PAUSED",
];

function statusLabel(status: string): string {
  return status.replaceAll("_", " ").toLowerCase().replace(/(^| )\w/g, (letter) =>
    letter.toUpperCase(),
  );
}

export function DomainOverview() {
  const { organizations, projects, selectedOrganizationId, selectedProjectId } =
    useDashboard();
  const selectedOrganization = organizations.find(
    (organization) => organization.id === selectedOrganizationId,
  );
  const canManageDomains = ["owner", "admin"].includes(
    selectedOrganization?.role ?? "",
  );
  const [overview, setOverview] = useState<DomainOverviewCounts | null>(null);
  const [domains, setDomains] = useState<readonly ManagedDomain[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [domainName, setDomainName] = useState("");
  const [projectId, setProjectId] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  useEffect(() => {
    setProjectId(selectedProjectId);
  }, [selectedOrganizationId, selectedProjectId]);

  const loadData = useCallback(async () => {
    if (!selectedOrganizationId) {
      setOverview(null);
      setDomains([]);
      setNextCursor(null);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const query = new URLSearchParams({
        organizationId: selectedOrganizationId,
        limit: "20",
      });
      if (search) query.set("search", search);
      if (statusFilter) query.set("status", statusFilter);
      const [summary, page] = await Promise.all([
        apiRequest<{ overview: DomainOverviewCounts }>(
          `/domains/overview?organizationId=${encodeURIComponent(selectedOrganizationId)}`,
        ),
        apiRequest<{
          domains: ManagedDomain[];
          pagination: { nextCursor: string | null };
        }>(`/domains?${query.toString()}`),
      ]);
      setOverview(summary.overview);
      setDomains(page.domains);
      setNextCursor(page.pagination.nextCursor);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load domains.");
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
      const page = await apiRequest<{
        domains: ManagedDomain[];
        pagination: { nextCursor: string | null };
      }>(`/domains?${query.toString()}`);
      setDomains((current) => [...current, ...page.domains]);
      setNextCursor(page.pagination.nextCursor);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load more domains.");
    } finally {
      setLoadingMore(false);
    }
  }

  async function addDomain(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedOrganizationId) return;
    setSubmitting(true);
    setError("");
    setNotice("");
    try {
      await apiRequest("/domains", apiJson("POST", {
        organizationId: selectedOrganizationId,
        domain: domainName,
        projectId: projectId || null,
      }));
      setDomainName("");
      setNotice("Domain added. Ownership is pending verification; no registration or DNS hosting is implied.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not add the domain.");
    } finally {
      setSubmitting(false);
    }
  }

  if (!selectedOrganizationId) {
    return (
      <div className="dashboard-page">
        <div className="dashboard-page__heading">
          <p className="eyebrow">DOMAIN MANAGEMENT</p>
          <h1>Domains</h1>
          <p>Manage domain ownership status and DNS setup for an organization.</p>
        </div>
        <div className="dashboard-empty">
          <h2>Select or create an organization first</h2>
          <p>Managed domains are private to the organization that added them.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="dashboard-page">
      <div className="dashboard-page__heading">
        <p className="eyebrow">DOMAIN MANAGEMENT</p>
        <h1>Domains</h1>
        <p>
          Manage ownership verification for {selectedOrganization?.name ?? "your organization"}.
          Domain registration and authoritative DNS hosting are not provided.
        </p>
      </div>

      {error && <p className="form-alert" role="alert">{error}</p>}
      {notice && <p className="form-success" role="status">{notice}</p>}

      <section className="dns-stat-grid domain-stat-grid" aria-label="Domain totals">
        {[
          ["Total domains", overview?.totalDomains],
          ["Verified", overview?.verifiedDomains],
          ["Pending", overview?.pendingDomains],
          ["Failed checks", overview?.failedVerifications],
          ["DNS zones linked", overview?.dnsConfiguredDomains],
          ["DNS active", overview?.dnsActiveDomains],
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
            <p className="eyebrow">DOMAIN INVENTORY</p>
            <h2>Managed domains</h2>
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
              {domainStatuses.map((status) => (
                <option key={status} value={status}>{statusLabel(status)}</option>
              ))}
            </select>
          </label>
          <button className="button button--small button--outline" type="submit">
            Apply filters
          </button>
        </form>

        {loading && domains.length === 0 && <p role="status">Loading domains…</p>}
        {!loading && domains.length === 0 && (
          <div className="dashboard-empty">
            <h3>No managed domains found</h3>
            <p>Add a domain you control to begin a real ownership-verification challenge.</p>
          </div>
        )}
        {domains.length > 0 && (
          <div className="dashboard-table-wrap">
            <table className="dashboard-table">
              <thead>
                <tr>
                  <th scope="col">Domain</th>
                  <th scope="col">Ownership</th>
                  <th scope="col">DNS status</th>
                  <th scope="col">Last checked</th>
                  <th scope="col">Added</th>
                </tr>
              </thead>
              <tbody>
                {domains.map((domain) => (
                  <tr key={domain.id}>
                    <td>
                      <Link href={`/dashboard/domains/${domain.id}`}>
                        <strong>{domain.domain}</strong>
                      </Link>
                    </td>
                    <td>
                      <span className={`dashboard-badge domain-state domain-state--${domain.status.toLowerCase()}`}>
                        {statusLabel(domain.status)}
                      </span>
                    </td>
                    <td>{statusLabel(domain.dnsStatus)}</td>
                    <td>{domain.lastCheckedAt ? new Date(domain.lastCheckedAt).toLocaleString() : "Not checked"}</td>
                    <td>{new Date(domain.createdAt).toLocaleDateString()}</td>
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
            {loadingMore ? "Loading…" : "Load more domains"}
          </button>
        )}
      </section>

      {canManageDomains ? (
        <section className="dashboard-card">
          <p className="eyebrow">ADD DOMAIN</p>
          <h2>Manage an existing domain</h2>
          <p className="dashboard-note">
            Adding a domain does not register it or change its DNS. Ownership must be verified separately.
          </p>
          <form className="dashboard-form domain-create-form" onSubmit={addDomain}>
            <label htmlFor="managed-domain-name">Domain name</label>
            <input
              id="managed-domain-name"
              required
              maxLength={253}
              autoComplete="url"
              placeholder="example.com"
              value={domainName}
              onChange={(event) => setDomainName(event.target.value)}
            />
            <label htmlFor="managed-domain-project">Project (optional)</label>
            <select
              id="managed-domain-project"
              value={projectId}
              onChange={(event) => setProjectId(event.target.value)}
            >
              <option value="">No project</option>
              {projects.map((project) => (
                <option key={project.id} value={project.id}>{project.name}</option>
              ))}
            </select>
            <button className="button button--primary" disabled={submitting}>
              {submitting ? "Adding…" : "Add domain"}
            </button>
          </form>
        </section>
      ) : (
        <p className="dashboard-note">
          Only organization owners and admins can add or remove managed domains.
        </p>
      )}
    </div>
  );
}
