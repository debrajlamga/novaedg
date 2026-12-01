"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";

type VerificationMethod = "TXT" | "CNAME" | "HTTP" | "HTTPS";

interface VerificationInstructions {
  readonly method: VerificationMethod;
  readonly recordName: string;
  readonly recordType: "TXT" | "CNAME" | null;
  readonly recordValue: string | null;
  readonly httpPath: string | null;
  readonly responseBody: string | null;
}

interface DomainVerification {
  readonly id: string;
  readonly method: VerificationMethod;
  readonly status: "PENDING" | "VERIFIED" | "FAILED" | "EXPIRED";
  readonly expiresAt: string;
  readonly attemptCount: number;
  readonly lastCheckedAt: string | null;
  readonly verifiedAt: string | null;
  readonly instructions: VerificationInstructions | null;
}

interface ManagedDomain {
  readonly id: string;
  readonly organizationId: string;
  readonly projectId: string | null;
  readonly dnsZoneId: string | null;
  readonly domain: string;
  readonly status: string;
  readonly verificationStatus: string | null;
  readonly dnsStatus: string;
  readonly lastCheckedAt: string | null;
  readonly createdAt: string;
  readonly settings: { readonly label: string | null; readonly notes: string | null } | null;
  readonly dnsZone: {
    readonly id: string;
    readonly domain: string;
    readonly status: string;
    readonly _count: { readonly records: number };
  } | null;
  readonly verification: DomainVerification | null;
  readonly nameservers: readonly {
    readonly hostname: string;
    readonly kind: "EXPECTED" | "OBSERVED";
    readonly lastCheckedAt: string | null;
  }[];
}

interface DnsZoneOption {
  readonly id: string;
  readonly domain: string;
  readonly status: string;
}

interface DomainDns {
  readonly configured: boolean;
  readonly status: string;
  readonly zone: {
    readonly id: string;
    readonly domain: string;
    readonly status: string;
    readonly records: readonly {
      readonly id: string;
      readonly name: string;
      readonly type: string;
      readonly content: string;
      readonly ttl: number;
    }[];
  } | null;
  readonly activationAvailable: boolean;
}

interface DomainHistoryEntry {
  readonly id: string;
  readonly actorId: string | null;
  readonly operation: string;
  readonly previousValue: unknown;
  readonly newValue: unknown;
  readonly createdAt: string;
}

function statusLabel(status: string): string {
  return status.replaceAll("_", " ").toLowerCase().replace(/(^| )\w/g, (letter) =>
    letter.toUpperCase(),
  );
}

export function DomainDetails({ domainId }: { readonly domainId: string }) {
  const router = useRouter();
  const { organizations, projects, selectedOrganizationId } =
    useDashboard();
  const selectedOrganization = organizations.find(
    (organization) => organization.id === selectedOrganizationId,
  );
  const canManageDomains = ["owner", "admin"].includes(
    selectedOrganization?.role ?? "",
  );
  const canVerifyDomains = ["owner", "admin", "developer"].includes(
    selectedOrganization?.role ?? "",
  );
  const [domain, setDomain] = useState<ManagedDomain | null>(null);
  const [dns, setDns] = useState<DomainDns | null>(null);
  const [zones, setZones] = useState<readonly DnsZoneOption[]>([]);
  const [history, setHistory] = useState<readonly DomainHistoryEntry[]>([]);
  const [expectedNameservers, setExpectedNameservers] = useState("");
  const [label, setLabel] = useState("");
  const [notes, setNotes] = useState("");
  const [projectId, setProjectId] = useState("");
  const [zoneId, setZoneId] = useState("");
  const [verificationMethod, setVerificationMethod] = useState<VerificationMethod>("TXT");
  const [challengeInstructions, setChallengeInstructions] =
    useState<VerificationInstructions | null>(null);
  const [delegation, setDelegation] = useState<{
    readonly status: string;
    readonly expectedNameservers: readonly string[];
    readonly observedNameservers: readonly string[];
    readonly nameserverResponse: string;
    readonly soaResponse: string;
    readonly soa: unknown;
    readonly resolverUsed: string | null;
    readonly checkedAt: string;
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const loadData = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [domainResult, dnsResult, historyResult] = await Promise.all([
        apiRequest<{ domain: ManagedDomain }>(`/domains/${domainId}`),
        apiRequest<{ dns: DomainDns }>(`/domains/${domainId}/dns`),
        apiRequest<{ history: DomainHistoryEntry[] }>(`/domains/${domainId}/history?limit=50`),
      ]);
      const current = domainResult.domain;
      setDomain(current);
      setDns(dnsResult.dns);
      setHistory(historyResult.history);
      setExpectedNameservers(
        current.nameservers
          .filter((item) => item.kind === "EXPECTED")
          .map((item) => item.hostname)
          .join("\n"),
      );
      setLabel(current.settings?.label ?? "");
      setNotes(current.settings?.notes ?? "");
      setProjectId(current.projectId ?? "");
      setZoneId(current.dnsZoneId ?? "");
      if (current.verification) setVerificationMethod(current.verification.method);

      const zoneQuery = new URLSearchParams({
        organizationId: current.organizationId,
        limit: "100",
      });
      const zoneResult = await apiRequest<{ zones: DnsZoneOption[] }>(
        `/dns/zones?${zoneQuery.toString()}`,
      );
      setZones(zoneResult.zones);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load domain details.");
    } finally {
      setLoading(false);
    }
  }, [domainId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  async function saveSettings(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await apiRequest(`/domains/${domainId}`, apiJson("PATCH", {
        projectId: projectId || null,
        label: label || null,
        notes: notes || null,
        expectedNameservers: expectedNameservers
          .split(/\r?\n/)
          .map((item) => item.trim())
          .filter(Boolean),
      }));
      setNotice("Domain settings saved.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not save domain settings.");
    } finally {
      setBusy(false);
    }
  }

  async function startOrCheckVerification() {
    setBusy(true);
    setError("");
    setNotice("");
    setChallengeInstructions(null);
    try {
      const response = await apiRequest<{
        verification: DomainVerification;
        instructions?: VerificationInstructions;
        verified?: boolean;
        message?: string;
      }>(`/domains/${domainId}/verify`, apiJson("POST", { method: verificationMethod }));
      if (response.instructions) {
        setChallengeInstructions(response.instructions);
        setNotice(response.message ?? "A fresh challenge is ready. Publish it before checking again.");
      } else {
        setNotice(response.verified ? "Domain ownership verified." : "Ownership check completed.");
      }
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not check domain ownership.");
    } finally {
      setBusy(false);
    }
  }

  async function retryVerification() {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const response = await apiRequest<{
        instructions: VerificationInstructions;
      }>(`/domains/${domainId}/verification/retry`, apiJson("POST"));
      setChallengeInstructions(response.instructions);
      setNotice("A fresh challenge was issued; the previous token is no longer valid.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not issue a new challenge.");
    } finally {
      setBusy(false);
    }
  }

  async function checkNameservers() {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const result = await apiRequest<{
        check: {
          delegationStatus: string;
          expectedNameservers: string[];
          observedNameservers: string[];
          nameserverResponse: string;
          soaResponse: string;
          soa: unknown;
          resolverUsed: string | null;
          checkedAt: string;
        };
      }>(`/domains/${domainId}/nameservers/check`, apiJson("POST"));
      setDelegation({
        status: result.check.delegationStatus,
        expectedNameservers: result.check.expectedNameservers,
        observedNameservers: result.check.observedNameservers,
        nameserverResponse: result.check.nameserverResponse,
        soaResponse: result.check.soaResponse,
        soa: result.check.soa,
        resolverUsed: result.check.resolverUsed,
        checkedAt: result.check.checkedAt,
      });
      setNotice("Nameserver and SOA diagnostics completed using configured recursive resolvers.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not check nameservers.");
    } finally {
      setBusy(false);
    }
  }

  async function associateDnsZone(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await apiRequest(`/domains/${domainId}/dns/associate`, apiJson("POST", {
        zoneId: zoneId || null,
      }));
      setNotice(zoneId
        ? "DNS zone association saved. Its activation state is unchanged."
        : "DNS zone association removed.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update DNS association.");
    } finally {
      setBusy(false);
    }
  }

  async function removeDomain() {
    if (!domain || !window.confirm(`Remove ${domain.domain} from this organization?`)) return;
    setBusy(true);
    setError("");
    try {
      await apiRequest<void>(`/domains/${domainId}`, apiJson("DELETE"));
      router.replace("/dashboard/domains");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not remove the domain.");
      setBusy(false);
    }
  }

  if (loading && !domain) {
    return <div className="dashboard-loading" role="status">Loading domain details…</div>;
  }
  if (!domain) {
    return (
      <div className="dashboard-page">
        <p className="form-alert" role="alert">{error || "Domain not found."}</p>
        <Link className="button button--small button--outline" href="/dashboard/domains">
          Back to domains
        </Link>
      </div>
    );
  }

  const expected = domain.nameservers
    .filter((item) => item.kind === "EXPECTED")
    .map((item) => item.hostname);
  const observed = domain.nameservers
    .filter((item) => item.kind === "OBSERVED")
    .map((item) => item.hostname);
  const verification = domain.verification;
  const canRetry =
    canVerifyDomains &&
    verification !== null &&
    verification.status !== "VERIFIED";

  return (
    <div className="dashboard-page">
      <div className="dashboard-page__heading">
        <Link className="text-link domain-back-link" href="/dashboard/domains">
          ← All domains
        </Link>
        <p className="eyebrow">DOMAIN MANAGEMENT</p>
        <div className="domain-title">
          <div>
            <h1>{domain.domain}</h1>
            {domain.settings?.label && <p>{domain.settings.label}</p>}
          </div>
          <span className={`dashboard-badge domain-state domain-state--${domain.status.toLowerCase()}`}>
            {statusLabel(domain.status)}
          </span>
        </div>
        <p>
          Ownership verification and DNS hosting are separate. Adding this domain does not register it.
        </p>
      </div>

      {error && <p className="form-alert" role="alert">{error}</p>}
      {notice && <p className="form-success" role="status">{notice}</p>}

      <div className="domain-summary-grid">
        <section className="dashboard-card">
          <p className="eyebrow">OWNERSHIP</p>
          <h2>{statusLabel(domain.verificationStatus ?? "PENDING")}</h2>
          <p>
            {verification?.verifiedAt
              ? `Verified ${new Date(verification.verifiedAt).toLocaleString()}`
              : "Complete one of the ownership challenges below."}
          </p>
        </section>
        <section className="dashboard-card">
          <p className="eyebrow">DNS INTEGRATION</p>
          <h2>{statusLabel(domain.dnsStatus)}</h2>
          <p>
            {domain.dnsZone
              ? `Linked to ${domain.dnsZone.domain}; zone status is ${statusLabel(domain.dnsZone.status)}.`
              : "No DNS zone is associated with this domain."}
          </p>
        </section>
        <section className="dashboard-card">
          <p className="eyebrow">LAST CHECKED</p>
          <h2>{domain.lastCheckedAt ? new Date(domain.lastCheckedAt).toLocaleDateString() : "Not checked"}</h2>
          <p>{domain.lastCheckedAt ? new Date(domain.lastCheckedAt).toLocaleTimeString() : "Checks run only when requested."}</p>
        </section>
      </div>

      <section className="dashboard-card">
        <div className="dashboard-card__heading">
          <div>
            <p className="eyebrow">OWNERSHIP VERIFICATION</p>
            <h2>Prove control of this domain</h2>
          </div>
          {verification && (
            <span className={`dashboard-badge domain-state domain-state--${verification.status.toLowerCase()}`}>
              {statusLabel(verification.status)}
            </span>
          )}
        </div>
        <p className="dashboard-note">
          Challenge tokens expire {verification ? new Date(verification.expiresAt).toLocaleString() : "after 24 hours"}.
          Tokens are shown only when issued; if lost, request a fresh challenge.
        </p>
        <div className="domain-verify-controls">
          <label>
            <span>Verification method</span>
            <select
              value={verificationMethod}
              onChange={(event) => setVerificationMethod(event.target.value as VerificationMethod)}
              disabled={!canVerifyDomains || busy || verification?.status === "VERIFIED"}
            >
              <option value="TXT">DNS TXT record</option>
              <option value="CNAME">DNS CNAME record</option>
              <option value="HTTP">HTTP challenge</option>
              <option value="HTTPS">HTTPS challenge</option>
            </select>
          </label>
          {canVerifyDomains && verification?.status !== "VERIFIED" && (
            <button className="button button--primary" type="button" onClick={() => void startOrCheckVerification()} disabled={busy}>
              {busy ? "Checking…" : verification?.status === "PENDING" ? "Check ownership" : "Start verification"}
            </button>
          )}
          {canRetry && (
            <button className="button button--small button--outline" type="button" onClick={() => void retryVerification()} disabled={busy}>
              Issue fresh challenge
            </button>
          )}
        </div>
        {challengeInstructions && (
          <div className="domain-challenge" role="status">
            <h3>Publish this challenge</h3>
            {challengeInstructions.method === "HTTP" || challengeInstructions.method === "HTTPS" ? (
              <dl>
                <div><dt>URL</dt><dd><code>{challengeInstructions.method.toLowerCase()}://{domain.domain}{challengeInstructions.httpPath}</code></dd></div>
                <div><dt>Exact response body</dt><dd><code>{challengeInstructions.responseBody}</code></dd></div>
              </dl>
            ) : (
              <dl>
                <div><dt>Record name</dt><dd><code>{challengeInstructions.recordName}</code></dd></div>
                <div><dt>Record type</dt><dd><code>{challengeInstructions.recordType}</code></dd></div>
                <div><dt>Record value</dt><dd><code>{challengeInstructions.recordValue}</code></dd></div>
              </dl>
            )}
            <p>After DNS propagation or HTTP setup, use “Check ownership” to verify.</p>
          </div>
        )}
        {verification && !challengeInstructions && verification.status === "PENDING" && (
          <p className="dashboard-note">
            {verification.instructions?.recordValue || verification.instructions?.responseBody
              ? "The challenge is active. Publish the exact value shown in your saved challenge instructions."
              : "The secret is not recoverable. If you did not save it, issue a fresh challenge."}
          </p>
        )}
        {!canVerifyDomains && (
          <p className="dashboard-note">Owners, admins and developers can initiate ownership verification.</p>
        )}
      </section>

      <div className="dns-two-column">
        <section className="dashboard-card">
          <p className="eyebrow">NAMESERVER DIAGNOSTICS</p>
          <h2>Delegation and SOA</h2>
          <p>Queries use configured recursive resolvers; results do not prove NOVAEDGE is authoritative.</p>
          <div className="domain-nameserver-columns">
            <div>
              <h3>Expected</h3>
              {expected.length ? expected.map((server) => <code key={server}>{server}</code>) : <span>Not configured</span>}
            </div>
            <div>
              <h3>Observed</h3>
              {observed.length ? observed.map((server) => <code key={server}>{server}</code>) : <span>Not checked</span>}
            </div>
          </div>
          <button className="button button--small button--outline" type="button" onClick={() => void checkNameservers()} disabled={busy}>
            {busy ? "Checking…" : "Check NS and SOA"}
          </button>
          {delegation && (
            <div className="domain-diagnostic-result" role="status">
              <strong>Delegation: {statusLabel(delegation.status)}</strong>
              <p>NS: {delegation.nameserverResponse}; SOA: {delegation.soaResponse}</p>
              <p>Resolver: {delegation.resolverUsed ?? "none"} · {new Date(delegation.checkedAt).toLocaleString()}</p>
              {delegation.soa != null && (
                <pre>{JSON.stringify(delegation.soa as object, null, 2)}</pre>
              )}
            </div>
          )}
        </section>

        <section className="dashboard-card">
          <p className="eyebrow">DNS ZONE ASSOCIATION</p>
          <h2>DNS configuration</h2>
          <p>
            A verified domain may link to an existing same-organization zone. Association never activates a zone.
          </p>
          <form className="dashboard-form domain-create-form" onSubmit={associateDnsZone}>
            <label htmlFor="domain-dns-zone">Associated zone</label>
            <select
              id="domain-dns-zone"
              value={zoneId}
              onChange={(event) => setZoneId(event.target.value)}
              disabled={!canManageDomains || !domain.verification || domain.verification.status !== "VERIFIED"}
            >
              <option value="">No DNS zone</option>
              {zones.map((zone) => (
                <option key={zone.id} value={zone.id}>
                  {zone.domain} — {statusLabel(zone.status)}
                </option>
              ))}
            </select>
            {canManageDomains && (
              <button className="button button--small button--outline" disabled={busy}>
                Save association
              </button>
            )}
          </form>
          {dns?.zone && (
            <div className="domain-associated-zone">
              <p>
                Zone status: <strong>{statusLabel(dns.status)}</strong>. Activation unavailable until an authoritative provider exists.
              </p>
              <Link className="text-link" href={`/dashboard/dns/zones/${dns.zone.id}`}>
                Manage DNS records
              </Link>
              <div className="dashboard-table-wrap">
                <table className="dashboard-table">
                  <thead><tr><th scope="col">Name</th><th scope="col">Type</th><th scope="col">Value</th><th scope="col">TTL</th></tr></thead>
                  <tbody>
                    {dns.zone.records.map((record) => (
                      <tr key={record.id}>
                        <td>{record.name}</td>
                        <td>{record.type}</td>
                        <td className="domain-record-value">{record.content}</td>
                        <td>{record.ttl}</td>
                      </tr>
                    ))}
                    {dns.zone.records.length === 0 && (
                      <tr><td colSpan={4}>No DNS records are configured.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </section>
      </div>

      <section className="dashboard-card">
        <p className="eyebrow">DOMAIN SETTINGS</p>
        <h2>Organization configuration</h2>
        <form className="dashboard-form domain-settings-form" onSubmit={saveSettings}>
          <label htmlFor="domain-label">Label</label>
          <input id="domain-label" maxLength={120} value={label} onChange={(event) => setLabel(event.target.value)} disabled={!canManageDomains} />
          <label htmlFor="domain-project">Project</label>
          <select id="domain-project" value={projectId} onChange={(event) => setProjectId(event.target.value)} disabled={!canManageDomains}>
            <option value="">No project</option>
            {projects.map((project) => <option key={project.id} value={project.id}>{project.name}</option>)}
          </select>
          <label htmlFor="domain-notes">Notes</label>
          <textarea id="domain-notes" maxLength={500} rows={3} value={notes} onChange={(event) => setNotes(event.target.value)} disabled={!canManageDomains} />
          <label htmlFor="domain-expected-ns">Expected nameservers (one hostname per line)</label>
          <textarea id="domain-expected-ns" maxLength={2530} rows={3} value={expectedNameservers} onChange={(event) => setExpectedNameservers(event.target.value)} disabled={!canManageDomains} />
          {canManageDomains && <button className="button button--primary" disabled={busy}>{busy ? "Saving…" : "Save settings"}</button>}
        </form>
      </section>

      <section className="dashboard-card">
        <p className="eyebrow">ACTIVITY</p>
        <h2>Domain history</h2>
        {history.length === 0 ? (
          <div className="dashboard-empty"><p>No domain events yet.</p></div>
        ) : (
          <div className="dashboard-table-wrap">
            <table className="dashboard-table">
              <thead><tr><th scope="col">Event</th><th scope="col">Actor</th><th scope="col">Time</th><th scope="col">Changes</th></tr></thead>
              <tbody>
                {history.map((event) => (
                  <tr key={event.id}>
                    <td>{statusLabel(event.operation)}</td>
                    <td>{event.actorId ?? "System"}</td>
                    <td>{new Date(event.createdAt).toLocaleString()}</td>
                    <td>
                      <details className="dashboard-details">
                        <summary>View change</summary>
                        <pre>{JSON.stringify({ previous: event.previousValue, next: event.newValue }, null, 2)}</pre>
                      </details>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {canManageDomains && (
        <section className="dashboard-card domain-danger-zone">
          <p className="eyebrow">REMOVE DOMAIN</p>
          <h2>Remove from NOVAEDGE</h2>
          <p>Removal deletes the managed-domain configuration. Organization history is retained. It does not change registrar or DNS-provider records.</p>
          <button className="button button--small button--outline dns-danger-action" type="button" onClick={() => void removeDomain()} disabled={busy}>
            Remove domain
          </button>
        </section>
      )}
    </div>
  );
}
