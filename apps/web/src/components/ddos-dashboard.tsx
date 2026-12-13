"use client";

import { useEffect, useState, type FormEvent } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";

interface Application {
  readonly id: string;
  readonly name: string;
}

interface Policy {
  readonly id: string;
  readonly hostname: string;
  readonly enabled: boolean;
  readonly emergencyMode: boolean;
  readonly sensitivity: "LOW" | "STANDARD" | "HIGH";
  readonly windowMs: number;
  readonly requestThreshold: number;
  readonly expensiveRequestThreshold: number;
  readonly expensiveEndpointPrefixes: readonly string[];
  readonly baselineMultiplier: number;
  readonly baselineLearningWindows: number;
  readonly baselineMinimumRequests: number;
  readonly methodDeviationPercent: number;
  readonly sourceConcentrationPercent: number;
  readonly sourceConcentrationDeviationPercent: number;
  readonly sourceConcentrationMinimumRequests: number;
  readonly slowRequestTimeoutMs: number;
  readonly suspiciousUserAgentPatterns: readonly string[];
  readonly suspiciousHeaderNames: readonly string[];
  readonly mitigationAction: "LOG" | "THROTTLE" | "BLOCK";
  readonly mitigationDurationSeconds: number;
  readonly maxInflightOriginRequests: number;
  readonly version: number;
  readonly status: "DISABLED" | "PENDING" | "ACTIVE" | "FAILED";
  readonly runtimeHash: string | null;
  readonly runtimeGeneration: number | null;
  readonly failureCode: string | null;
}

interface Event {
  readonly id: string;
  readonly hostname: string;
  readonly originId: string | null;
  readonly category: string;
  readonly confidence: number;
  readonly action: string;
  readonly policyVersion: number;
  readonly observedRequests: number;
  readonly baselineRequests: number;
  readonly observedDurationMs: number | null;
  readonly observedSharePercent: number | null;
  readonly firstSeenAt: string;
  readonly lastSeenAt: string;
  readonly mitigationExpiresAt: string | null;
}

interface Mitigation {
  readonly id: string;
  readonly hostname: string;
  readonly action: string;
  readonly expiresAt: string;
  readonly createdAt: string;
}

interface DdosData {
  readonly policies: readonly Policy[];
  readonly activeMitigations: readonly Mitigation[];
  readonly analytics: {
    readonly observedRequests: number;
    readonly observedIncomingBytes: number;
    readonly detectionEvents: number;
    readonly activeMitigations: number;
  };
  readonly telemetryScope: "HTTP_APPLICATION_LAYER";
}

export function DdosDashboard() {
  const { selectedOrganizationId } = useDashboard();
  const [applications, setApplications] = useState<readonly Application[]>([]);
  const [applicationId, setApplicationId] = useState("");
  const [editingPolicyId, setEditingPolicyId] = useState("");
  const [data, setData] = useState<DdosData | null>(null);
  const [events, setEvents] = useState<readonly Event[]>([]);
  const [nextEventCursor, setNextEventCursor] = useState<string | null>(null);
  const [actionFilter, setActionFilter] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [hostnameFilter, setHostnameFilter] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const editingPolicy = data?.policies.find((policy) => policy.id === editingPolicyId);

  async function loadApplications() {
    if (!selectedOrganizationId) {
      setApplications([]);
      setApplicationId("");
      return;
    }
    const result = await apiRequest<{ applications: Application[] }>(
      `/proxy-applications?organizationId=${selectedOrganizationId}&limit=100`,
    );
    setApplications(result.applications);
    if (!result.applications.some((item) => item.id === applicationId)) {
      setApplicationId(result.applications[0]?.id ?? "");
    }
  }

  async function load() {
    if (!selectedOrganizationId || !applicationId) {
      setData(null);
      setEvents([]);
      setNextEventCursor(null);
      return;
    }
    setError("");
    try {
      const eventQuery = new URLSearchParams({
        organizationId: selectedOrganizationId,
        limit: "50",
      });
      if (actionFilter) eventQuery.set("action", actionFilter);
      if (categoryFilter) eventQuery.set("category", categoryFilter);
      if (hostnameFilter.trim()) eventQuery.set("hostname", hostnameFilter.trim());
      const [overview, eventResult] = await Promise.all([
        apiRequest<DdosData>(
          `/proxy-applications/${applicationId}/ddos?organizationId=${selectedOrganizationId}`,
        ),
        apiRequest<{ events: Event[]; nextCursor: string | null }>(
          `/proxy-applications/${applicationId}/ddos/events?${eventQuery.toString()}`,
        ),
      ]);
      setData(overview);
      setEvents(eventResult.events);
      setNextEventCursor(eventResult.nextCursor);
      if (!overview.policies.some((policy) => policy.id === editingPolicyId)) {
        setEditingPolicyId("");
      }
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load DDoS protection data.");
    }
  }

  async function loadMoreEvents() {
    if (!selectedOrganizationId || !applicationId || !nextEventCursor) return;
    setError("");
    try {
      const eventQuery = new URLSearchParams({
        organizationId: selectedOrganizationId,
        limit: "50",
        cursor: nextEventCursor,
      });
      if (actionFilter) eventQuery.set("action", actionFilter);
      if (categoryFilter) eventQuery.set("category", categoryFilter);
      if (hostnameFilter.trim()) eventQuery.set("hostname", hostnameFilter.trim());
      const result = await apiRequest<{ events: Event[]; nextCursor: string | null }>(
        `/proxy-applications/${applicationId}/ddos/events?${eventQuery.toString()}`,
      );
      setEvents((current) => [...current, ...result.events]);
      setNextEventCursor(result.nextCursor);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load more events.");
    }
  }

  useEffect(() => {
    void loadApplications().catch((reason: unknown) => {
      setError(reason instanceof Error ? reason.message : "Could not load applications.");
    });
  }, [selectedOrganizationId]);

  useEffect(() => {
    void load();
  }, [selectedOrganizationId, applicationId]);

  async function savePolicy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedOrganizationId || !applicationId) return;
    const form = new FormData(event.currentTarget);
    setBusy(true);
    setError("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/ddos/policies?organizationId=${selectedOrganizationId}`,
        apiJson("PUT", {
          ...(editingPolicy ? { expectedVersion: editingPolicy.version } : {}),
          hostname: String(form.get("hostname") ?? ""),
          enabled: form.get("enabled") === "on",
          emergencyMode: form.get("emergencyMode") === "on",
          sensitivity: String(form.get("sensitivity")),
          windowMs: Number(form.get("windowSeconds")) * 1_000,
          requestThreshold: Number(form.get("requestThreshold")),
          expensiveRequestThreshold: Number(form.get("expensiveRequestThreshold")),
          expensiveEndpointPrefixes: String(form.get("expensiveEndpointPrefixes") ?? "")
            .split(",").map((prefix) => prefix.trim()).filter(Boolean),
          baselineMultiplier: Number(form.get("baselineMultiplier")),
          baselineLearningWindows: Number(form.get("baselineLearningWindows")),
          baselineMinimumRequests: Number(form.get("baselineMinimumRequests")),
          methodDeviationPercent: Number(form.get("methodDeviationPercent")),
          sourceConcentrationPercent: Number(form.get("sourceConcentrationPercent")),
          sourceConcentrationDeviationPercent: Number(
            form.get("sourceConcentrationDeviationPercent"),
          ),
          sourceConcentrationMinimumRequests: Number(
            form.get("sourceConcentrationMinimumRequests"),
          ),
          slowRequestTimeoutMs: Number(form.get("slowRequestTimeoutMs")),
          suspiciousUserAgentPatterns: String(
            form.get("suspiciousUserAgentPatterns") ?? "",
          ).split(",").map((pattern) => pattern.trim()).filter(Boolean),
          suspiciousHeaderNames: String(
            form.get("suspiciousHeaderNames") ?? "",
          ).split(",").map((name) => name.trim()).filter(Boolean),
          mitigationAction: String(form.get("mitigationAction")),
          mitigationDurationSeconds: Number(form.get("mitigationDurationSeconds")),
          maxInflightOriginRequests: Number(form.get("maxInflightOriginRequests")),
        }),
      );
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not save DDoS policy.");
    } finally {
      setBusy(false);
    }
  }

  async function activate() {
    if (!selectedOrganizationId || !applicationId) return;
    setBusy(true);
    setError("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/ddos/activate?organizationId=${selectedOrganizationId}`,
        apiJson("POST"),
      );
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not synchronize DDoS policy.");
    } finally {
      setBusy(false);
    }
  }

  async function expireMitigation(mitigation: Mitigation) {
    if (
      !selectedOrganizationId ||
      !applicationId ||
      !window.confirm(`Expire the ${mitigation.action} mitigation for ${mitigation.hostname}?`)
    ) return;
    setBusy(true);
    setError("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/ddos/mitigations/${mitigation.id}?organizationId=${selectedOrganizationId}`,
        { method: "DELETE" },
      );
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not expire mitigation.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="dashboard-page">
      <div className="dashboard-page__header">
        <div>
          <p className="dashboard-eyebrow">Security</p>
          <h1>DDoS Protection</h1>
          <p>Application-layer traffic detection and temporary mitigation.</p>
        </div>
        <label>
          Application
          <select
            value={applicationId}
            onChange={(event) => setApplicationId(event.target.value)}
            disabled={applications.length === 0}
          >
            {applications.length === 0 && <option value="">No applications</option>}
            {applications.map((application) => (
              <option key={application.id} value={application.id}>{application.name}</option>
            ))}
          </select>
        </label>
      </div>
      {error && <p className="form-alert" role="alert">{error}</p>}
      <div className="dashboard-grid dashboard-grid--two">
        <article className="dashboard-card">
          <h2>Observed HTTP traffic · last hour</h2>
          <p>Requests: <strong>{data?.analytics.observedRequests ?? 0}</strong></p>
          <p>Incoming bytes: <strong>{data?.analytics.observedIncomingBytes ?? 0}</strong></p>
          <p>Persisted detection windows: <strong>{data?.analytics.detectionEvents ?? 0}</strong></p>
          <p>Active source mitigations: <strong>{data?.analytics.activeMitigations ?? 0}</strong></p>
        </article>
        <article className="dashboard-card">
          <h2>Telemetry scope</h2>
          <p>Metrics are observed HTTP requests at the reverse proxy. This application does not inspect packets or provide upstream network-layer filtering.</p>
          <p>Runtime status becomes ACTIVE only after the proxy acknowledges the exact configuration version and hash.</p>
        </article>
      </div>

      <article className="dashboard-card">
        <h2>Hostname protection settings</h2>
        <p>Source concentration uses a bounded, approximate sketch and requires an established sample baseline. It is LOG-only unless emergency mode is explicitly enabled.</p>
        <label>Edit existing policy<select value={editingPolicyId} onChange={(event) => setEditingPolicyId(event.target.value)}><option value="">Create new hostname policy</option>{data?.policies.map((policy) => <option key={policy.id} value={policy.id}>{policy.hostname}</option>)}</select></label>
        <form key={editingPolicy?.id ?? "new-ddos-policy"} className="dashboard-form" onSubmit={(event) => void savePolicy(event)}>
          <label>Hostname<input name="hostname" required maxLength={253} placeholder="app.example.com" defaultValue={editingPolicy?.hostname ?? ""} /></label>
          <label>Sensitivity<select name="sensitivity" defaultValue={editingPolicy?.sensitivity ?? "STANDARD"}><option>LOW</option><option>STANDARD</option><option>HIGH</option></select></label>
          <label>Window seconds<select name="windowSeconds" defaultValue={String((editingPolicy?.windowMs ?? 10_000) / 1000)}><option value="10">10</option><option value="20">20</option><option value="30">30</option><option value="60">60</option></select></label>
          <label>Minimum requests<input name="requestThreshold" type="number" min={10} max={50000} defaultValue={editingPolicy?.requestThreshold ?? 100} /></label>
          <label>Expensive endpoint paths<input name="expensiveEndpointPrefixes" maxLength={1024} placeholder="/search, /reports/export" defaultValue={editingPolicy?.expensiveEndpointPrefixes.join(", ") ?? ""} /></label>
          <label>Expensive endpoint threshold<input name="expensiveRequestThreshold" type="number" min={10} max={10000} defaultValue={editingPolicy?.expensiveRequestThreshold ?? 20} /></label>
          <label>Baseline multiplier<input name="baselineMultiplier" type="number" min={1} max={20} step="0.5" defaultValue={editingPolicy?.baselineMultiplier ?? 3} /></label>
          <label>Baseline learning windows<input name="baselineLearningWindows" type="number" min={1} max={12} defaultValue={editingPolicy?.baselineLearningWindows ?? 12} /></label>
          <label>Baseline minimum requests<input name="baselineMinimumRequests" type="number" min={10} max={50000} defaultValue={editingPolicy?.baselineMinimumRequests ?? 50} /></label>
          <label>Method distribution deviation %<input name="methodDeviationPercent" type="number" min={10} max={100} defaultValue={editingPolicy?.methodDeviationPercent ?? 40} /></label>
          <label>Source concentration %<input name="sourceConcentrationPercent" type="number" min={50} max={100} defaultValue={editingPolicy?.sourceConcentrationPercent ?? 90} /></label>
          <label>Source share increase over baseline %<input name="sourceConcentrationDeviationPercent" type="number" min={10} max={100} defaultValue={editingPolicy?.sourceConcentrationDeviationPercent ?? 25} /></label>
          <label>Source concentration minimum requests<input name="sourceConcentrationMinimumRequests" type="number" min={20} max={50000} defaultValue={editingPolicy?.sourceConcentrationMinimumRequests ?? 100} /></label>
          <label>Slow request timeout ms<input name="slowRequestTimeoutMs" type="number" min={1000} max={120000} step={1000} defaultValue={editingPolicy?.slowRequestTimeoutMs ?? 30000} /></label>
          <label>Suspicious User-Agent tokens<input name="suspiciousUserAgentPatterns" maxLength={1300} placeholder="sqlmap, nikto (literal tokens)" defaultValue={editingPolicy?.suspiciousUserAgentPatterns.join(", ") ?? ""} /></label>
          <label>Suspicious header names<input name="suspiciousHeaderNames" maxLength={2600} placeholder="x-original-url, x-rewrite-url" defaultValue={editingPolicy?.suspiciousHeaderNames.join(", ") ?? ""} /></label>
          <label>Detection action<select name="mitigationAction" defaultValue={editingPolicy?.mitigationAction ?? "LOG"}><option>LOG</option><option>THROTTLE</option><option>BLOCK</option></select></label>
          <label>Mitigation seconds<input name="mitigationDurationSeconds" type="number" min={1} max={300} defaultValue={editingPolicy?.mitigationDurationSeconds ?? 60} /></label>
          <label>Maximum in-flight origin requests<input name="maxInflightOriginRequests" type="number" min={1} max={10000} defaultValue={editingPolicy?.maxInflightOriginRequests ?? 100} /></label>
          <label><input name="enabled" type="checkbox" defaultChecked={editingPolicy?.enabled ?? false} /> Enable detection</label>
          <label><input name="emergencyMode" type="checkbox" defaultChecked={editingPolicy?.emergencyMode ?? false} /> Emergency mode (force temporary BLOCK)</label>
          <button className="button" type="submit" disabled={busy || !applicationId}>Save policy</button>
          <button className="button button--outline" type="button" disabled={busy || !applicationId} onClick={() => void activate()}>Synchronize and activate</button>
        </form>
      </article>

      <article className="dashboard-card">
        <h2>Policy activation status</h2>
        <button className="button button--small button--outline" type="button" disabled={busy || !applicationId} onClick={() => void load()}>Refresh runtime status</button>
        {!data?.policies.length ? <p>No persisted hostname policies configured.</p> : (
          <div className="dashboard-table-wrap"><table className="dashboard-table">
            <thead><tr><th>Hostname</th><th>Detection</th><th>Action</th><th>Version</th><th>Runtime status</th></tr></thead>
            <tbody>{data.policies.map((policy) => (
              <tr key={policy.id}>
                <td>{policy.hostname}</td>
                <td>{policy.enabled ? "Enabled" : "Disabled"} · {policy.sensitivity} · {policy.windowMs / 1000}s</td>
                <td>{policy.emergencyMode ? "Emergency BLOCK" : policy.mitigationAction}</td>
                <td>v{policy.version}</td>
                <td>
                  <p>Saved: v{policy.version}</p>
                  <p>Pending: {policy.status === "PENDING" ? "awaiting runtime acknowledgement" : "no"}</p>
                  <p>Active: {policy.status === "ACTIVE" ? `acknowledged${policy.runtimeGeneration ? ` · generation ${policy.runtimeGeneration}` : ""}` : "no"}</p>
                  <p>Failed: {policy.status === "FAILED" ? (policy.failureCode ?? "failed") : "no"}</p>
                  <p>Unsupported: network-layer (L3/L4) protection is not provided; application-layer HTTP detection only</p>
                </td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </article>

      <article className="dashboard-card">
        <h2>Active mitigations</h2>
        {!data?.activeMitigations.length ? <p>No active source mitigations.</p> : (
          <div className="dashboard-table-wrap"><table className="dashboard-table">
            <thead><tr><th>Hostname</th><th>Action</th><th>Expires</th><th>Operator control</th></tr></thead>
            <tbody>{data.activeMitigations.map((mitigation) => (
              <tr key={mitigation.id}>
                <td>{mitigation.hostname}</td>
                <td>{mitigation.action}</td>
                <td>{new Date(mitigation.expiresAt).toLocaleString()}</td>
                <td><button className="button button--small button--outline" type="button" disabled={busy} onClick={() => void expireMitigation(mitigation)}>Expire mitigation</button></td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </article>

      <article className="dashboard-card">
        <h2>Detection and mitigation history</h2>
        <form className="dashboard-form" onSubmit={(event) => { event.preventDefault(); void load(); }} aria-label="DDoS event filters">
          <label>Action<select value={actionFilter} onChange={(event) => setActionFilter(event.target.value)}><option value="">All actions</option><option>LOG</option><option>THROTTLE</option><option>BLOCK</option></select></label>
          <label>Category<select value={categoryFilter} onChange={(event) => setCategoryFilter(event.target.value)}><option value="">All categories</option><option>HTTP_FLOOD</option><option>REQUEST_BURST</option><option>EXPENSIVE_ENDPOINT_FLOOD</option><option>ORIGIN_OVERLOAD</option><option>MITIGATION_ACTIVE</option><option>SLOW_REQUEST</option><option>SUSPICIOUS_USER_AGENT</option><option>SUSPICIOUS_HEADERS</option><option>ABNORMAL_METHOD_DISTRIBUTION</option><option>SOURCE_CONCENTRATION</option></select></label>
          <label>Hostname<input value={hostnameFilter} onChange={(event) => setHostnameFilter(event.target.value)} maxLength={253} /></label>
          <button className="button button--outline" type="submit" disabled={busy}>Apply filters</button>
        </form>
        {events.length === 0 ? <p>No persisted detection events match these filters.</p> : (
          <div className="dashboard-table-wrap"><table className="dashboard-table">
            <thead><tr><th>Time</th><th>Hostname / category</th><th>Confidence</th><th>Action</th><th>Requests / baseline</th><th>Version</th></tr></thead>
            <tbody>{events.map((event) => (
              <tr key={event.id}>
                <td>{new Date(event.lastSeenAt).toLocaleString()}</td>
                <td>{event.hostname} · {event.category}{event.originId ? ` · origin ${event.originId}` : ""}</td>
                <td>{event.confidence}%{event.observedSharePercent === null ? "" : ` · ${event.observedSharePercent}% ${event.category === "SOURCE_CONCENTRATION" ? "source share" : "method deviation"}`}{event.observedDurationMs === null ? "" : ` · ${event.observedDurationMs}ms`}</td>
                <td>{event.action}</td>
                <td>{event.observedRequests} / {event.baselineRequests}</td>
                <td>v{event.policyVersion}</td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
        {nextEventCursor && <button className="button button--outline" type="button" disabled={busy} onClick={() => void loadMoreEvents()}>Load more events</button>}
      </article>
    </section>
  );
}
