"use client";

import { useEffect, useState, type FormEvent } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";

interface Application { readonly id: string; readonly name: string }
interface Policy {
  readonly id: string;
  readonly proxyApplicationId: string | null;
  readonly hostname: string | null;
  readonly endpointPattern: string | null;
  readonly methods: readonly string[];
  readonly scopeTypes: readonly string[];
  readonly algorithm: "SLIDING_WINDOW" | "TOKEN_BUCKET";
  readonly action: "BLOCK" | "LOG";
  readonly enabled: boolean;
  readonly priority: number;
  readonly version: number;
  readonly requestLimit: number | null;
  readonly windowMs: number | null;
  readonly bucketCapacity: number | null;
  readonly refillPerSecond: number | null;
  readonly activationStatus: string;
  readonly activeVersion: number | null;
  readonly activationError: string | null;
}
interface Event {
  readonly id: string;
  readonly policyId: string;
  readonly hostname: string | null;
  readonly action: string;
  readonly endpoint: string;
  readonly method: string;
  readonly limitValue: number;
  readonly remaining: number;
  readonly createdAt: string;
}

export function RateLimitDashboard() {
  const { selectedOrganizationId } = useDashboard();
  const [applications, setApplications] = useState<readonly Application[]>([]);
  const [policies, setPolicies] = useState<readonly Policy[]>([]);
  const [events, setEvents] = useState<readonly Event[]>([]);
  const [eventAction, setEventAction] = useState("");
  const [eventHostname, setEventHostname] = useState("");
  const [eventEndpoint, setEventEndpoint] = useState("");
  const [eventMethod, setEventMethod] = useState("");
  const [analyticsDays, setAnalyticsDays] = useState("7");
  const [analytics, setAnalytics] = useState<{ totalDecisions: number; blockedRequests: number } | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function load() {
    if (!selectedOrganizationId) return;
    setError("");
    try {
      const eventQuery = new URLSearchParams({ organizationId: selectedOrganizationId, limit: "50" });
      if (eventAction) eventQuery.set("action", eventAction);
      if (eventHostname.trim()) eventQuery.set("hostname", eventHostname.trim());
      if (eventEndpoint.trim()) eventQuery.set("endpoint", eventEndpoint.trim());
      if (eventMethod) eventQuery.set("method", eventMethod);
      const analyticsTo = new Date();
      const analyticsFrom = new Date(analyticsTo.getTime() - Number(analyticsDays) * 86_400_000);
      const analyticsQuery = new URLSearchParams({
        organizationId: selectedOrganizationId,
        from: analyticsFrom.toISOString(),
        to: analyticsTo.toISOString(),
      });
      const [policyResult, eventResult, analyticsResult, appResult] = await Promise.all([
        apiRequest<{ policies: Policy[] }>(`/rate-limits/policies?organizationId=${selectedOrganizationId}`),
        apiRequest<{ events: Event[] }>(`/rate-limits/events?${eventQuery.toString()}`),
        apiRequest<{ totalDecisions: number; blockedRequests: number }>(`/rate-limits/analytics?${analyticsQuery.toString()}`),
        apiRequest<{ applications: Application[] }>(`/proxy-applications?organizationId=${selectedOrganizationId}&limit=100`),
      ]);
      setPolicies(policyResult.policies);
      setEvents(eventResult.events);
      setAnalytics(analyticsResult);
      setApplications(appResult.applications ?? []);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load rate-limit data.");
    }
  }

  useEffect(() => { void load(); }, [selectedOrganizationId]);

  async function createPolicy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedOrganizationId) return;
    const form = new FormData(event.currentTarget);
    const applicationId = String(form.get("applicationId") ?? "");
    const algorithm = String(form.get("algorithm"));
    const endpoint = String(form.get("endpoint") ?? "").trim();
    setBusy(true);
    setError("");
    try {
      await apiRequest("/rate-limits/policies?organizationId=" + selectedOrganizationId, apiJson("POST", {
        proxyApplicationId: applicationId || null,
        hostname: String(form.get("hostname") ?? "").trim() || null,
        endpointPattern: endpoint || null,
        methods: String(form.get("method") ?? "") ? [String(form.get("method"))] : [],
        scopeTypes: [String(form.get("scope"))],
        algorithm,
        action: String(form.get("action")),
        enabled: true,
        priority: Number(form.get("priority")),
        ...(algorithm === "SLIDING_WINDOW"
          ? { requestLimit: Number(form.get("limit")), windowMs: Number(form.get("windowSeconds")) * 1000 }
          : { bucketCapacity: Number(form.get("capacity")), refillPerSecond: Number(form.get("refill")) }),
      }));
      event.currentTarget.reset();
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not create policy.");
    } finally {
      setBusy(false);
    }
  }

  function applyFilters(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void load();
  }

  async function updatePolicy(policy: Policy, enabled: boolean) {
    if (!selectedOrganizationId) return;
    setBusy(true);
    setError("");
    try {
      await apiRequest(`/rate-limits/policies/${policy.id}?organizationId=${selectedOrganizationId}`, apiJson("PATCH", { enabled, expectedVersion: policy.version }));
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update policy.");
    } finally {
      setBusy(false);
    }
  }

  async function editPolicy(event: FormEvent<HTMLFormElement>, policy: Policy) {
    event.preventDefault();
    if (!selectedOrganizationId) return;
    const form = new FormData(event.currentTarget);
    const algorithm = String(form.get("algorithm"));
    const methods = String(form.get("methods") ?? "")
      .split(",").map((method) => method.trim().toUpperCase()).filter(Boolean);
    const scopeTypes = form.getAll("scopeTypes").map(String);
    setBusy(true);
    setError("");
    try {
      await apiRequest(`/rate-limits/policies/${policy.id}?organizationId=${selectedOrganizationId}`, apiJson("PATCH", {
        expectedVersion: policy.version,
        algorithm,
        action: String(form.get("action")),
        priority: Number(form.get("priority")),
        scopeTypes,
        methods,
        hostname: String(form.get("hostname") ?? "").trim() || null,
        endpointPattern: String(form.get("endpointPattern") ?? "").trim() || null,
        ...(algorithm === "SLIDING_WINDOW"
          ? {
            requestLimit: Number(form.get("requestLimit")),
            windowMs: Number(form.get("windowSeconds")) * 1000,
          }
          : {
            bucketCapacity: Number(form.get("bucketCapacity")),
            refillPerSecond: Number(form.get("refillPerSecond")),
          }),
      }));
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update policy.");
    } finally {
      setBusy(false);
    }
  }

  async function deletePolicy(policy: Policy) {
    if (!selectedOrganizationId || !window.confirm("Delete this rate-limit policy?")) return;
    setBusy(true);
    setError("");
    try {
      await apiRequest(`/rate-limits/policies/${policy.id}?organizationId=${selectedOrganizationId}`, { method: "DELETE" });
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not delete policy.");
    } finally {
      setBusy(false);
    }
  }

  async function activate(applicationId: string) {
    if (!selectedOrganizationId) return;
    setBusy(true);
    setError("");
    try {
      await apiRequest(`/proxy-applications/${applicationId}/rate-limits/activate?organizationId=${selectedOrganizationId}`, apiJson("POST"));
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not activate policy.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="dashboard-page">
      <div className="dashboard-page__header">
        <div><p className="dashboard-eyebrow">Security</p><h1>Advanced Rate Limiting</h1></div>
      </div>
      {error && <p className="form-alert" role="alert">{error}</p>}
      <div className="dashboard-grid dashboard-grid--two">
        <article className="dashboard-card"><h2>Recent overview</h2>
          <p>Persisted exceeded decisions: <strong>{analytics?.totalDecisions ?? 0}</strong></p>
          <p>Blocked requests: <strong>{analytics?.blockedRequests ?? 0}</strong></p>
          <p>Shared PostgreSQL storage provides atomic updates on this deployment; cross-node global consistency is not independently verified.</p>
        </article>
        <article className="dashboard-card"><h2>Response semantics</h2>
          <p>BLOCK policies return 429 with Retry-After. RateLimit-Limit is the configured capacity, Remaining is the immediate post-request capacity, and Reset is seconds until the limit replenishes.</p>
          <p>USER and API_KEY scopes apply to API (non-proxy) policies only. Proxy policies cannot resolve user or API-key identities and reject those scopes; use SOURCE_IP, ORGANIZATION, APPLICATION, HOSTNAME, or ENDPOINT for proxy traffic.</p>
        </article>
      </div>
      <form className="dashboard-form" onSubmit={applyFilters} aria-label="Rate-limit event filters">
        <label>Event action<select value={eventAction} onChange={(event) => setEventAction(event.target.value)}><option value="">All exceeded actions</option><option>BLOCK</option><option>LOG</option></select></label>
        <label>Hostname<input value={eventHostname} onChange={(event) => setEventHostname(event.target.value)} maxLength={253} placeholder="Filter hostname" /></label>
        <label>Endpoint<input value={eventEndpoint} onChange={(event) => setEventEndpoint(event.target.value)} maxLength={512} placeholder="Normalized path" /></label>
        <label>Method<select value={eventMethod} onChange={(event) => setEventMethod(event.target.value)}><option value="">All methods</option>{["GET", "POST", "PUT", "PATCH", "DELETE", "OTHER"].map((method) => <option key={method}>{method}</option>)}</select></label>
        <label>Analytics period<select value={analyticsDays} onChange={(event) => setAnalyticsDays(event.target.value)}><option value="1">24 hours</option><option value="7">7 days</option><option value="30">30 days</option></select></label>
        <button className="button button--outline" type="submit">Apply filters</button>
      </form>

      <article className="dashboard-card">
        <h2>Create policy</h2>
        <form className="dashboard-form" onSubmit={createPolicy}>
          <select name="applicationId" defaultValue=""><option value="">API / organization policy</option>
            {applications.map((application) => <option key={application.id} value={application.id}>{application.name}</option>)}
          </select>
          <select name="scope" defaultValue="SOURCE_IP">
            {["SOURCE_IP", "ORGANIZATION", "APPLICATION", "HOSTNAME", "ENDPOINT"].map((scope) => <option key={scope}>{scope}</option>)}
            <option value="USER" disabled>USER (API policies only)</option>
            <option value="API_KEY" disabled>API_KEY (API policies only)</option>
          </select>
          <input name="hostname" maxLength={253} placeholder="Optional proxy hostname" />
          <input name="endpoint" maxLength={512} placeholder="Exact route path (optional)" />
          <select name="method" defaultValue=""><option value="">All methods</option>{["GET","POST","PUT","PATCH","DELETE"].map((method) => <option key={method}>{method}</option>)}</select>
          <select name="algorithm" defaultValue="SLIDING_WINDOW"><option value="SLIDING_WINDOW">Sliding window</option><option value="TOKEN_BUCKET">Token bucket</option></select>
          <input name="limit" type="number" min={1} max={10000} defaultValue={100} aria-label="Request limit" />
          <input name="windowSeconds" type="number" min={1} max={86400} defaultValue={60} aria-label="Window seconds" />
          <input name="capacity" type="number" min={1} max={10000} defaultValue={100} aria-label="Token capacity" />
          <input name="refill" type="number" min={0.0001} step="0.1" defaultValue={10} aria-label="Tokens per second" />
          <select name="action" defaultValue="BLOCK"><option>BLOCK</option><option>LOG</option></select>
          <input name="priority" type="number" min={0} max={100000} defaultValue={100} aria-label="Policy priority" />
          <button className="button" type="submit" disabled={busy || !selectedOrganizationId}>Create policy</button>
        </form>
      </article>

      <article className="dashboard-card"><h2>Policies</h2>
        {policies.length === 0 ? <p>No persisted policies configured.</p> : (
          <div className="dashboard-table-wrap"><table className="dashboard-table">
            <thead><tr><th>Algorithm / limit</th><th>Scope</th><th>Target</th><th>Action</th><th>Version / activation</th><th>Controls</th></tr></thead>
            <tbody>{policies.map((policy) => {
              const application = applications.find((item) => item.id === policy.proxyApplicationId);
              return <tr key={policy.id}>
                <td>{policy.algorithm === "SLIDING_WINDOW" ? `${policy.requestLimit} / ${policy.windowMs} ms` : `${policy.bucketCapacity} tokens; ${policy.refillPerSecond}/s`}</td>
                <td>{policy.scopeTypes.join(" + ")}</td>
                <td>{application?.name ?? "API"}{policy.hostname ? ` · ${policy.hostname}` : ""}{policy.endpointPattern ? ` · ${policy.endpointPattern}` : ""}</td>
                <td>{policy.action} {policy.enabled ? "· enabled" : "· disabled"}</td>
                <td>
                  <p>Saved: v{policy.version}</p>
                  <p>Pending: {policy.activationStatus === "PENDING" ? "awaiting runtime acknowledgement" : "no"}</p>
                  <p>Active: {policy.activationStatus === "ACTIVE" && policy.activeVersion !== null ? `v${policy.activeVersion} acknowledged` : "no"}</p>
                  <p>Failed: {policy.activationStatus === "FAILED" ? (policy.activationError ?? "failed") : "no"}</p>
                  <p>Unsupported: {policy.proxyApplicationId !== null && policy.scopeTypes.some((scope) => scope === "USER" || scope === "API_KEY") ? "USER/API_KEY not resolvable by proxy" : "no"}</p>
                </td>
                <td><div className="dashboard-actions">
                  <button className="button button--small button--outline" type="button" disabled={busy} onClick={() => void updatePolicy(policy, !policy.enabled)}>{policy.enabled ? "Disable" : "Enable"}</button>
                  {application && <button className="button button--small button--outline" type="button" disabled={busy} onClick={() => void activate(application.id)}>Activate</button>}
                  <button className="button button--small button--outline" type="button" disabled={busy} onClick={() => void deletePolicy(policy)}>Delete</button>
                </div>
                <details>
                  <summary>Edit policy</summary>
                  <form className="dashboard-form" onSubmit={(event) => void editPolicy(event, policy)}>
                    <label>Algorithm<select name="algorithm" defaultValue={policy.algorithm}><option value="SLIDING_WINDOW">Sliding window</option><option value="TOKEN_BUCKET">Token bucket</option></select></label>
                    <label>Action<select name="action" defaultValue={policy.action}><option>BLOCK</option><option>LOG</option></select></label>
                    <label>Priority<input name="priority" type="number" min={0} max={100000} defaultValue={policy.priority} /></label>
                    <label>Scopes<select name="scopeTypes" multiple defaultValue={[...policy.scopeTypes]}>
                      {["SOURCE_IP", "ORGANIZATION", "APPLICATION", "HOSTNAME", "ENDPOINT"].map((scope) => <option key={scope}>{scope}</option>)}
                      {policy.proxyApplicationId === null && ["USER", "API_KEY"].map((scope) => <option key={scope}>{scope}</option>)}
                    </select></label>
                    {policy.proxyApplicationId !== null && <p>USER/API_KEY scopes are unsupported for proxy policies.</p>}
                    <label>Hostname<input name="hostname" maxLength={253} defaultValue={policy.hostname ?? ""} /></label>
                    <label>Exact endpoint<input name="endpointPattern" maxLength={512} defaultValue={policy.endpointPattern ?? ""} /></label>
                    <label>Methods (comma separated)<input name="methods" defaultValue={policy.methods.join(",")} /></label>
                    <label>Requests/window<input name="requestLimit" type="number" min={1} max={10000} defaultValue={policy.requestLimit ?? policy.bucketCapacity ?? 1} /></label>
                    <label>Window seconds<input name="windowSeconds" type="number" min={1} max={86400} defaultValue={Math.max(1, Math.ceil((policy.windowMs ?? 1000) / 1000))} /></label>
                    <label>Bucket capacity<input name="bucketCapacity" type="number" min={1} max={10000} defaultValue={policy.bucketCapacity ?? policy.requestLimit ?? 1} /></label>
                    <label>Refill per second<input name="refillPerSecond" type="number" min={0.0001} step="0.1" defaultValue={policy.refillPerSecond ?? 1} /></label>
                    <button className="button button--small" type="submit" disabled={busy}>Save policy</button>
                  </form>
                </details></td>
              </tr>;
            })}</tbody>
          </table></div>
        )}
      </article>

      <article className="dashboard-card"><h2>Exceeded request events</h2>
        {events.length === 0 ? <p>No persisted rate-limit events.</p> : (
          <div className="dashboard-table-wrap"><table className="dashboard-table">
            <thead><tr><th>Time</th><th>Policy</th><th>Host</th><th>Action</th><th>Method / endpoint</th><th>Limit / remaining</th></tr></thead>
            <tbody>{events.map((item) => <tr key={item.id}>
              <td>{new Date(item.createdAt).toLocaleString()}</td><td>{item.policyId}</td><td>{item.hostname ?? "—"}</td><td>{item.action}</td>
              <td>{item.method} {item.endpoint}</td><td>{item.limitValue} / {item.remaining}</td>
            </tr>)}</tbody>
          </table></div>
        )}
      </article>
    </section>
  );
}
