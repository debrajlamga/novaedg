"use client";

import { useEffect, useState, type FormEvent } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";

interface Application { readonly id: string; readonly name: string }
interface Policy {
  readonly id: string; readonly hostname: string | null; readonly enabled: boolean;
  readonly status: string; readonly maxInspectionBodyBytes: number;
  readonly managedSensitivity: string; readonly desiredHash: string | null;
  readonly runtimeHash: string | null; readonly runtimeGeneration: number | null;
  readonly failureCode: string | null;
  readonly customRules: readonly CustomRule[];
  readonly unsupportedRules?: readonly {
    readonly id: string; readonly name: string; readonly category: string;
    readonly action: string; readonly reason: string;
  }[];
}
interface CustomRule {
  readonly id: string; readonly name: string; readonly category: string;
  readonly action: "BLOCK" | "ALLOW" | "LOG"; readonly priority: number;
  readonly enabled: boolean; readonly literal: string; readonly version: number;
}
interface WafEvent {
  readonly id: string; readonly hostname: string; readonly ruleId: string | null;
  readonly category: string | null; readonly action: "BLOCK" | "ALLOW" | "LOG";
  readonly method: string; readonly normalizedPath: string;
  readonly correlationId: string; readonly createdAt: string;
  readonly sourceIp: string | null;
}

export function WafDashboard() {
  const { selectedOrganizationId } = useDashboard();
  const [applications, setApplications] = useState<readonly Application[]>([]);
  const [applicationId, setApplicationId] = useState("");
  const [policies, setPolicies] = useState<readonly Policy[]>([]);
  const [managedRules, setManagedRules] = useState<readonly { id: string; name: string; category: string; action: string }[]>([]);
  const [events, setEvents] = useState<readonly WafEvent[]>([]);
  const [analytics, setAnalytics] = useState<{ detections: number; blocked: number; logged: number; categories: Record<string, number> } | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function load(applicationIdValue: string) {
    if (!selectedOrganizationId || !applicationIdValue) return;
    setError("");
    try {
      const [policyData, eventData, analyticsData, managedData] = await Promise.all([
        apiRequest<{ policies: Policy[] }>(`/proxy-applications/${applicationIdValue}/waf?organizationId=${selectedOrganizationId}`),
        apiRequest<{ events: WafEvent[] }>(`/proxy-applications/${applicationIdValue}/waf/events?organizationId=${selectedOrganizationId}&limit=50`),
        apiRequest<{ detections: number; blocked: number; logged: number; categories: Record<string, number> }>(`/proxy-applications/${applicationIdValue}/waf/analytics?organizationId=${selectedOrganizationId}&hours=24`),
        apiRequest<{ rules: { id: string; name: string; category: string; action: string }[] }>(`/waf/managed-rules?organizationId=${selectedOrganizationId}`),
      ]);
      setPolicies(policyData.policies);
      setEvents(eventData.events);
      setAnalytics(analyticsData);
      setManagedRules(managedData.rules);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load WAF data.");
    }
  }

  useEffect(() => {
    if (!selectedOrganizationId) return;
    apiRequest<{ applications: Application[] }>(`/proxy-applications?organizationId=${selectedOrganizationId}&limit=100`)
      .then((data) => {
        setApplications(data.applications ?? []);
        if (!applicationId && (data.applications ?? []).length > 0) {
          setApplicationId(data.applications[0]!.id);
        }
      })
      .catch((reason) => setError(reason instanceof Error ? reason.message : "Could not load applications."));
  }, [selectedOrganizationId]);

  useEffect(() => {
    if (applicationId) void load(applicationId);
  }, [applicationId, selectedOrganizationId]);

  async function savePolicy(enabled: boolean) {
    if (!applicationId || !selectedOrganizationId) return;
    setBusy(true);
    setError("");
    try {
      await apiRequest(`/proxy-applications/${applicationId}/waf?organizationId=${selectedOrganizationId}`, apiJson("PUT", { enabled }));
      await load(applicationId);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update WAF policy.");
    } finally {
      setBusy(false);
    }
  }

  async function activate() {
    if (!applicationId || !selectedOrganizationId) return;
    setBusy(true);
    setError("");
    try {
      await apiRequest(`/proxy-applications/${applicationId}/waf/activate?organizationId=${selectedOrganizationId}`, apiJson("POST"));
      await load(applicationId);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not activate WAF policy.");
    } finally {
      setBusy(false);
    }
  }

  async function toggleRule(rule: CustomRule) {
    if (!applicationId || !selectedOrganizationId) return;
    setBusy(true);
    setError("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/waf/rules/${rule.id}?organizationId=${selectedOrganizationId}`,
        apiJson("PATCH", { enabled: !rule.enabled }),
      );
      await load(applicationId);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update custom rule.");
    } finally {
      setBusy(false);
    }
  }

  async function deleteRule(rule: CustomRule) {
    if (!applicationId || !selectedOrganizationId) return;
    if (!window.confirm(`Delete custom rule "${rule.name}"? This takes effect after activation.`)) return;
    setBusy(true);
    setError("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/waf/rules/${rule.id}?organizationId=${selectedOrganizationId}`,
        { method: "DELETE" },
      );
      await load(applicationId);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not delete custom rule.");
    } finally {
      setBusy(false);
    }
  }

  async function addRule(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!applicationId || !selectedOrganizationId) return;
    const formElement = event.currentTarget;
    const policy = policies.find((entry) => entry.hostname === null) ?? policies[0];
    if (!policy) {
      setError("Create an application WAF policy before adding a custom rule.");
      return;
    }
    const form = new FormData(formElement);
    setBusy(true);
    setError("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/waf/policies/${policy.id}/custom-rules?organizationId=${selectedOrganizationId}`,
        apiJson("POST", {
          name: form.get("name"),
          category: form.get("category"),
          action: form.get("action"),
          priority: Number(form.get("priority")),
          enabled: true,
          literal: form.get("literal"),
        }),
      );
      await load(applicationId);
      formElement.reset();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not create custom rule.");
    } finally {
      setBusy(false);
    }
  }

  const appPolicy = policies.find((policy) => policy.hostname === null);

  return (
    <section className="dashboard-page">
      <div className="dashboard-page__header">
        <div>
          <p className="dashboard-eyebrow">Security</p>
          <h1>Web Application Firewall</h1>
        </div>
      </div>
      {error && <p className="form-alert" role="alert">{error}</p>}
      <label className="dashboard-field">
        <span>Proxy application</span>
        <select value={applicationId} onChange={(event) => setApplicationId(event.target.value)}>
          <option value="">Select application</option>
          {applications.map((application) => <option key={application.id} value={application.id}>{application.name}</option>)}
        </select>
      </label>
      {applicationId && (
        <>
          <div className="dashboard-grid dashboard-grid--two">
            <article className="dashboard-card">
              <h2>Policy</h2>
              <p>Saved state: <strong>{appPolicy?.status ?? "DISABLED"}</strong></p>
              <p>Enabled: <strong>{appPolicy?.enabled ? "Yes" : "No"}</strong></p>
              <p>
                Runtime enforcement:{" "}
                <strong>
                  {appPolicy?.status === "ACTIVE" && appPolicy.runtimeHash
                    ? "Active (proxy acknowledged)"
                    : appPolicy?.status === "FAILED"
                      ? "Failed — see error below"
                      : "Pending — saved but not yet acknowledged by the proxy"}
                </strong>
              </p>
              {appPolicy?.runtimeGeneration !== null && appPolicy?.runtimeGeneration !== undefined && (
                <p>Runtime generation: {appPolicy.runtimeGeneration}</p>
              )}
              {appPolicy?.failureCode && <p className="form-alert">{appPolicy.failureCode}</p>}
              {(appPolicy?.unsupportedRules ?? []).length > 0 && (
                <div className="form-alert" role="alert">
                  <p>Unsupported rules (not enforced):</p>
                  <ul>
                    {(appPolicy?.unsupportedRules ?? []).map((rule) => (
                      <li key={rule.id}>
                        <strong>{rule.name}</strong> · {rule.action} · {rule.reason}
                      </li>
                    ))}
                  </ul>
                  <p>CHALLENGE actions require a separate secure challenge flow and are never enforced as BLOCK, ALLOW or LOG.</p>
                </div>
              )}
              <div className="dashboard-actions">
                <button className="button" type="button" disabled={busy} onClick={() => void savePolicy(!appPolicy?.enabled)}>
                  {appPolicy?.enabled ? "Disable WAF" : "Enable WAF"}
                </button>
                <button className="button button--outline" type="button" disabled={busy} onClick={() => void activate()}>
                  Activate configuration
                </button>
              </div>
            </article>
            <article className="dashboard-card">
              <h2>24-hour overview</h2>
              <p>Detections: <strong>{analytics?.detections ?? 0}</strong></p>
              <p>Blocked: <strong>{analytics?.blocked ?? 0}</strong></p>
              <p>Logged: <strong>{analytics?.logged ?? 0}</strong></p>
            </article>
          </div>

          <article className="dashboard-card">
            <h2>Managed rule sets</h2>
            <ul className="dashboard-list">
              {managedRules.map((rule) => (
                <li key={rule.id}><strong>{rule.name}</strong> · {rule.category} · {rule.action}</li>
              ))}
            </ul>
          </article>

          <article className="dashboard-card">
            <h2>Custom rules</h2>
            <form onSubmit={addRule} className="dashboard-form">
              <input name="name" required minLength={2} maxLength={120} placeholder="Rule name" />
              <select name="category" defaultValue="SQLI">
                {["SQLI","XSS","PATH_TRAVERSAL","COMMAND_INJECTION","LFI","RFI","MALICIOUS_HEADER","PROTOCOL_ANOMALY","SUSPICIOUS_METHOD","MALFORMED_ENCODING"].map((category) => <option key={category}>{category}</option>)}
              </select>
              <select name="action" defaultValue="BLOCK"><option>BLOCK</option><option>ALLOW</option><option>LOG</option></select>
              <input name="priority" required type="number" min={0} max={100000} defaultValue={500} />
              <input name="literal" required maxLength={512} placeholder="Literal text to match" />
              <button className="button" type="submit" disabled={busy}>Add rule</button>
            </form>
            <ul className="dashboard-list">
              {(appPolicy?.customRules ?? []).map((rule) => (
                <li key={rule.id}>
                  <strong>{rule.name}</strong> · {rule.category} · {rule.action} · priority {rule.priority} · v{rule.version} · {rule.enabled ? "Enabled" : "Disabled"}
                  {" "}
                  <button className="button button--outline" type="button" disabled={busy} onClick={() => void toggleRule(rule)}>
                    {rule.enabled ? "Disable" : "Enable"}
                  </button>
                  {" "}
                  <button className="button button--outline" type="button" disabled={busy} onClick={() => void deleteRule(rule)}>
                    Delete
                  </button>
                </li>
              ))}
            </ul>
            <p>Supported actions: BLOCK, ALLOW, LOG. LOG evaluates and records without blocking (dry-run). CHALLENGE is not supported.</p>
          </article>

          <article className="dashboard-card">
            <h2>Security events</h2>
            {events.length === 0 ? <p>No persisted WAF events.</p> : (
              <div className="dashboard-table-wrap">
                <table className="dashboard-table">
                  <thead><tr><th>Time</th><th>Host</th><th>Action</th><th>Category</th><th>Rule</th><th>Method</th><th>Path</th></tr></thead>
                  <tbody>{events.map((event) => (
                    <tr key={event.id}>
                      <td>{new Date(event.createdAt).toLocaleString()}</td>
                      <td>{event.hostname}</td><td>{event.action}</td>
                      <td>{event.category ?? "—"}</td><td>{event.ruleId ?? "—"}</td>
                      <td>{event.method}</td><td>{event.normalizedPath}</td>
                    </tr>
                  ))}</tbody>
                </table>
              </div>
            )}
          </article>
        </>
      )}
    </section>
  );
}
