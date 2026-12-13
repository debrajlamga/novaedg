"use client";

import { useEffect, useState, type FormEvent } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";

interface Application {
  readonly id: string;
  readonly name: string;
}

interface FirewallRule {
  readonly id: string;
  readonly name: string;
  readonly priority: number;
  readonly network: string;
  readonly action: "ALLOW" | "BLOCK" | "LOG";
  readonly enabled: boolean;
  readonly startsAt: string | null;
  readonly expiresAt: string | null;
}

interface FirewallPolicy {
  readonly id: string;
  readonly hostname: string | null;
  readonly enabled: boolean;
  readonly defaultAction: "ALLOW" | "BLOCK" | "LOG";
  readonly rules: readonly FirewallRule[];
  readonly version: number;
  readonly status: string;
  readonly desiredHash: string | null;
  readonly runtimeHash: string | null;
  readonly runtimeGeneration: number | null;
  readonly failureCode: string | null;
}

interface FirewallEvent {
  readonly id: string;
  readonly hostname: string;
  readonly ruleId: string | null;
  readonly policyVersion: number;
  readonly action: "ALLOW" | "BLOCK" | "LOG";
  readonly sourceIdentity: string;
  readonly ipFamily: number;
  readonly matchedNetwork: string | null;
  readonly method: string;
  readonly normalizedPath: string;
  readonly requestCount: string;
  readonly createdAt: string;
}

interface FirewallIntelligence {
  readonly available: boolean;
  readonly provider: string | null;
  readonly dataVersion: string | null;
  readonly updatedAt: string | null;
  readonly reason: string;
}

interface FirewallVersion {
  readonly id: string;
  readonly version: number;
  readonly snapshot: {
    readonly hostname: string | null;
    readonly enabled: boolean;
    readonly defaultAction: "ALLOW" | "BLOCK" | "LOG";
    readonly rules: readonly FirewallRule[];
  };
  readonly createdAt: string;
}

export function FirewallDashboard() {
  const { selectedOrganizationId } = useDashboard();
  const [applications, setApplications] = useState<readonly Application[]>([]);
  const [applicationId, setApplicationId] = useState("");
  const [policies, setPolicies] = useState<readonly FirewallPolicy[]>([]);
  const [policyId, setPolicyId] = useState("");
  const [events, setEvents] = useState<readonly FirewallEvent[]>([]);
  const [analytics, setAnalytics] = useState({ ALLOW: "0", BLOCK: "0", LOG: "0", total: "0" });
  const [versions, setVersions] = useState<readonly FirewallVersion[]>([]);
  const [asn, setAsn] = useState<FirewallIntelligence | null>(null);
  const [geoip, setGeoip] = useState<FirewallIntelligence | null>(null);
  const [hostname, setHostname] = useState("");
  const [enabled, setEnabled] = useState(false);
  const [defaultAction, setDefaultAction] = useState<FirewallRule["action"]>("ALLOW");
  const [rules, setRules] = useState<readonly FirewallRule[]>([]);
  const [newRuleName, setNewRuleName] = useState("");
  const [newRulePriority, setNewRulePriority] = useState(100);
  const [newRuleNetwork, setNewRuleNetwork] = useState("");
  const [newRuleAction, setNewRuleAction] = useState<FirewallRule["action"]>("BLOCK");
  const [newRuleStartsAt, setNewRuleStartsAt] = useState("");
  const [newRuleExpiresAt, setNewRuleExpiresAt] = useState("");
  const [eventAction, setEventAction] = useState("");
  const [eventHostname, setEventHostname] = useState("");
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  async function load(applicationIdValue: string) {
    if (!selectedOrganizationId || !applicationIdValue) return;
    setError("");
    try {
      const eventParams = new URLSearchParams({
        organizationId: selectedOrganizationId,
        limit: "50",
        hours: "24",
      });
      if (eventAction) eventParams.set("action", eventAction);
      if (eventHostname.trim()) eventParams.set("hostname", eventHostname.trim());
      const [policyData, eventData, analyticsData] = await Promise.all([
        apiRequest<{
          policies: FirewallPolicy[];
          intelligence: { asn: FirewallIntelligence; geoip: FirewallIntelligence };
        }>(`/proxy-applications/${applicationIdValue}/firewall?organizationId=${selectedOrganizationId}`),
        apiRequest<{ events: FirewallEvent[] }>(
          `/proxy-applications/${applicationIdValue}/firewall/events?${eventParams.toString()}`,
        ),
        apiRequest<typeof analytics>(
          `/proxy-applications/${applicationIdValue}/firewall/analytics?organizationId=${selectedOrganizationId}&hours=24`,
        ),
      ]);
      setPolicies(policyData.policies);
      setEvents(eventData.events);
      setAnalytics(analyticsData);
      setAsn(policyData.intelligence.asn);
      setGeoip(policyData.intelligence.geoip);
      if (!policyData.policies.some((policy) => policy.id === policyId)) {
        const selected = policyData.policies[0];
        setPolicyId(selected?.id ?? "");
        setHostname(selected?.hostname ?? "");
        setEnabled(selected?.enabled ?? false);
        setDefaultAction(selected?.defaultAction ?? "ALLOW");
        setRules(selected?.rules ?? []);
        if (selected) await loadVersions(selected.id);
        else setVersions([]);
      }
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load firewall data.");
    }
  }

  async function loadVersions(selectedPolicyId: string) {
    if (!selectedOrganizationId || !selectedPolicyId) return;
    const data = await apiRequest<{ versions: FirewallVersion[] }>(
      `/firewall/policies/${selectedPolicyId}/history?organizationId=${selectedOrganizationId}`,
    );
    setVersions(data.versions);
  }

  useEffect(() => {
    if (!selectedOrganizationId) return;
    apiRequest<{ applications: Application[] }>(
      `/proxy-applications?organizationId=${selectedOrganizationId}&limit=100`,
    ).then((data) => {
      setApplications(data.applications ?? []);
      if (!applicationId && (data.applications ?? []).length > 0) {
        setApplicationId(data.applications[0]!.id);
      }
    }).catch((reason) => {
      setError(reason instanceof Error ? reason.message : "Could not load applications.");
    });
  }, [selectedOrganizationId]);

  useEffect(() => {
    if (applicationId) void load(applicationId);
  }, [applicationId, selectedOrganizationId, eventAction, eventHostname]);

  function choosePolicy(selectedPolicyId: string) {
    setPolicyId(selectedPolicyId);
    const selected = policies.find((policy) => policy.id === selectedPolicyId);
    setHostname(selected?.hostname ?? "");
    setEnabled(selected?.enabled ?? false);
    setDefaultAction(selected?.defaultAction ?? "ALLOW");
    setRules(selected?.rules ?? []);
    setVersions([]);
    if (selected) {
      void loadVersions(selected.id).catch((reason) => {
        setError(reason instanceof Error ? reason.message : "Could not load firewall history.");
      });
    }
  }

  function addRule() {
    const network = newRuleNetwork.trim();
    if (!network || !newRuleName.trim()) return;
    const startsAt = newRuleStartsAt ? new Date(newRuleStartsAt).toISOString() : null;
    const expiresAt = newRuleExpiresAt ? new Date(newRuleExpiresAt).toISOString() : null;
    if (startsAt && expiresAt && Date.parse(startsAt) >= Date.parse(expiresAt)) {
      setError("Rule expiry must be later than its start time.");
      return;
    }
    setError("");
    setRules((current) => [...current, {
      id: crypto.randomUUID(),
      name: newRuleName.trim(),
      priority: newRulePriority,
      network,
      action: newRuleAction,
      enabled: true,
      startsAt,
      expiresAt,
    }].sort((left, right) => left.priority - right.priority || left.id.localeCompare(right.id)));
    setNewRuleName("");
    setNewRuleNetwork("");
    setNewRuleStartsAt("");
    setNewRuleExpiresAt("");
  }

  function updateRulePriority(ruleId: string, priority: number) {
    setRules((current) => current.map((item) =>
      item.id === ruleId ? { ...item, priority } : item,
    ).sort((left, right) => left.priority - right.priority || left.id.localeCompare(right.id)));
  }

  function updateRuleSchedule(ruleId: string, field: "startsAt" | "expiresAt", value: string) {
    const iso = value ? new Date(value).toISOString() : null;
    setRules((current) => current.map((item) =>
      item.id === ruleId ? { ...item, [field]: iso } : item,
    ));
  }

  function toLocalInputValue(iso: string | null): string {
    if (!iso) return "";
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return "";
    const pad = (n: number) => String(n).padStart(2, "0");
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
  }

  async function savePolicy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!applicationId || !selectedOrganizationId) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const currentPolicy = policies.find((policy) => policy.id === policyId);
      const result = await apiRequest<{ policy: FirewallPolicy }>(
        `/proxy-applications/${applicationId}/firewall/policies?organizationId=${selectedOrganizationId}`,
        apiJson("PUT", {
          hostname: hostname.trim() || null,
          enabled,
          defaultAction,
          rules,
          ...(currentPolicy ? { expectedVersion: currentPolicy.version } : {}),
        }),
      );
      setPolicyId(result.policy.id);
      setMessage(`Saved policy v${result.policy.version}; runtime activation is pending.`);
      await load(applicationId);
      await loadVersions(result.policy.id);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not save firewall policy.");
    } finally {
      setBusy(false);
    }
  }

  async function activate() {
    if (!applicationId || !selectedOrganizationId) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const result = await apiRequest<{ status: string; configurationVersion: number }>(
        `/proxy-applications/${applicationId}/firewall/activate?organizationId=${selectedOrganizationId}`,
        apiJson("POST"),
      );
      setMessage(`Configuration v${result.configurationVersion} is pending verified runtime acknowledgement.`);
      await load(applicationId);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not activate firewall configuration.");
    } finally {
      setBusy(false);
    }
  }

  async function deletePolicy() {
    if (!selectedOrganizationId || !policyId) return;
    if (!window.confirm("Delete this firewall policy? Its rules will stop being distributed after the next activation.")) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await apiRequest(`/firewall/policies/${policyId}?organizationId=${selectedOrganizationId}`, apiJson("DELETE"));
      setMessage("Firewall policy deleted.");
      setPolicyId("");
      setHostname("");
      setEnabled(false);
      setDefaultAction("ALLOW");
      setRules([]);
      setVersions([]);
      await load(applicationId);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not delete firewall policy.");
    } finally {
      setBusy(false);
    }
  }

  async function rollback(version: number) {
    if (!selectedOrganizationId || !policyId) return;
    if (!window.confirm(`Restore firewall policy v${version}? It will remain pending until runtime acknowledgement.`)) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const currentPolicy = policies.find((policy) => policy.id === policyId);
      const result = await apiRequest<{ policy: FirewallPolicy }>(
        `/firewall/policies/${policyId}/rollback?organizationId=${selectedOrganizationId}`,
        apiJson("POST", {
          version,
          ...(currentPolicy ? { expectedVersion: currentPolicy.version } : {}),
        }),
      );
      setMessage(`Restored v${version} as policy v${result.policy.version}; activation is pending.`);
      await load(applicationId);
      choosePolicy(policyId);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not roll back firewall policy.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="dashboard-page">
      <div className="dashboard-page__header">
        <div>
          <p className="dashboard-eyebrow">Security</p>
          <h1>Advanced Firewall</h1>
          <p>Tenant-scoped IP access rules run after DDoS, Bot Management, rate limiting and WAF, before API security, cache and origin.</p>
        </div>
      </div>
      {error && <p className="form-alert" role="alert">{error}</p>}
      {message && <p className="form-success" role="status">{message}</p>}
      <label className="dashboard-field">
        <span>Proxy application</span>
        <select value={applicationId} onChange={(event) => setApplicationId(event.target.value)}>
          <option value="">Select application</option>
          {applications.map((application) => (
            <option key={application.id} value={application.id}>{application.name}</option>
          ))}
        </select>
      </label>
      {!applicationId && <p className="dashboard-empty">Select an application to view persisted firewall policies and events.</p>}
      {applicationId && (
        <>
          <div className="dashboard-grid dashboard-grid--two">
            <article className="dashboard-card">
              <h2>Enforcement · 24 hours</h2>
              <p>Matched requests: <strong>{analytics.total}</strong></p>
              <ul className="dashboard-list">
                <li>Allowed: {analytics.ALLOW}</li>
                <li>Blocked: {analytics.BLOCK}</li>
                <li>Logged: {analytics.LOG}</li>
              </ul>
            </article>
            <article className="dashboard-card">
              <h2>Intelligence sources</h2>
              <p>ASN filtering: <strong>{asn?.available ? "Available" : "Unsupported"}</strong></p>
              <p>{asn?.reason ?? "No authoritative ASN provider configured."}</p>
              <p>Country / GeoIP filtering: <strong>{geoip?.available ? "Available" : "Unsupported"}</strong></p>
              <p>{geoip?.reason ?? "No authoritative GeoIP provider configured."}</p>
              <p>Country and ASN rules are not enforced. Configure IPv4/IPv6 addresses or CIDR ranges instead.</p>
            </article>
          </div>

          <article className="dashboard-card">
            <h2>Policy and runtime</h2>
            <label className="dashboard-field">
              <span>Existing policy</span>
              <select value={policyId} onChange={(event) => choosePolicy(event.target.value)}>
                <option value="">New policy</option>
                {policies.map((policy) => (
                  <option key={policy.id} value={policy.id}>
                    {policy.hostname ?? "Application-wide"} · v{policy.version} · {policy.status}
                  </option>
                ))}
              </select>
            </label>
            <p>Status: <strong>{policies.find((policy) => policy.id === policyId)?.status ?? "UNSAVED"}</strong></p>
            <p>Saved: {policyId ? `policy v${policies.find((policy) => policy.id === policyId)?.version ?? "?"}` : "not saved yet"}</p>
            <p>Pending: {policies.find((policy) => policy.id === policyId)?.status === "PENDING" ? "awaiting runtime acknowledgement" : "no"}</p>
            <p>Active: {policies.find((policy) => policy.id === policyId)?.status === "ACTIVE" ? "acknowledged by proxy runtime" : "no"}</p>
            <p>Failed: {policies.find((policy) => policy.id === policyId)?.status === "FAILED" ? (policies.find((policy) => policy.id === policyId)?.failureCode ?? "failed") : "no"}</p>
            <p>Runtime acknowledgement: {
              policies.find((policy) => policy.id === policyId)?.runtimeHash
                ? `generation ${policies.find((policy) => policy.id === policyId)?.runtimeGeneration ?? "unknown"}`
                : "not acknowledged"
            }</p>
            {policies.find((policy) => policy.id === policyId)?.failureCode && (
              <p className="form-alert" role="alert">
                {policies.find((policy) => policy.id === policyId)?.failureCode}
              </p>
            )}
            <form className="dashboard-form" onSubmit={(event) => void savePolicy(event)}>
              <label className="dashboard-field">
                <span>Hostname (blank applies to the application)</span>
                <input value={hostname} onChange={(event) => setHostname(event.target.value)} maxLength={253} />
              </label>
              <label className="dashboard-field">
                <span>Unmatched traffic action</span>
                <select value={defaultAction} onChange={(event) => setDefaultAction(event.target.value as FirewallRule["action"])}>
                  <option value="ALLOW">ALLOW</option><option value="LOG">LOG</option><option value="BLOCK">BLOCK</option>
                </select>
              </label>
              <label className="dashboard-field">
                <span><input type="checkbox" checked={enabled} onChange={(event) => setEnabled(event.target.checked)} /> Enable this policy</span>
              </label>
              <h3>Rules (lower priority first)</h3>
              <div className="dashboard-form">
                <label className="dashboard-field">
                  <span>Rule name</span>
                  <input value={newRuleName} onChange={(event) => setNewRuleName(event.target.value)} maxLength={80} />
                </label>
                <label className="dashboard-field">
                  <span>IP address or CIDR</span>
                  <input value={newRuleNetwork} onChange={(event) => setNewRuleNetwork(event.target.value)} maxLength={64} placeholder="192.0.2.0/24 or 2001:db8::1" />
                </label>
                <label className="dashboard-field">
                  <span>Priority</span>
                  <input type="number" min={0} max={100000} value={newRulePriority} onChange={(event) => setNewRulePriority(Number(event.target.value))} />
                </label>
                <label className="dashboard-field">
                  <span>Action</span>
                  <select value={newRuleAction} onChange={(event) => setNewRuleAction(event.target.value as FirewallRule["action"])}>
                    <option>BLOCK</option><option>ALLOW</option><option>LOG</option>
                  </select>
                </label>
                <label className="dashboard-field">
                  <span>Starts at (optional, UTC)</span>
                  <input type="datetime-local" value={newRuleStartsAt} onChange={(event) => setNewRuleStartsAt(event.target.value)} />
                </label>
                <label className="dashboard-field">
                  <span>Expires at (optional, UTC)</span>
                  <input type="datetime-local" value={newRuleExpiresAt} onChange={(event) => setNewRuleExpiresAt(event.target.value)} />
                </label>
                <button className="button button--outline" type="button" onClick={addRule}>Add rule</button>
              </div>
              {rules.length === 0 ? <p>No rules configured. The policy default applies.</p> : (
                <ul className="dashboard-list">
                  {rules.map((rule) => (
                    <li key={rule.id}>
                      <label>
                        Priority{" "}
                        <input
                          type="number"
                          min={0}
                          max={100000}
                          value={rule.priority}
                          onChange={(event) => updateRulePriority(rule.id, Number(event.target.value))}
                        />
                      </label>{" "}
                      {rule.name} · {rule.network} · {rule.action}
                      <label>
                        <input
                          type="checkbox"
                          checked={rule.enabled}
                          onChange={(event) => setRules((current) => current.map((item) =>
                            item.id === rule.id ? { ...item, enabled: event.target.checked } : item,
                          ))}
                        /> Enabled
                      </label>
                      <label>
                        Starts{" "}
                        <input
                          type="datetime-local"
                          value={toLocalInputValue(rule.startsAt)}
                          onChange={(event) => updateRuleSchedule(rule.id, "startsAt", event.target.value)}
                        />
                      </label>
                      <label>
                        Expires{" "}
                        <input
                          type="datetime-local"
                          value={toLocalInputValue(rule.expiresAt)}
                          onChange={(event) => updateRuleSchedule(rule.id, "expiresAt", event.target.value)}
                        />
                      </label>
                      <button
                        className="button button--small button--outline"
                        type="button"
                        onClick={() => setRules((current) => current.filter((item) => item.id !== rule.id))}
                      >Remove</button>
                    </li>
                  ))}
                </ul>
              )}
              <div className="dashboard-actions">
                <button className="button" type="submit" disabled={busy}>Save policy</button>
                <button className="button button--outline" type="button" disabled={busy || policies.length === 0} onClick={() => void activate()}>
                  Activate configuration
                </button>
                <button className="button button--outline" type="button" disabled={busy || !policyId} onClick={() => void deletePolicy()}>
                  Delete policy
                </button>
              </div>
            </form>
          </article>

          <article className="dashboard-card">
            <h2>Policy history</h2>
            {versions.length === 0 ? <p>No saved versions for this policy.</p> : (
              <ul className="dashboard-list">
                {versions.map((version) => (
                  <li key={version.id}>
                    v{version.version} · {new Date(version.createdAt).toLocaleString()}
                    <button className="button button--small button--outline" type="button" disabled={busy} onClick={() => void rollback(version.version)}>
                      Restore
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </article>

          <article className="dashboard-card">
            <h2>Firewall events</h2>
            <div className="dashboard-form dashboard-form--inline" aria-label="Firewall event filters">
              <label className="dashboard-field">
                <span>Action</span>
                <select value={eventAction} onChange={(event) => setEventAction(event.target.value)}>
                  <option value="">All actions</option><option>ALLOW</option><option>BLOCK</option><option>LOG</option>
                </select>
              </label>
              <label className="dashboard-field">
                <span>Hostname</span>
                <input value={eventHostname} onChange={(event) => setEventHostname(event.target.value)} maxLength={253} />
              </label>
            </div>
            {events.length === 0 ? <p>No persisted firewall events in the last 24 hours.</p> : (
              <div className="dashboard-table-wrap">
                <table className="dashboard-table">
                  <thead><tr><th>Time</th><th>Host</th><th>Action</th><th>Network</th><th>Family</th><th>Rule</th><th>Requests</th><th>Source</th></tr></thead>
                  <tbody>{events.map((event) => (
                    <tr key={event.id}>
                      <td>{new Date(event.createdAt).toLocaleString()}</td>
                      <td>{event.hostname}</td>
                      <td>{event.action}</td>
                      <td>{event.matchedNetwork ?? "Default"}</td>
                      <td>IPv{event.ipFamily}</td>
                      <td>{event.ruleId ?? "Default"}</td>
                      <td>{event.requestCount}</td>
                      <td>{event.sourceIdentity}</td>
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
