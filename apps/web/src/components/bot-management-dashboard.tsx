"use client";

import { useEffect, useState, type FormEvent } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";

interface Application {
  readonly id: string;
  readonly name: string;
}

interface BotRule {
  readonly id: string;
  readonly priority: number;
  readonly classification: string;
  readonly crawler?: string;
  readonly action: string;
  readonly rateLimitPolicyId?: string;
}

interface BotPolicy {
  readonly id: string;
  readonly hostname: string | null;
  readonly enabled: boolean;
  readonly defaultAction: "ALLOW" | "LOG";
  readonly rules: readonly BotRule[];
  readonly frequencyLimit: number;
  readonly burstIntervalMs: number;
  readonly mitigationSeconds: number;
  readonly version: number;
  readonly status: string;
  readonly runtimeHash: string | null;
  readonly runtimeGeneration: number | null;
  readonly failureCode: string | null;
}

interface BotEvent {
  readonly id: string;
  readonly hostname: string;
  readonly classification: string;
  readonly confidenceMax: number;
  readonly reasonSignals: readonly string[];
  readonly action: string;
  readonly policyVersion: number;
  readonly verifiedCrawler: string | null;
  readonly requestCount: number;
  readonly bucketAt: string;
  readonly lastSeenAt: string;
}

interface RateLimitPolicy {
  readonly id: string;
  readonly proxyApplicationId: string | null;
  readonly hostname: string | null;
  readonly action: string;
  readonly enabled: boolean;
  readonly activationStatus: string;
  readonly scopeTypes: readonly string[];
}

interface BotAnalytics {
  readonly requests: number;
  readonly classifications: Readonly<Record<string, number>>;
  readonly actions: Readonly<Record<string, number>>;
  readonly verifiedCrawlers: Readonly<Record<string, number>>;
  readonly botRateLimited: number;
}

export function BotManagementDashboard() {
  const { selectedOrganizationId } = useDashboard();
  const [applications, setApplications] = useState<readonly Application[]>([]);
  const [applicationId, setApplicationId] = useState("");
  const [policies, setPolicies] = useState<readonly BotPolicy[]>([]);
  const [selectedPolicyId, setSelectedPolicyId] = useState("");
  const [rateLimitPolicies, setRateLimitPolicies] = useState<readonly RateLimitPolicy[]>([]);
  const [events, setEvents] = useState<readonly BotEvent[]>([]);
  const [analytics, setAnalytics] = useState<BotAnalytics | null>(null);
  const [rules, setRules] = useState<readonly BotRule[]>([]);
  const [hostname, setHostname] = useState("");
  const [enabled, setEnabled] = useState(false);
  const [defaultAction, setDefaultAction] = useState<"ALLOW" | "LOG">("LOG");
  const [frequencyLimit, setFrequencyLimit] = useState(120);
  const [burstIntervalMs, setBurstIntervalMs] = useState(100);
  const [mitigationSeconds, setMitigationSeconds] = useState(60);
  const [classification, setClassification] = useState("SUSPICIOUS_AUTOMATION");
  const [crawler, setCrawler] = useState("");
  const [ruleAction, setRuleAction] = useState("LOG");
  const [rateLimitPolicyId, setRateLimitPolicyId] = useState("");
  const [rulePriority, setRulePriority] = useState(100);
  const [eventClassification, setEventClassification] = useState("");
  const [eventAction, setEventAction] = useState("");
  const [eventHostname, setEventHostname] = useState("");
  const [versions, setVersions] = useState<readonly { id: string; version: number; createdAt: string }[]>([]);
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
      });
      if (eventClassification) eventParams.set("classification", eventClassification);
      if (eventAction) eventParams.set("action", eventAction);
      if (eventHostname.trim()) eventParams.set("hostname", eventHostname.trim());
      const [policyData, eventData, analyticsData, rateLimitData] = await Promise.all([
        apiRequest<{ policies: BotPolicy[] }>(
          `/proxy-applications/${applicationIdValue}/bots?organizationId=${selectedOrganizationId}`,
        ),
        apiRequest<{ events: BotEvent[] }>(
          `/proxy-applications/${applicationIdValue}/bots/events?${eventParams.toString()}`,
        ),
        apiRequest<BotAnalytics>(
          `/proxy-applications/${applicationIdValue}/bots/analytics?organizationId=${selectedOrganizationId}&hours=24`,
        ),
        apiRequest<{ policies: RateLimitPolicy[] }>(
          `/rate-limits/policies?organizationId=${selectedOrganizationId}`,
        ),
      ]);
      setPolicies(policyData.policies);
      setEvents(eventData.events);
      setAnalytics(analyticsData);
      setRateLimitPolicies(rateLimitData.policies.filter((policy) =>
        policy.proxyApplicationId === applicationIdValue &&
        policy.enabled &&
        policy.action === "BLOCK" &&
        policy.activationStatus === "ACTIVE" &&
        policy.scopeTypes.length === 1 &&
        policy.scopeTypes.includes("SOURCE_IP"),
      ));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load bot management data.");
    }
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
  }, [applicationId, selectedOrganizationId, eventClassification, eventAction, eventHostname]);

  async function selectPolicy(policyId: string, policyOverride?: BotPolicy) {
    setSelectedPolicyId(policyId);
    const policy = policyOverride ?? policies.find((entry) => entry.id === policyId);
    if (!policy) {
      setHostname("");
      setEnabled(false);
      setRules([]);
      setDefaultAction("LOG");
      setFrequencyLimit(120);
      setBurstIntervalMs(100);
      setMitigationSeconds(60);
      setVersions([]);
      return;
    }
    setHostname(policy.hostname ?? "");
    setEnabled(policy.enabled);
    setRules(policy.rules);
    setDefaultAction(policy.defaultAction);
    setFrequencyLimit(policy.frequencyLimit);
    setBurstIntervalMs(policy.burstIntervalMs);
    setMitigationSeconds(policy.mitigationSeconds);
    try {
      const data = await apiRequest<{ versions: { id: string; version: number; createdAt: string }[] }>(
        `/proxy-applications/${applicationId}/bots/policies/${policy.id}/versions?organizationId=${selectedOrganizationId}`,
      );
      setVersions(data.versions);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load policy history.");
    }
  }

  function addRule() {
    const nextRule: BotRule = {
      id: `rule-${crypto.randomUUID()}`,
      priority: rulePriority,
      classification,
      ...(crawler ? { crawler } : {}),
      action: ruleAction,
      ...(ruleAction === "RATE_LIMIT" && rateLimitPolicyId ? { rateLimitPolicyId } : {}),
    };
    setRules((current) => [...current, nextRule]);
  }

  function changeApplication(nextApplicationId: string) {
    setApplicationId(nextApplicationId);
    setSelectedPolicyId("");
    setHostname("");
    setEnabled(false);
    setRules([]);
    setDefaultAction("LOG");
    setFrequencyLimit(120);
    setBurstIntervalMs(100);
    setMitigationSeconds(60);
    setVersions([]);
  }

  async function savePolicy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!applicationId || !selectedOrganizationId) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const currentPolicy = policies.find((policy) => policy.id === selectedPolicyId);
      const data = await apiRequest<{ policy: BotPolicy }>(
        `/proxy-applications/${applicationId}/bots/policies?organizationId=${selectedOrganizationId}`,
        apiJson("PUT", {
          ...(currentPolicy ? { expectedVersion: currentPolicy.version } : {}),
          hostname: hostname.trim() || null,
          enabled,
          defaultAction,
          frequencyLimit,
          burstIntervalMs,
          mitigationSeconds,
          rules,
        }),
      );
      setSelectedPolicyId(data.policy.id);
      setMessage(`Policy v${data.policy.version} saved. Runtime activation is pending.`);
      await load(applicationId);
      await selectPolicy(data.policy.id, data.policy);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not save bot policy.");
    } finally {
      setBusy(false);
    }
  }

  async function activatePolicy() {
    if (!applicationId || !selectedOrganizationId) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const result = await apiRequest<{ status: string; configurationVersion: number }>(
        `/proxy-applications/${applicationId}/bots/activate?organizationId=${selectedOrganizationId}`,
        apiJson("POST"),
      );
      setMessage(`Configuration v${result.configurationVersion} is ${result.status}; waiting for runtime acknowledgement.`);
      await load(applicationId);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not activate bot policy.");
    } finally {
      setBusy(false);
    }
  }

  async function rollbackPolicy(version: number) {
    if (!applicationId || !selectedOrganizationId || !selectedPolicyId) return;
    if (!window.confirm(`Restore bot policy version ${version}? The restored policy will remain pending until runtime activation is acknowledged.`)) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const currentPolicy = policies.find((policy) => policy.id === selectedPolicyId);
      const result = await apiRequest<{ policy: BotPolicy }>(
        `/proxy-applications/${applicationId}/bots/policies/${selectedPolicyId}/rollback?organizationId=${selectedOrganizationId}`,
        apiJson("POST", {
          version,
          ...(currentPolicy ? { expectedVersion: currentPolicy.version } : {}),
        }),
      );
      setMessage(`Restored v${version} as policy v${result.policy.version}; runtime activation is pending.`);
      await load(applicationId);
      await selectPolicy(selectedPolicyId);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not roll back bot policy.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="dashboard-page">
      <div className="dashboard-page__header">
        <div>
          <p className="dashboard-eyebrow">Security</p>
          <h1>Bot Management</h1>
          <p>Observed HTTP signals only; a classification is not proof of a human or bot.</p>
        </div>
      </div>
      {error && <p className="form-alert" role="alert">{error}</p>}
      {message && <p className="form-success" role="status">{message}</p>}
      <label className="dashboard-field">
        <span>Proxy application</span>
        <select value={applicationId} onChange={(event) => changeApplication(event.target.value)}>
          <option value="">Select application</option>
          {applications.map((application) => (
            <option key={application.id} value={application.id}>{application.name}</option>
          ))}
        </select>
      </label>
      {!applicationId && <p className="dashboard-empty">Select an application to view persisted bot data.</p>}
      {applicationId && (
        <>
          <div className="dashboard-grid dashboard-grid--two">
            <article className="dashboard-card">
              <h2>Observed requests · 24 hours</h2>
              <p>Requests: <strong>{analytics?.requests ?? 0}</strong></p>
              <h3>Classifications</h3>
              {analytics && Object.keys(analytics.classifications).length > 0
                ? <ul className="dashboard-list">{Object.entries(analytics.classifications).map(([name, count]) => <li key={name}>{name}: {count}</li>)}</ul>
                : <p>No persisted bot observations for this period.</p>}
            </article>
            <article className="dashboard-card">
              <h2>Enforcement and crawler verification</h2>
              {analytics && Object.keys(analytics.actions).length > 0
                ? <ul className="dashboard-list">{Object.entries(analytics.actions).map(([name, count]) => <li key={name}>{name}: {count}</li>)}</ul>
                : <p>No bot policy actions recorded.</p>}
              <p>Requests actually denied by linked M11 rate limits: <strong>{analytics?.botRateLimited ?? 0}</strong></p>
              <h3>Forward-confirmed crawlers</h3>
              {analytics && Object.keys(analytics.verifiedCrawlers).length > 0
                ? <ul className="dashboard-list">{Object.entries(analytics.verifiedCrawlers).map(([name, count]) => <li key={name}>{name}: {count}</li>)}</ul>
                : <p>No verified crawler requests observed.</p>}
              <p>Googlebot, Bingbot and DuckDuckBot claims are checked using forward-confirmed reverse DNS. User-Agent claims alone are never trusted.</p>
            </article>
          </div>

          <article className="dashboard-card">
            <h2>Policy</h2>
            <label className="dashboard-field">
              <span>Existing policy</span>
              <select value={selectedPolicyId} onChange={(event) => void selectPolicy(event.target.value)}>
                <option value="">New policy</option>
                {policies.map((policy) => (
                  <option key={policy.id} value={policy.id}>
                    {policy.hostname ?? "Application-wide"} · v{policy.version} · {policy.status}
                  </option>
                ))}
              </select>
            </label>
            <form className="dashboard-form" onSubmit={savePolicy}>
              <label className="dashboard-field">
                <span>Hostname (blank applies to the application)</span>
                <input value={hostname} onChange={(event) => setHostname(event.target.value)} maxLength={253} />
              </label>
              <label className="dashboard-field">
                <span>Unknown-client default</span>
                <select value={defaultAction} onChange={(event) => setDefaultAction(event.target.value as "ALLOW" | "LOG")}>
                  <option value="LOG">LOG</option><option value="ALLOW">ALLOW</option>
                </select>
              </label>
              <label className="dashboard-field">
                <span>Requests per source per minute</span>
                <input type="number" min={10} max={10000} value={frequencyLimit} onChange={(event) => setFrequencyLimit(Number(event.target.value))} />
              </label>
              <label className="dashboard-field">
                <span>Burst interval threshold (ms)</span>
                <input type="number" min={10} max={10000} value={burstIntervalMs} onChange={(event) => setBurstIntervalMs(Number(event.target.value))} />
              </label>
              <label className="dashboard-field">
                <span>Temporary block seconds</span>
                <input type="number" min={1} max={300} value={mitigationSeconds} onChange={(event) => setMitigationSeconds(Number(event.target.value))} />
              </label>
              <label className="dashboard-field">
                <span><input type="checkbox" checked={enabled} onChange={(event) => setEnabled(event.target.checked)} /> Enable detection</span>
              </label>
              <h3>Ordered rules</h3>
              <p>Lower priority numbers are evaluated first. HUMAN_LIKE rules are limited to ALLOW or LOG.</p>
              <div className="dashboard-form">
                <label className="dashboard-field">
                  <span>Classification</span>
                  <select value={classification} onChange={(event) => setClassification(event.target.value)}>
                    {["VERIFIED_BOT", "LIKELY_BOT", "SUSPICIOUS_AUTOMATION", "HUMAN_LIKE", "UNKNOWN"].map((item) => <option key={item}>{item}</option>)}
                  </select>
                </label>
                {classification === "VERIFIED_BOT" && (
                  <label className="dashboard-field">
                    <span>Verified crawler (optional)</span>
                    <select value={crawler} onChange={(event) => setCrawler(event.target.value)}>
                      <option value="">Any verified crawler</option>
                      <option value="googlebot">Googlebot</option>
                      <option value="bingbot">Bingbot</option>
                      <option value="duckduckbot">DuckDuckBot</option>
                    </select>
                  </label>
                )}
                <label className="dashboard-field">
                  <span>Action</span>
                  <select value={ruleAction} onChange={(event) => setRuleAction(event.target.value)}>
                    {(classification === "HUMAN_LIKE" ? ["ALLOW", "LOG"] : ["ALLOW", "LOG", "RATE_LIMIT", "BLOCK"]).map((item) => <option key={item}>{item}</option>)}
                  </select>
                </label>
                {ruleAction === "RATE_LIMIT" && (
                  <label className="dashboard-field">
                    <span>Existing active source-IP rate-limit policy</span>
                    <select value={rateLimitPolicyId} onChange={(event) => setRateLimitPolicyId(event.target.value)} required>
                      <option value="">Select a policy</option>
                      {rateLimitPolicies
                        .filter((policy) => policy.hostname === null || policy.hostname === hostname.trim())
                        .map((policy) => <option key={policy.id} value={policy.id}>{policy.hostname ?? "Application-wide"} · {policy.id}</option>)}
                    </select>
                  </label>
                )}
                <label className="dashboard-field">
                  <span>Priority</span>
                  <input type="number" min={0} max={100000} value={rulePriority} onChange={(event) => setRulePriority(Number(event.target.value))} />
                </label>
                <button className="button button--outline" type="button" onClick={addRule}>Add rule</button>
              </div>
              <ul className="dashboard-list">
                {rules.map((rule) => (
                  <li key={rule.id}>
                    {rule.priority} · {rule.classification}{rule.crawler ? ` (${rule.crawler})` : ""} · {rule.action}
                    <button className="button button--small button--outline" type="button" onClick={() => setRules((current) => current.filter((entry) => entry.id !== rule.id))}>Remove</button>
                  </li>
                ))}
                {rules.length === 0 && <li>No classification rules; only the safe default action applies.</li>}
              </ul>
              <div className="dashboard-actions">
                <button className="button" type="submit" disabled={busy}>Save policy</button>
                <button className="button button--outline" type="button" disabled={busy || !selectedPolicyId} onClick={() => void activatePolicy()}>
                  Activate configuration
                </button>
              </div>
            </form>
            {selectedPolicyId && (
              <div>
                {policies.filter((policy) => policy.id === selectedPolicyId).map((policy) => (
                  <div key={policy.id}>
                    <p>Saved: v{policy.version}</p>
                    <p>Pending: {policy.status === "PENDING" ? "awaiting runtime acknowledgement" : "no"}</p>
                    <p>Active: {policy.status === "ACTIVE" ? `acknowledged${policy.runtimeGeneration ? ` · generation ${policy.runtimeGeneration}` : ""}` : "no"}</p>
                    <p>Failed: {policy.status === "FAILED" ? (policy.failureCode ?? "failed") : "no"}</p>
                    <p>Unsupported: CAPTCHA and browser challenges are not provided; decisions are ALLOW, LOG, RATE_LIMIT, or BLOCK only.</p>
                  </div>
                ))}
                <h3>Policy history</h3>
                {versions.length === 0 ? <p>No saved versions loaded.</p> : (
                  <ul className="dashboard-list">{versions.map((version) => (
                    <li key={version.id}>
                      v{version.version} · {new Date(version.createdAt).toLocaleString()}
                      {version.version < (policies.find((policy) => policy.id === selectedPolicyId)?.version ?? 0) && (
                        <button
                          className="button button--small button--outline"
                          type="button"
                          disabled={busy}
                          onClick={() => void rollbackPolicy(version.version)}
                        >
                          Restore
                        </button>
                      )}
                    </li>
                  ))}</ul>
                )}
              </div>
            )}
          </article>

          <article className="dashboard-card">
            <h2>Detection events</h2>
            <div className="dashboard-form">
              <label className="dashboard-field">
                <span>Classification filter</span>
                <select value={eventClassification} onChange={(event) => setEventClassification(event.target.value)}>
                  <option value="">All classifications</option>
                  {["VERIFIED_BOT", "LIKELY_BOT", "SUSPICIOUS_AUTOMATION", "HUMAN_LIKE", "UNKNOWN"].map((item) => <option key={item}>{item}</option>)}
                </select>
              </label>
              <label className="dashboard-field">
                <span>Action filter</span>
                <select value={eventAction} onChange={(event) => setEventAction(event.target.value)}>
                  <option value="">All actions</option>
                  {["ALLOW", "LOG", "RATE_LIMIT", "BLOCK"].map((item) => <option key={item}>{item}</option>)}
                </select>
              </label>
              <label className="dashboard-field">
                <span>Hostname filter</span>
                <input value={eventHostname} onChange={(event) => setEventHostname(event.target.value)} maxLength={253} />
              </label>
            </div>
            {events.length === 0 ? <p>No persisted bot events match these filters.</p> : (
              <div className="dashboard-table-wrap">
                <table className="dashboard-table">
                  <thead><tr><th>Last seen</th><th>Hostname</th><th>Class</th><th>Confidence</th><th>Action</th><th>Requests</th><th>Verified crawler</th><th>Signals</th></tr></thead>
                  <tbody>{events.map((event) => (
                    <tr key={event.id}>
                      <td>{new Date(event.lastSeenAt).toLocaleString()}</td>
                      <td>{event.hostname}</td>
                      <td>{event.classification}</td>
                      <td>{event.confidenceMax}%</td>
                      <td>{event.action}</td>
                      <td>{event.requestCount}</td>
                      <td>{event.verifiedCrawler ?? "—"}</td>
                      <td>{event.reasonSignals.join(", ")}</td>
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
