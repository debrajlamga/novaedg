"use client";

import { useCallback, useEffect, useState } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";

interface AlertRule {
  readonly id: string;
  readonly name: string;
  readonly signal: string;
  readonly comparator: string;
  readonly threshold: string;
  readonly recoveryThreshold: string | null;
  readonly severity: string;
  readonly enabled: boolean;
  readonly notify: boolean;
}

interface AlertIncident {
  readonly id: string;
  readonly title: string;
  readonly status: string;
  readonly severity: string;
  readonly signal: string;
  readonly observedValue: string | null;
  readonly threshold: string;
  readonly firstSeenAt: string;
  readonly lastSeenAt: string;
  readonly resolvedAt: string | null;
  readonly escalatedAt: string | null;
  readonly escalationLevel: number;
}

interface AlertNotification {
  readonly id: string;
  readonly kind: string;
  readonly recipient: string;
  readonly status: string;
  readonly attemptCount: number;
  readonly lastErrorCode: string | null;
  readonly createdAt: string;
}

function formatDate(value: string | null): string {
  return value ? new Date(value).toLocaleString() : "—";
}

export function AlertingDashboard() {
  const { selectedOrganizationId } = useDashboard();
  const [rules, setRules] = useState<AlertRule[]>([]);
  const [incidents, setIncidents] = useState<AlertIncident[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    if (!selectedOrganizationId) return;
    setLoading(true);
    setError("");
    try {
      const [ruleData, incidentData] = await Promise.all([
        apiRequest<{ rules: AlertRule[] }>(
          `/organizations/${selectedOrganizationId}/alerting/rules`,
        ),
        apiRequest<{ incidents: AlertIncident[] }>(
          `/organizations/${selectedOrganizationId}/alerting/incidents?limit=100`,
        ),
      ]);
      setRules(ruleData.rules);
      setIncidents(incidentData.incidents);
    } catch {
      setError("Unable to load organization alerts. Platform alerts are available in the staff console.");
    } finally {
      setLoading(false);
    }
  }, [selectedOrganizationId]);

  useEffect(() => {
    void load();
  }, [load]);

  const acknowledge = async (incidentId: string) => {
    if (!selectedOrganizationId) return;
    await apiRequest(
      `/organizations/${selectedOrganizationId}/alerting/incidents/${incidentId}/acknowledge`,
      apiJson("POST", {}),
    );
    await load();
  };

  const evaluate = async () => {
    if (!selectedOrganizationId) return;
    await apiRequest(
      `/organizations/${selectedOrganizationId}/alerting/evaluate`,
      apiJson("POST", {}),
    );
    await load();
  };

  const firing = incidents.filter((i) => i.status === "FIRING");
  const critical = incidents.filter((i) => i.status === "FIRING" && i.severity === "CRITICAL");
  const acknowledged = incidents.filter((i) => i.status === "ACKNOWLEDGED");
  const resolved = incidents.filter((i) => i.status === "RESOLVED");

  return (
    <section>
      <h2>Alerts</h2>
      <p>
        Organization alerts evaluated from real telemetry. Platform-wide
        incidents are managed by NOVAEDGE staff.
      </p>
      {error && <p className="form-alert" role="alert">{error}</p>}
      <div>
        <button type="button" onClick={() => void evaluate()} disabled={loading}>
          Evaluate rules now
        </button>{" "}
        <button type="button" onClick={() => void load()} disabled={loading}>
          Refresh
        </button>
      </div>
      <dl>
        <div><dt>Firing</dt><dd>{firing.length}</dd></div>
        <div><dt>Critical firing</dt><dd>{critical.length}</dd></div>
        <div><dt>Acknowledged</dt><dd>{acknowledged.length}</dd></div>
        <div><dt>Resolved (recent)</dt><dd>{resolved.length}</dd></div>
      </dl>
      <h3>Active incidents</h3>
      {incidents.filter((i) => i.status !== "RESOLVED").length === 0 ? (
        <p>No active incidents.</p>
      ) : (
        <table>
          <thead>
            <tr><th>Title</th><th>Status</th><th>Severity</th><th>Observed</th><th>Threshold</th><th>First seen</th><th>Last seen</th><th>Escalation</th><th /></tr>
          </thead>
          <tbody>
            {incidents.filter((i) => i.status !== "RESOLVED").map((incident) => (
              <tr key={incident.id}>
                <td>{incident.title}</td>
                <td>{incident.status}</td>
                <td>{incident.severity}</td>
                <td>{incident.observedValue ?? "—"}</td>
                <td>{incident.threshold}</td>
                <td>{formatDate(incident.firstSeenAt)}</td>
                <td>{formatDate(incident.lastSeenAt)}</td>
                <td>{incident.escalatedAt ? `Level ${incident.escalationLevel}` : "—"}</td>
                <td>
                  {incident.status === "FIRING" && (
                    <button type="button" onClick={() => void acknowledge(incident.id)}>
                      Acknowledge
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h3>Rules</h3>
      {rules.length === 0 ? (
        <p>No organization alert rules configured.</p>
      ) : (
        <table>
          <thead>
            <tr><th>Name</th><th>Signal</th><th>Condition</th><th>Severity</th><th>Enabled</th></tr>
          </thead>
          <tbody>
            {rules.map((rule) => (
              <tr key={rule.id}>
                <td>{rule.name}</td>
                <td>{rule.signal}</td>
                <td>{`${rule.comparator} ${rule.threshold}`}</td>
                <td>{rule.severity}</td>
                <td>{rule.enabled ? "Yes" : "No"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h3>Resolved history</h3>
      {resolved.length === 0 ? (
        <p>No resolved incidents in the recent window.</p>
      ) : (
        <table>
          <thead>
            <tr><th>Title</th><th>Severity</th><th>Resolved at</th></tr>
          </thead>
          <tbody>
            {resolved.map((incident) => (
              <tr key={incident.id}>
                <td>{incident.title}</td>
                <td>{incident.severity}</td>
                <td>{formatDate(incident.resolvedAt)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

export function StaffAlertingDashboard() {
  const [rules, setRules] = useState<AlertRule[]>([]);
  const [incidents, setIncidents] = useState<AlertIncident[]>([]);
  const [notifications, setNotifications] = useState<AlertNotification[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [ruleData, incidentData, notificationData] = await Promise.all([
        apiRequest<{ rules: AlertRule[] }>("/alerting/rules"),
        apiRequest<{ incidents: AlertIncident[] }>("/alerting/incidents?limit=100"),
        apiRequest<{ notifications: AlertNotification[] }>("/alerting/notifications?limit=100"),
      ]);
      setRules(ruleData.rules);
      setIncidents(incidentData.incidents);
      setNotifications(notificationData.notifications);
    } catch {
      setError("Unable to load platform alerts. Staff administrator access is required.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const acknowledge = async (incidentId: string) => {
    await apiRequest(`/alerting/incidents/${incidentId}/acknowledge`, apiJson("POST", {}));
    await load();
  };

  const suppress = async (incidentId: string) => {
    await apiRequest(`/alerting/incidents/${incidentId}/suppress`, apiJson("POST", { minutes: 60 }));
    await load();
  };

  const retry = async (notificationId: string) => {
    await apiRequest(`/alerting/notifications/${notificationId}/retry`, apiJson("POST", {}));
    await load();
  };

  const evaluate = async () => {
    await apiRequest("/alerting/evaluate", apiJson("POST", {}));
    await load();
  };

  const firing = incidents.filter((i) => i.status === "FIRING");
  const critical = incidents.filter((i) => i.status === "FIRING" && i.severity === "CRITICAL");
  const acknowledged = incidents.filter((i) => i.status === "ACKNOWLEDGED");
  const resolved = incidents.filter((i) => i.status === "RESOLVED");

  return (
    <section>
      <h2>Platform alerts</h2>
      <p>Staff administrator view of platform alert rules, incidents, and notification delivery.</p>
      {error && <p className="form-alert" role="alert">{error}</p>}
      <div>
        <button type="button" onClick={() => void evaluate()} disabled={loading}>
          Evaluate all rules now
        </button>{" "}
        <button type="button" onClick={() => void load()} disabled={loading}>
          Refresh
        </button>
      </div>
      <dl>
        <div><dt>Firing</dt><dd>{firing.length}</dd></div>
        <div><dt>Critical firing</dt><dd>{critical.length}</dd></div>
        <div><dt>Acknowledged</dt><dd>{acknowledged.length}</dd></div>
        <div><dt>Resolved (recent)</dt><dd>{resolved.length}</dd></div>
      </dl>
      <h3>Active incidents</h3>
      {incidents.filter((i) => i.status !== "RESOLVED").length === 0 ? (
        <p>No active platform incidents.</p>
      ) : (
        <table>
          <thead>
            <tr><th>Title</th><th>Status</th><th>Severity</th><th>Observed</th><th>Threshold</th><th>First seen</th><th>Last seen</th><th>Escalation</th><th /></tr>
          </thead>
          <tbody>
            {incidents.filter((i) => i.status !== "RESOLVED").map((incident) => (
              <tr key={incident.id}>
                <td>{incident.title}</td>
                <td>{incident.status}</td>
                <td>{incident.severity}</td>
                <td>{incident.observedValue ?? "—"}</td>
                <td>{incident.threshold}</td>
                <td>{formatDate(incident.firstSeenAt)}</td>
                <td>{formatDate(incident.lastSeenAt)}</td>
                <td>{incident.escalatedAt ? `Level ${incident.escalationLevel}` : "—"}</td>
                <td>
                  {incident.status === "FIRING" && (
                    <>
                      <button type="button" onClick={() => void acknowledge(incident.id)}>Acknowledge</button>{" "}
                      <button type="button" onClick={() => void suppress(incident.id)}>Suppress 60m</button>
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h3>Rules</h3>
      {rules.length === 0 ? (
        <p>No platform alert rules configured.</p>
      ) : (
        <table>
          <thead>
            <tr><th>Name</th><th>Signal</th><th>Condition</th><th>Severity</th><th>Enabled</th></tr>
          </thead>
          <tbody>
            {rules.map((rule) => (
              <tr key={rule.id}>
                <td>{rule.name}</td>
                <td>{rule.signal}</td>
                <td>{`${rule.comparator} ${rule.threshold}`}</td>
                <td>{rule.severity}</td>
                <td>{rule.enabled ? "Yes" : "No"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h3>Notification history</h3>
      {notifications.length === 0 ? (
        <p>No platform notifications recorded.</p>
      ) : (
        <table>
          <thead>
            <tr><th>Kind</th><th>Recipient</th><th>Status</th><th>Attempts</th><th>Error</th><th>Created</th><th /></tr>
          </thead>
          <tbody>
            {notifications.map((notification) => (
              <tr key={notification.id}>
                <td>{notification.kind}</td>
                <td>{notification.recipient}</td>
                <td>{notification.status}</td>
                <td>{notification.attemptCount}</td>
                <td>{notification.lastErrorCode ?? "—"}</td>
                <td>{formatDate(notification.createdAt)}</td>
                <td>
                  {notification.status !== "QUEUED" && (
                    <button type="button" onClick={() => void retry(notification.id)}>Retry</button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h3>Resolved history</h3>
      {resolved.length === 0 ? (
        <p>No resolved platform incidents in the recent window.</p>
      ) : (
        <table>
          <thead>
            <tr><th>Title</th><th>Severity</th><th>Resolved at</th></tr>
          </thead>
          <tbody>
            {resolved.map((incident) => (
              <tr key={incident.id}>
                <td>{incident.title}</td>
                <td>{incident.severity}</td>
                <td>{formatDate(incident.resolvedAt)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
