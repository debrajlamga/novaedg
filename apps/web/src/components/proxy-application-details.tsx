"use client";

import Link from "next/link";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";
import {
  proxyDesiredMatchesRuntime,
  proxyApplicationHasUnsavedChanges,
  proxyHttpsTlsIsValid,
  proxyStatusLabel,
  type ProxySyncStatus,
} from "@/lib/proxy-dashboard";

interface ProxyHostname {
  readonly id: string;
  readonly hostname: string;
  readonly status: "PENDING" | "ENABLED" | "DISABLED" | "REMOVED";
  readonly verificationStatus: "PENDING" | "VERIFIED" | "FAILED" | "EXPIRED";
  readonly enabled: boolean;
  readonly createdAt: string;
}

interface ProxyOrigin {
  readonly id: string;
  readonly originHostname: string;
  readonly originPort: number;
  readonly protocol: "HTTP" | "HTTPS";
  readonly priority: number;
  readonly weight: number;
  readonly enabled: boolean;
  readonly tlsVerification: boolean;
  readonly connectTimeoutMs: number;
  readonly responseTimeoutMs: number;
  readonly requestTimeoutMs: number;
  readonly originBasePath: string;
  readonly secretReferenceConfigured: boolean;
  readonly monitoringEnabled: boolean;
  readonly monitorIntervalMs: number;
  readonly monitorTimeoutMs: number;
  readonly healthCheckPath: string;
  readonly expectedStatusCodes: readonly number[];
  readonly failureThreshold: number;
  readonly recoveryThreshold: number;
  readonly healthStatus: "UNKNOWN" | "HEALTHY" | "DEGRADED" | "UNHEALTHY" | "DISABLED";
  readonly lastCheckAt: string | null;
  readonly lastSuccessAt: string | null;
  readonly lastFailureAt: string | null;
  readonly consecutiveFailures: number;
  readonly consecutiveSuccesses: number;
  readonly failureReason: string | null;
  readonly responseTimeMs: number | null;
  readonly nextCheckAt: string | null;
  readonly healthJobStatus: "ENABLED" | "DISABLED";
}

interface OriginHealthSummary {
  readonly totalOrigins: number;
  readonly healthy: number;
  readonly degraded: number;
  readonly unhealthy: number;
  readonly unknown: number;
  readonly disabled: number;
}

interface RecentOriginFailure {
  readonly id: string;
  readonly outcome: "FAILED" | "TIMEOUT";
  readonly httpStatusCode: number | null;
  readonly responseTimeMs: number;
  readonly failureCategory: string | null;
  readonly safeErrorSummary: string | null;
  readonly attemptType: "SCHEDULED" | "MANUAL";
  readonly createdAt: string;
  readonly origin: {
    readonly id: string;
    readonly originHostname: string;
    readonly originPort: number;
    readonly protocol: "HTTP" | "HTTPS";
  };
}

interface OriginHealthAttempt {
  readonly id: string;
  readonly outcome: "SUCCEEDED" | "FAILED" | "TIMEOUT";
  readonly attemptType: "SCHEDULED" | "MANUAL";
  readonly configurationVersion: number;
  readonly httpStatusCode: number | null;
  readonly responseTimeMs: number;
  readonly failureCategory: string | null;
  readonly safeErrorSummary: string | null;
  readonly createdAt: string;
}

interface Synchronization {
  readonly desired: { readonly versionId: string; readonly version: number; readonly hash: string } | null;
  readonly runtime: { readonly version: number | null; readonly hash: string | null; readonly generation: number };
  readonly status: ProxySyncStatus;
  readonly attempts: number;
  readonly lastAttemptAt: string | null;
  readonly lastSuccessAt: string | null;
  readonly nextRetryAt: string | null;
  readonly runtimeGeneration: number;
  readonly runtimeManifestHash: string | null;
  readonly desiredGeneration: number;
  readonly desiredManifestHash: string | null;
  readonly runtimeHealth: ProxySyncStatus;
  readonly errorCode: string | null;
}

interface ConfigurationPreview {
  readonly configuration: {
    readonly mode: string;
    readonly listen: { readonly host: string; readonly port: number };
    readonly routes: readonly {
      readonly hostname: string;
      readonly originProtocol: "http" | "https";
      readonly originHostname: string;
      readonly originPort: number;
      readonly requestTimeoutMs: number;
      readonly originBasePath: string;
    }[];
  };
  readonly snapshotHash: string;
  readonly valid: boolean;
}

interface ConfigurationVersion {
  readonly id: string;
  readonly version: number;
  readonly snapshotHash: string;
  readonly validationStatus: "VALID" | "INVALID";
  readonly createdAt: string;
  readonly createdById: string | null;
}

interface ActivationHistory {
  readonly id: string;
  readonly kind: "ACTIVATE" | "ROLLBACK" | "DEACTIVATE";
  readonly status: "SUCCEEDED" | "FAILED";
  readonly configurationVersionId: string | null;
  readonly previousConfigurationVersionId: string | null;
  readonly errorCode: string | null;
  readonly createdAt: string;
  readonly createdById: string | null;
}

export function ProxyApplicationDetails({
  applicationId,
}: {
  readonly applicationId: string;
}) {
  const { organizations, selectedOrganizationId } = useDashboard();
  const selectedOrganization = organizations.find(
    (organization) => organization.id === selectedOrganizationId,
  );
  const canManage = ["owner", "admin", "developer"].includes(
    selectedOrganization?.role ?? "",
  );
  const canActivate = ["owner", "admin"].includes(selectedOrganization?.role ?? "");

  const [application, setApplication] = useState<{
    readonly id: string;
    readonly name: string;
    readonly slug: string;
    readonly description: string | null;
    readonly status: "DRAFT" | "ACTIVE" | "DISABLED" | "ARCHIVED";
    readonly organizationId: string;
    readonly projectId: string | null;
    readonly createdAt: string;
    readonly updatedAt: string;
  } | null>(null);
  const [hostnames, setHostnames] = useState<readonly ProxyHostname[]>([]);
  const [origins, setOrigins] = useState<readonly ProxyOrigin[]>([]);
  const [healthSummary, setHealthSummary] = useState<OriginHealthSummary | null>(null);
  const [recentHealthFailures, setRecentHealthFailures] = useState<readonly RecentOriginFailure[]>([]);
  const [healthHistoryOriginId, setHealthHistoryOriginId] = useState("");
  const [healthAttempts, setHealthAttempts] = useState<readonly OriginHealthAttempt[]>([]);
  const [healthHistoryCursor, setHealthHistoryCursor] = useState<string | null>(null);
  const [healthHistoryLoading, setHealthHistoryLoading] = useState(false);
  const [synchronization, setSynchronization] = useState<Synchronization | null>(null);
  const [preview, setPreview] = useState<ConfigurationPreview | null>(null);
  const [versions, setVersions] = useState<readonly ConfigurationVersion[]>([]);
  const [history, setHistory] = useState<readonly ActivationHistory[]>([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [hostnameName, setHostnameName] = useState("");
  const [originHostname, setOriginHostname] = useState("");
  const [originPort, setOriginPort] = useState("443");
  const [originProtocol, setOriginProtocol] = useState<"HTTP" | "HTTPS">("HTTPS");
  const [tlsVerification, setTlsVerification] = useState(true);
  const [requestTimeoutMs, setRequestTimeoutMs] = useState("60000");
  const [originBasePath, setOriginBasePath] = useState("");
  const [secretReference, setSecretReference] = useState("");
  const [editingApplication, setEditingApplication] = useState(false);
  const [applicationName, setApplicationName] = useState("");
  const [applicationSlug, setApplicationSlug] = useState("");
  const [applicationDescription, setApplicationDescription] = useState("");
  const [editingHostnameId, setEditingHostnameId] = useState("");
  const [editingHostname, setEditingHostname] = useState("");
  const [editingHostnameEnabled, setEditingHostnameEnabled] = useState(false);
  const [editingOriginId, setEditingOriginId] = useState("");
  const [editingOriginHostname, setEditingOriginHostname] = useState("");
  const [editingOriginPort, setEditingOriginPort] = useState("443");
  const [editingOriginProtocol, setEditingOriginProtocol] = useState<"HTTP" | "HTTPS">("HTTPS");
  const [editingTlsVerification, setEditingTlsVerification] = useState(true);
  const [editingConnectTimeout, setEditingConnectTimeout] = useState("5000");
  const [editingResponseTimeout, setEditingResponseTimeout] = useState("30000");
  const [editingRequestTimeout, setEditingRequestTimeout] = useState("60000");
  const [editingOriginBasePath, setEditingOriginBasePath] = useState("");
  const [editingSecretReference, setEditingSecretReference] = useState("");

  const loadData = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [applicationResult, hostnameResult, originResult, syncResult, versionResult, historyResult, healthSummaryResult, healthOriginsResult] =
        await Promise.all([
          apiRequest<{ application: typeof application }>(`/proxy-applications/${applicationId}`),
          apiRequest<{ hostnames: ProxyHostname[] }>(`/proxy-applications/${applicationId}/hostnames`),
          apiRequest<{ origins: ProxyOrigin[] }>(`/proxy-applications/${applicationId}/origins`),
          apiRequest<{ synchronization: Synchronization }>(`/proxy-applications/${applicationId}/config/synchronization`),
          apiRequest<{ versions: ConfigurationVersion[] }>(`/proxy-applications/${applicationId}/config/versions`),
          apiRequest<{ activations: ActivationHistory[] }>(`/proxy-applications/${applicationId}/config/activations`),
          apiRequest<{ summary: OriginHealthSummary; recentFailures: RecentOriginFailure[] }>(`/proxy-applications/${applicationId}/origin-health`),
          apiRequest<{ origins: ProxyOrigin[] }>(`/proxy-applications/${applicationId}/origins/health?limit=50`),
        ]);
      setApplication(applicationResult.application);
      setApplicationName(applicationResult.application?.name ?? "");
      setApplicationSlug(applicationResult.application?.slug ?? "");
      setApplicationDescription(applicationResult.application?.description ?? "");
      setHostnames(hostnameResult.hostnames);
      setOrigins(originResult.origins);
      setHealthSummary(healthSummaryResult.summary);
      setRecentHealthFailures(healthSummaryResult.recentFailures);
      setHealthHistoryOriginId((current) =>
        healthOriginsResult.origins.some((origin) => origin.id === current) ? current : "",
      );
      setSynchronization(syncResult.synchronization);
      setVersions(versionResult.versions);
      setHistory(historyResult.activations);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load the proxy application.");
    } finally {
      setLoading(false);
    }
  }, [applicationId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    if (!synchronization) return;
    if (["SYNCHRONIZED", "FAILED", "RUNTIME_UNAVAILABLE"].includes(synchronization.status)) return;
    let attempts = 0;
    const timer = window.setInterval(() => {
      attempts += 1;
      void apiRequest<{ synchronization: Synchronization }>(
        `/proxy-applications/${applicationId}/config/synchronization`,
      ).then((result) => {
        setSynchronization(result.synchronization);
      }).catch(() => undefined);
      if (attempts >= 10) window.clearInterval(timer);
    }, 2_000);
    return () => window.clearInterval(timer);
  }, [applicationId, synchronization?.status]);

  function cancelApplicationEdit() {
    if (application && proxyApplicationHasUnsavedChanges(
      application,
      {
        name: applicationName,
        slug: applicationSlug,
        description: applicationDescription,
      },
    ) && !window.confirm("Discard unsaved application changes?")) return;
    setApplicationName(application?.name ?? "");
    setApplicationSlug(application?.slug ?? "");
    setApplicationDescription(application?.description ?? "");
    setEditingApplication(false);
  }

  async function saveApplication(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting("application");
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}`,
        apiJson("PATCH", {
          name: applicationName,
          slug: applicationSlug,
          description: applicationDescription || null,
        }),
      );
      setEditingApplication(false);
      setNotice("Application settings saved. Runtime state has not changed.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update the proxy application.");
    } finally {
      setSubmitting("");
    }
  }

  function beginHostnameEdit(hostname: ProxyHostname) {
    setEditingHostnameId(hostname.id);
    setEditingHostname(hostname.hostname);
    setEditingHostnameEnabled(hostname.enabled);
  }

  function cancelHostnameEdit(confirmDiscard: boolean | unknown = true) {
    if (confirmDiscard && editingHostnameId && !window.confirm("Discard unsaved hostname changes?")) return;
    setEditingHostnameId("");
    setEditingHostname("");
    setEditingHostnameEnabled(false);
  }

  async function saveHostname(event: FormEvent<HTMLFormElement>, hostname: ProxyHostname) {
    event.preventDefault();
    setSubmitting(hostname.id);
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/hostnames/${hostname.id}`,
        apiJson("PATCH", {
          hostname: editingHostname,
          enabled: editingHostnameEnabled,
        }),
      );
      cancelHostnameEdit(false);
      setNotice("Hostname settings saved. Create and activate a new configuration version to change the runtime.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update the hostname.");
    } finally {
      setSubmitting("");
    }
  }

  async function addHostname(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting("hostname");
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/hostnames`,
        apiJson("POST", { hostname: hostnameName }),
      );
      setHostnameName("");
      setNotice("Hostname added. It remains pending until backend verification marks it verified.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not add the hostname.");
    } finally {
      setSubmitting("");
    }
  }

  async function removeHostname(hostname: ProxyHostname) {
    if (!window.confirm(`Remove ${hostname.hostname} from this application?`)) return;
    setSubmitting(hostname.id);
    setError("");
    try {
      await apiRequest(`/proxy-applications/${applicationId}/hostnames/${hostname.id}`, apiJson("DELETE"));
      setNotice("Hostname removed.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not remove the hostname.");
    } finally {
      setSubmitting("");
    }
  }

  async function submitOrigin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting("origin");
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/origins`,
        apiJson("POST", {
          originHostname,
          originPort: Number(originPort),
          protocol: originProtocol,
          priority: 100,
          weight: 100,
          enabled: true,
          tlsVerification,
          requestTimeoutMs: Number(requestTimeoutMs),
          originBasePath: originBasePath || "",
          ...(secretReference ? { secretReference } : {}),
        }),
      );
      setOriginHostname("");
      setOriginPort("443");
      setRequestTimeoutMs("60000");
      setOriginBasePath("");
      setSecretReference("");
      setNotice("Origin added with server-side validation.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not add the origin.");
    } finally {
      setSubmitting("");
    }
  }

  async function removeOrigin(origin: ProxyOrigin) {
    if (!window.confirm(`Remove origin ${origin.originHostname}:${origin.originPort}?`)) return;
    setSubmitting(origin.id);
    setError("");
    try {
      await apiRequest(`/proxy-applications/${applicationId}/origins/${origin.id}`, apiJson("DELETE"));
      setNotice("Origin removed.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not remove the origin.");
    } finally {
      setSubmitting("");
    }
  }

  async function saveHealthConfiguration(
    event: FormEvent<HTMLFormElement>,
    origin: ProxyOrigin,
  ) {
    event.preventDefault();
    const formData = new FormData(event.currentTarget);
    const statusCodeText = String(formData.get("expectedStatusCodes") ?? "");
    const statusCodes = statusCodeText.split(",").map((value) => value.trim());
    if (
      statusCodes.length < 1 ||
      statusCodes.length > 10 ||
      statusCodes.some((value) => !/^[0-9]{3}$/.test(value)) ||
      new Set(statusCodes).size !== statusCodes.length
    ) {
      setError("Enter 1–10 unique HTTP status codes separated by commas.");
      return;
    }
    const monitoringEnabled = formData.get("monitoringEnabled") === "true";
    if (origin.monitoringEnabled && !monitoringEnabled &&
      !window.confirm("Disable monitoring for this origin? Its monitoring history will be retained.")) return;
    setSubmitting(`health-${origin.id}`);
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/origins/${origin.id}/health`,
        apiJson("PATCH", {
          monitoringEnabled,
          monitorIntervalMs: Number(formData.get("monitorIntervalMs")),
          monitorTimeoutMs: Number(formData.get("monitorTimeoutMs")),
          healthCheckPath: String(formData.get("healthCheckPath") ?? ""),
          expectedStatusCodes: statusCodes.map(Number),
          failureThreshold: Number(formData.get("failureThreshold")),
          recoveryThreshold: Number(formData.get("recoveryThreshold")),
        }),
      );
      setNotice("Origin monitoring settings saved. A new check is scheduled only when monitoring is enabled.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update origin monitoring.");
    } finally {
      setSubmitting("");
    }
  }

  async function triggerOriginHealthCheck(origin: ProxyOrigin) {
    setSubmitting(`health-check-${origin.id}`);
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/origins/${origin.id}/health/check`,
        apiJson("POST"),
      );
      setNotice("Manual health check queued. The displayed status changes only after the worker records a completed check.");
      window.setTimeout(() => void loadData(), 2_500);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not queue a manual health check.");
    } finally {
      setSubmitting("");
    }
  }

  async function loadOriginHealthHistory(origin: ProxyOrigin, cursor?: string) {
    setHealthHistoryLoading(true);
    setError("");
    try {
      const query = new URLSearchParams({ limit: "20" });
      if (cursor) query.set("cursor", cursor);
      const result = await apiRequest<{
        attempts: OriginHealthAttempt[];
        pagination: { nextCursor: string | null };
      }>(`/proxy-applications/${applicationId}/origins/${origin.id}/health/history?${query}`);
      setHealthHistoryOriginId(origin.id);
      setHealthAttempts((current) => cursor ? [...current, ...result.attempts] : result.attempts);
      setHealthHistoryCursor(result.pagination.nextCursor);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load origin health history.");
    } finally {
      setHealthHistoryLoading(false);
    }
  }

  function beginOriginEdit(origin: ProxyOrigin) {
    setEditingOriginId(origin.id);
    setEditingOriginHostname(origin.originHostname);
    setEditingOriginPort(String(origin.originPort));
    setEditingOriginProtocol(origin.protocol);
    setEditingTlsVerification(origin.tlsVerification);
    setEditingConnectTimeout(String(origin.connectTimeoutMs));
    setEditingResponseTimeout(String(origin.responseTimeoutMs));
    setEditingRequestTimeout(String(origin.requestTimeoutMs));
    setEditingOriginBasePath(origin.originBasePath);
    setEditingSecretReference("");
  }

  function cancelOriginEdit(confirmDiscard: boolean | unknown = true) {
    if (confirmDiscard && editingOriginId && !window.confirm("Discard unsaved origin changes?")) return;
    setEditingOriginId("");
    setEditingOriginHostname("");
    setEditingOriginPort("443");
    setEditingOriginProtocol("HTTPS");
    setEditingTlsVerification(true);
    setEditingConnectTimeout("5000");
    setEditingResponseTimeout("30000");
    setEditingRequestTimeout("60000");
    setEditingOriginBasePath("");
    setEditingSecretReference("");
  }

  async function saveOrigin(event: FormEvent<HTMLFormElement>, origin: ProxyOrigin) {
    event.preventDefault();
    if (!proxyHttpsTlsIsValid(editingOriginProtocol, editingTlsVerification)) {
      setError("HTTPS origins require TLS verification.");
      return;
    }
    setSubmitting(origin.id);
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/origins/${origin.id}`,
        apiJson("PATCH", {
          originHostname: editingOriginHostname,
          originPort: Number(editingOriginPort),
          protocol: editingOriginProtocol,
          priority: origin.priority,
          weight: origin.weight,
          enabled: origin.enabled,
          tlsVerification: editingTlsVerification,
          connectTimeoutMs: Number(editingConnectTimeout),
          responseTimeoutMs: Number(editingResponseTimeout),
          requestTimeoutMs: Number(editingRequestTimeout),
          originBasePath: editingOriginBasePath,
          ...(editingSecretReference ? { secretReference: editingSecretReference } : {}),
        }),
      );
      cancelOriginEdit(false);
      setNotice("Origin settings saved. Create and activate a new configuration version to change the runtime.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update the origin.");
    } finally {
      setSubmitting("");
    }
  }

  async function previewConfiguration() {
    setSubmitting("preview");
    setError("");
    setNotice("");
    try {
      const result = await apiRequest<ConfigurationPreview>(
        `/proxy-applications/${applicationId}/config/preview`,
        apiJson("POST"),
      );
      setPreview(result);
      setNotice("Configuration preview generated. It has not activated or changed the runtime.");
    } catch (reason) {
      setPreview(null);
      setError(reason instanceof Error ? reason.message : "Configuration preview failed validation.");
    } finally {
      setSubmitting("");
    }
  }

  async function createVersion() {
    setSubmitting("version");
    setError("");
    try {
      const result = await apiRequest<{ version: ConfigurationVersion }>(
        `/proxy-applications/${applicationId}/config/versions`,
        apiJson("POST"),
      );
      setNotice(`Configuration version v${result.version.version} created.`);
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not create a configuration version.");
    } finally {
      setSubmitting("");
    }
  }

  async function activateVersion(version: ConfigurationVersion) {
    if (!window.confirm(`Activate configuration version v${version.version}? Runtime synchronization will happen separately.`)) return;
    setSubmitting(version.id);
    setError("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/config/activate`,
        apiJson("POST", { configurationVersionId: version.id }),
      );
      setNotice(`Control-plane activation succeeded. Runtime synchronization is now reported separately.`);
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Configuration activation failed.");
    } finally {
      setSubmitting("");
    }
  }

  async function retrySynchronization() {
    setSubmitting("retry");
    setError("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/config/synchronization/retry`,
        apiJson("POST"),
      );
      setNotice("Synchronization retry requested.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not retry runtime synchronization.");
    } finally {
      setSubmitting("");
    }
  }

  if (loading) {
    return (
      <div className="dashboard-page">
        <p role="status">Loading proxy application…</p>
      </div>
    );
  }

  if (!application) {
    return (
      <div className="dashboard-page">
        <Link className="button button--outline button--small" href="/dashboard/proxy">Back to Proxy</Link>
        {error && <p className="form-alert" role="alert">{error}</p>}
      </div>
    );
  }

  const mismatch = !proxyDesiredMatchesRuntime(
    synchronization?.desired?.version,
    synchronization?.runtime.version,
    synchronization?.desired?.hash,
    synchronization?.runtime.hash,
  );

  return (
    <div className="dashboard-page">
      <div className="dashboard-page__heading proxy-title">
        <div>
          <p className="eyebrow">PROXY APPLICATION</p>
          <h1>{application.name}</h1>
          <p><code>{application.slug}</code> · <code>{application.id}</code></p>
        </div>
        <span className="dashboard-badge">{application.status}</span>
      </div>
      <Link className="button button--outline button--small proxy-back" href="/dashboard/proxy">Back to applications</Link>
      {error && <p className="form-alert" role="alert">{error}</p>}
      {notice && <p className="form-success" role="status">{notice}</p>}

      <section className="dashboard-card">
        <div className="dashboard-card__heading">
          <div>
            <h2>Origin health monitoring</h2>
            <p className="dashboard-note">Health checks are independent of proxy traffic and do not change runtime routing or synchronization.</p>
          </div>
          <button
            className="button button--outline button--small"
            type="button"
            onClick={() => void loadData()}
            disabled={loading}
          >
            {loading ? "Refreshing…" : "Refresh"}
          </button>
        </div>
        {healthSummary ? (
          <div className="proxy-health-summary">
            <div className="proxy-health-stat"><span>Total configured origins</span><strong>{healthSummary.totalOrigins}</strong></div>
            <div className="proxy-health-stat proxy-health-stat--healthy"><span>Healthy</span><strong>{healthSummary.healthy}</strong></div>
            <div className="proxy-health-stat proxy-health-stat--degraded"><span>Degraded</span><strong>{healthSummary.degraded}</strong></div>
            <div className="proxy-health-stat proxy-health-stat--unhealthy"><span>Unhealthy</span><strong>{healthSummary.unhealthy}</strong></div>
            <div className="proxy-health-stat"><span>Unknown</span><strong>{healthSummary.unknown}</strong></div>
            <div className="proxy-health-stat"><span>Monitoring disabled</span><strong>{healthSummary.disabled}</strong></div>
          </div>
        ) : (
          <p role="status">Origin health summary is unavailable.</p>
        )}
        <h3 className="proxy-health-subheading">Recent monitoring failures (24 hours)</h3>
        {recentHealthFailures.length === 0 ? (
          <div className="dashboard-empty"><p>No recorded origin monitoring failures in the last 24 hours.</p></div>
        ) : (
          <div className="dashboard-table-wrap">
            <table className="dashboard-table proxy-table">
              <thead><tr><th>Origin</th><th>Result</th><th>Reason</th><th>Response time</th><th>Attempt</th><th>Time</th></tr></thead>
              <tbody>{recentHealthFailures.map((failure) => (
                <tr key={failure.id}>
                  <td><code>{failure.origin.protocol.toLowerCase()}://{failure.origin.originHostname}:{failure.origin.originPort}</code></td>
                  <td>{failure.outcome}{failure.httpStatusCode ? ` (${failure.httpStatusCode})` : ""}</td>
                  <td>{failure.safeErrorSummary ?? failure.failureCategory ?? "Check failed"}</td>
                  <td>{failure.responseTimeMs} ms</td>
                  <td>{failure.attemptType}</td>
                  <td>{new Date(failure.createdAt).toLocaleString()}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </section>

      {canManage && (
        <section className="dashboard-card">
          <div className="dashboard-card__heading">
            <h2>Application settings</h2>
            {!editingApplication && application.status !== "ARCHIVED" && (
              <button className="button button--outline button--small" type="button" onClick={() => setEditingApplication(true)}>
                Edit
              </button>
            )}
          </div>
          {editingApplication ? (
            <form className="dashboard-form" onSubmit={saveApplication}>
              <label>
                Name
                <input value={applicationName} onChange={(event) => setApplicationName(event.target.value)} required />
              </label>
              <label>
                Slug
                <input value={applicationSlug} onChange={(event) => setApplicationSlug(event.target.value.toLowerCase())} pattern="[a-z0-9](?:[a-z0-9]|-(?:[a-z0-9]|-)*[a-z0-9])*" required />
              </label>
              <label>
                Description
                <textarea value={applicationDescription} onChange={(event) => setApplicationDescription(event.target.value)} />
              </label>
              <div className="proxy-edit-actions">
                <button className="button button--primary" type="submit" disabled={submitting === "application"}>
                  {submitting === "application" ? "Saving…" : "Save"}
                </button>
                <button className="button button--outline" type="button" onClick={cancelApplicationEdit} disabled={submitting === "application"}>
                  Cancel
                </button>
              </div>
            </form>
          ) : (
            <dl className="dashboard-details">
              <div><dt>Name</dt><dd>{application.name}</dd></div>
              <div><dt>Slug</dt><dd><code>{application.slug}</code></dd></div>
              <div><dt>Description</dt><dd>{application.description || "None"}</dd></div>
              <div><dt>Updated</dt><dd>{new Date(application.updatedAt).toLocaleString()}</dd></div>
            </dl>
          )}
        </section>
      )}

      <section className="dashboard-card proxy-runtime-card">
        <div className="dashboard-card__heading">
          <h2>Runtime synchronization</h2>
          <span className={`dashboard-badge proxy-status--${synchronization?.status?.toLowerCase() ?? "unknown"}`}>
            {proxyStatusLabel(synchronization?.status)}
          </span>
        </div>
        {synchronization ? (
          <>
            {synchronization.errorCode === "runtime_sync_not_configured" && (
              <p className="dashboard-note">Runtime synchronization is not configured. Set the same private <code>PROXY_SYNC_DIR</code> for the API worker and proxy process to enable it.</p>
            )}
            {mismatch && (
              <p className="dashboard-note dashboard-note--warning">Desired configuration and acknowledged runtime configuration do not match.</p>
            )}
            <dl className="dashboard-details">
              <div><dt>Desired version</dt><dd>{synchronization.desired ? `v${synchronization.desired.version}` : "None"}</dd></div>
              <div><dt>Desired hash</dt><dd><code>{synchronization.desired?.hash ?? "None"}</code></dd></div>
              <div><dt>Actual runtime version</dt><dd>{synchronization.runtime.version ? `v${synchronization.runtime.version}` : "Unknown"}</dd></div>
              <div><dt>Actual runtime hash</dt><dd><code>{synchronization.runtime.hash ?? "Unknown"}</code></dd></div>
              <div><dt>Runtime generation</dt><dd>{synchronization.runtimeGeneration}</dd></div>
              <div><dt>Last attempt</dt><dd>{synchronization.lastAttemptAt ? new Date(synchronization.lastAttemptAt).toLocaleString() : "Never"}</dd></div>
              <div><dt>Last success</dt><dd>{synchronization.lastSuccessAt ? new Date(synchronization.lastSuccessAt).toLocaleString() : "Never"}</dd></div>
              <div><dt>Next retry</dt><dd>{synchronization.nextRetryAt ? new Date(synchronization.nextRetryAt).toLocaleString() : "None"}</dd></div>
              <div><dt>Retry count</dt><dd>{synchronization.attempts}</dd></div>
              <div><dt>Failure reason</dt><dd>{synchronization.errorCode ?? "None"}</dd></div>
            </dl>
            {canActivate && (
              <button
                className="button button--outline"
                type="button"
                onClick={() => void retrySynchronization()}
                disabled={submitting === "retry" || synchronization.errorCode === "runtime_sync_not_configured"}
              >
                {submitting === "retry" ? "Requesting…" : "Retry synchronization"}
              </button>
            )}
          </>
        ) : (
          <p role="status">Runtime status is unavailable.</p>
        )}
      </section>

      <div className="proxy-two-column">
        <section className="dashboard-card">
          <div className="dashboard-card__heading"><h2>Hostnames</h2></div>
          {canManage && (
            <form className="dashboard-form" onSubmit={addHostname}>
              <label>
                Hostname
                <input value={hostnameName} onChange={(event) => setHostnameName(event.target.value)} placeholder="app.example.test" required />
              </label>
              <button className="button button--primary" type="submit" disabled={submitting === "hostname"}>
                {submitting === "hostname" ? "Adding…" : "Add hostname"}
              </button>
            </form>
          )}
          {hostnames.length === 0 ? (
            <div className="dashboard-empty"><h3>No hostnames</h3><p>New hostnames remain pending until verified by a backend ownership process.</p></div>
          ) : (
            <div className="dashboard-table-wrap">
              <table className="dashboard-table proxy-table">
                <thead><tr><th>Hostname</th><th>Status</th><th>Verification</th><th></th></tr></thead>
                <tbody>{hostnames.map((hostname) => (
                  <tr key={hostname.id}>
                    <td><code>{hostname.hostname}</code></td>
                    <td>{hostname.status}</td>
                    <td>{hostname.verificationStatus}</td>
                    <td>
                      {canManage && (
                        <div className="proxy-row-actions">
                          <button className="button button--outline button--small" type="button" onClick={() => beginHostnameEdit(hostname)} disabled={submitting === hostname.id}>Edit</button>
                          <button className="button button--outline button--small dns-danger-action" type="button" onClick={() => void removeHostname(hostname)} disabled={submitting === hostname.id}>Remove</button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          )}
          {editingHostnameId && (
            <form className="dashboard-form proxy-edit-form" onSubmit={(event) => {
              const hostname = hostnames.find((entry) => entry.id === editingHostnameId);
              if (hostname) void saveHostname(event, hostname);
            }}>
              <h3>Edit hostname</h3>
              <label>
                Hostname
                <input value={editingHostname} onChange={(event) => setEditingHostname(event.target.value)} required />
              </label>
              <label>
                Enabled
                <select value={editingHostnameEnabled ? "true" : "false"} onChange={(event) => setEditingHostnameEnabled(event.target.value === "true")}>
                  <option value="false">Disabled</option>
                  <option value="true" disabled={hostnames.find((entry) => entry.id === editingHostnameId)?.verificationStatus !== "VERIFIED"}>Enabled (requires verification)</option>
                </select>
              </label>
              <div className="proxy-edit-actions">
                <button className="button button--primary" type="submit" disabled={submitting === editingHostnameId}>Save</button>
                <button className="button button--outline" type="button" onClick={cancelHostnameEdit} disabled={submitting === editingHostnameId}>Cancel</button>
              </div>
            </form>
          )}
        </section>

        <section className="dashboard-card">
          <div className="dashboard-card__heading"><h2>Origins</h2></div>
          {canManage && (
            <form className="dashboard-form" onSubmit={submitOrigin}>
              <label>
                Origin hostname
                <input value={originHostname} onChange={(event) => setOriginHostname(event.target.value)} placeholder="origin.example.test" required />
              </label>
              <label>
                Port
                <input type="number" min="1" max="65535" value={originPort} onChange={(event) => setOriginPort(event.target.value)} required />
              </label>
              <label>
                Protocol
                <select value={originProtocol} onChange={(event) => setOriginProtocol(event.target.value as "HTTP" | "HTTPS")}>
                  <option value="HTTPS">HTTPS</option>
                  <option value="HTTP">HTTP</option>
                </select>
              </label>
              <label>
                Request timeout (milliseconds)
                <input type="number" min="100" max="120000" value={requestTimeoutMs} onChange={(event) => setRequestTimeoutMs(event.target.value)} required />
              </label>
              <label>
                Origin base path
                <input value={originBasePath} onChange={(event) => setOriginBasePath(event.target.value)} placeholder="/optional/path" />
              </label>
              <label>
                TLS verification
                <select value={tlsVerification ? "true" : "false"} onChange={(event) => setTlsVerification(event.target.value === "true")}>
                  <option value="true">Enabled</option>
                  <option value="false" disabled={originProtocol === "HTTPS"}>Disabled (not allowed for HTTPS)</option>
                </select>
              </label>
              <label>
                Approved secret reference (optional)
                <input value={secretReference} onChange={(event) => setSecretReference(event.target.value)} placeholder="vault://approved/path" />
              </label>
              <button className="button button--primary" type="submit" disabled={submitting === "origin"}>
                {submitting === "origin" ? "Adding…" : "Add origin"}
              </button>
            </form>
          )}
          {origins.length === 0 ? (
            <div className="dashboard-empty"><h3>No origins</h3><p>Add one origin. Multiple-origin balancing is not supported by the current runtime.</p></div>
          ) : (
            <div className="dashboard-table-wrap">
              <table className="dashboard-table proxy-table">
                <thead><tr><th>Origin</th><th>Protocol</th><th>Timeout</th><th>TLS</th><th>Secret</th><th></th></tr></thead>
                <tbody>{origins.map((origin) => (
                  <tr key={origin.id}>
                    <td><code>{origin.originHostname}:{origin.originPort}</code><br /><code>{origin.originBasePath || "/"}</code></td>
                    <td>{origin.protocol}</td>
                    <td>{origin.requestTimeoutMs} ms</td>
                    <td>{origin.tlsVerification ? "Verified" : "Disabled"}</td>
                    <td>{origin.secretReferenceConfigured ? "Configured" : "None"}</td>
                    <td>
                      {canManage && (
                        <div className="proxy-row-actions">
                          <button className="button button--outline button--small" type="button" onClick={() => beginOriginEdit(origin)} disabled={submitting === origin.id}>Edit</button>
                          <button className="button button--outline button--small dns-danger-action" type="button" onClick={() => void removeOrigin(origin)} disabled={submitting === origin.id}>Remove</button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          )}
          {editingOriginId && (
            <form className="dashboard-form proxy-edit-form" onSubmit={(event) => {
              const origin = origins.find((entry) => entry.id === editingOriginId);
              if (origin) void saveOrigin(event, origin);
            }}>
              <h3>Edit origin</h3>
              <label>
                Origin hostname
                <input value={editingOriginHostname} onChange={(event) => setEditingOriginHostname(event.target.value)} required />
              </label>
              <label>
                Port
                <input type="number" min="1" max="65535" value={editingOriginPort} onChange={(event) => setEditingOriginPort(event.target.value)} required />
              </label>
              <label>
                Protocol
                <select value={editingOriginProtocol} onChange={(event) => {
                  const protocol = event.target.value as "HTTP" | "HTTPS";
                  setEditingOriginProtocol(protocol);
                  if (protocol === "HTTPS") setEditingTlsVerification(true);
                }}>
                  <option value="HTTPS">HTTPS</option>
                  <option value="HTTP">HTTP</option>
                </select>
              </label>
              <label>
                Connect timeout (milliseconds)
                <input type="number" min="100" max="120000" value={editingConnectTimeout} onChange={(event) => setEditingConnectTimeout(event.target.value)} required />
              </label>
              <label>
                Response timeout (milliseconds)
                <input type="number" min="100" max="300000" value={editingResponseTimeout} onChange={(event) => setEditingResponseTimeout(event.target.value)} required />
              </label>
              <label>
                Request timeout (milliseconds)
                <input type="number" min="100" max="120000" value={editingRequestTimeout} onChange={(event) => setEditingRequestTimeout(event.target.value)} required />
              </label>
              <label>
                Origin base path
                <input value={editingOriginBasePath} onChange={(event) => setEditingOriginBasePath(event.target.value)} />
              </label>
              <label>
                TLS verification
                <select value={editingTlsVerification ? "true" : "false"} onChange={(event) => setEditingTlsVerification(event.target.value === "true")}>
                  <option value="true">Enabled</option>
                  <option value="false" disabled={editingOriginProtocol === "HTTPS"}>Disabled (not allowed for HTTPS)</option>
                </select>
              </label>
              <label>
                Replace approved secret reference (optional)
                <input value={editingSecretReference} onChange={(event) => setEditingSecretReference(event.target.value)} placeholder="vault://approved/path" />
              </label>
              <div className="proxy-edit-actions">
                <button className="button button--primary" type="submit" disabled={submitting === editingOriginId}>Save</button>
                <button className="button button--outline" type="button" onClick={cancelOriginEdit} disabled={submitting === editingOriginId}>Cancel</button>
              </div>
            </form>
          )}
        </section>
      </div>

      <section className="dashboard-card">
        <div className="dashboard-card__heading">
          <h2>Origin health details and controls</h2>
          <span className="dashboard-badge">Monitoring status, not runtime status</span>
        </div>
        {origins.length === 0 ? (
          <div className="dashboard-empty"><h3>No configured origins</h3><p>Add an origin before configuring independent health checks.</p></div>
        ) : (
          <div className="proxy-origin-health-list">
            {origins.map((origin) => {
              const statusLabel = !origin.monitoringEnabled && origin.healthStatus === "UNKNOWN"
                ? "UNKNOWN · MONITORING OFF"
                : origin.healthStatus;
              const historyExpanded = healthHistoryOriginId === origin.id;
              return (
                <article className="proxy-origin-health" key={origin.id}>
                  <div className="proxy-origin-health__heading">
                    <div>
                      <h3><code>{origin.protocol.toLowerCase()}://{origin.originHostname}:{origin.originPort}</code></h3>
                      <p>Monitoring {origin.monitoringEnabled ? "enabled" : "disabled"} · Runtime origin {origin.enabled ? "enabled" : "disabled"}</p>
                    </div>
                    <span className={`dashboard-badge proxy-health--${origin.healthStatus.toLowerCase()}`}>{statusLabel}</span>
                  </div>
                  <dl className="dashboard-details">
                    <div><dt>Last check</dt><dd>{origin.lastCheckAt ? new Date(origin.lastCheckAt).toLocaleString() : "Never"}</dd></div>
                    <div><dt>Last successful check</dt><dd>{origin.lastSuccessAt ? new Date(origin.lastSuccessAt).toLocaleString() : "Never"}</dd></div>
                    <div><dt>Last failed check</dt><dd>{origin.lastFailureAt ? new Date(origin.lastFailureAt).toLocaleString() : "Never"}</dd></div>
                    <div><dt>Response time</dt><dd>{origin.responseTimeMs === null ? "Not measured" : `${origin.responseTimeMs} ms`}</dd></div>
                    <div><dt>Consecutive failures / successes</dt><dd>{origin.consecutiveFailures} / {origin.consecutiveSuccesses}</dd></div>
                    <div><dt>Failure reason</dt><dd>{origin.failureReason ?? "None"}</dd></div>
                    <div><dt>Next scheduled check</dt><dd>{origin.nextCheckAt ? new Date(origin.nextCheckAt).toLocaleString() : "Not scheduled"}</dd></div>
                  </dl>
                  <div className="proxy-origin-health__actions">
                    {canManage && (
                      <button
                        className="button button--outline button--small"
                        type="button"
                        onClick={() => void triggerOriginHealthCheck(origin)}
                        disabled={!origin.monitoringEnabled || submitting === `health-check-${origin.id}`}
                      >
                        {submitting === `health-check-${origin.id}` ? "Queueing…" : "Check now"}
                      </button>
                    )}
                    <button
                      className="button button--outline button--small"
                      type="button"
                      onClick={() => {
                        if (historyExpanded) {
                          setHealthHistoryOriginId("");
                          setHealthAttempts([]);
                          setHealthHistoryCursor(null);
                        } else {
                          void loadOriginHealthHistory(origin);
                        }
                      }}
                      disabled={healthHistoryLoading}
                    >
                      {historyExpanded ? "Hide history" : "Recent history"}
                    </button>
                  </div>
                  {canManage && (
                    <details className="proxy-monitoring-config">
                      <summary>Monitoring configuration</summary>
                      <form className="dashboard-form proxy-monitoring-form" onSubmit={(event) => void saveHealthConfiguration(event, origin)}>
                        <label>
                          Monitoring
                          <select name="monitoringEnabled" defaultValue={String(origin.monitoringEnabled)}>
                            <option value="true">Enabled</option>
                            <option value="false">Disabled</option>
                          </select>
                        </label>
                        <label>
                          Interval (milliseconds; 30 seconds to 24 hours)
                          <input name="monitorIntervalMs" type="number" min="30000" max="86400000" defaultValue={origin.monitorIntervalMs} required />
                        </label>
                        <label>
                          Timeout (milliseconds; 250 to 10000)
                          <input name="monitorTimeoutMs" type="number" min="250" max="10000" defaultValue={origin.monitorTimeoutMs} required />
                        </label>
                        <label>
                          Health-check path
                          <input name="healthCheckPath" defaultValue={origin.healthCheckPath} maxLength={512} required />
                        </label>
                        <label>
                          Expected HTTP status codes (comma-separated)
                          <input name="expectedStatusCodes" defaultValue={origin.expectedStatusCodes.join(", ")} maxLength={40} required />
                        </label>
                        <label>
                          Consecutive failures before unhealthy
                          <input name="failureThreshold" type="number" min="1" max="10" defaultValue={origin.failureThreshold} required />
                        </label>
                        <label>
                          Consecutive successes before recovery
                          <input name="recoveryThreshold" type="number" min="1" max="10" defaultValue={origin.recoveryThreshold} required />
                        </label>
                        <button className="button button--primary" type="submit" disabled={submitting === `health-${origin.id}`}>
                          {submitting === `health-${origin.id}` ? "Saving…" : "Save monitoring"}
                        </button>
                      </form>
                    </details>
                  )}
                  {historyExpanded && (
                    <div className="proxy-health-history">
                      {healthAttempts.length === 0 ? (
                        <p>{healthHistoryLoading ? "Loading monitoring history…" : "No completed health checks are recorded yet."}</p>
                      ) : (
                        <div className="dashboard-table-wrap">
                          <table className="dashboard-table proxy-table">
                            <thead><tr><th>Result</th><th>HTTP status</th><th>Response time</th><th>Reason</th><th>Attempt</th><th>Configuration</th><th>Time</th></tr></thead>
                            <tbody>{healthAttempts.map((attempt) => (
                              <tr key={attempt.id}>
                                <td>{attempt.outcome}</td>
                                <td>{attempt.httpStatusCode ?? "—"}</td>
                                <td>{attempt.responseTimeMs} ms</td>
                                <td>{attempt.safeErrorSummary ?? "None"}</td>
                                <td>{attempt.attemptType}</td>
                                <td>v{attempt.configurationVersion}</td>
                                <td>{new Date(attempt.createdAt).toLocaleString()}</td>
                              </tr>
                            ))}</tbody>
                          </table>
                        </div>
                      )}
                      {healthHistoryCursor && (
                        <button className="button button--outline button--small dns-load-more" type="button" onClick={() => void loadOriginHealthHistory(origin, healthHistoryCursor)} disabled={healthHistoryLoading}>
                          {healthHistoryLoading ? "Loading…" : "Load more history"}
                        </button>
                      )}
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        )}
      </section>

      <section className="dashboard-card">
        <div className="dashboard-card__heading">
          <h2>Configuration preview and version</h2>
          <div className="dns-toolbar">
            <button className="button button--outline" type="button" onClick={() => void previewConfiguration()} disabled={submitting === "preview"}>{submitting === "preview" ? "Previewing…" : "Preview"}</button>
            {canManage && <button className="button button--primary" type="button" onClick={() => void createVersion()} disabled={submitting === "version"}>{submitting === "version" ? "Creating…" : "Create version"}</button>}
          </div>
        </div>
        {preview ? (
          <div>
            <p className="dashboard-note">Preview only. Hash: <code>{preview.snapshotHash}</code></p>
            <div className="dashboard-table-wrap">
              <table className="dashboard-table proxy-table">
                <thead><tr><th>Hostname</th><th>Origin</th><th>Timeout</th><th>Base path</th></tr></thead>
                <tbody>{preview.configuration.routes.map((route) => (
                  <tr key={route.hostname}>
                    <td><code>{route.hostname}</code></td>
                    <td><code>{route.originProtocol}://{route.originHostname}:{route.originPort}</code></td>
                    <td>{route.requestTimeoutMs} ms</td>
                    <td><code>{route.originBasePath || "/"}</code></td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          </div>
        ) : (
          <p>Preview the current control-plane configuration before creating an immutable version.</p>
        )}
      </section>

      <section className="dashboard-card">
        <div className="dashboard-card__heading"><h2>Configuration history</h2></div>
        {versions.length === 0 ? (
          <div className="dashboard-empty"><h3>No configuration versions</h3><p>Create a version after preview and validation.</p></div>
        ) : (
          <div className="dashboard-table-wrap">
            <table className="dashboard-table proxy-table">
              <thead><tr><th>Version</th><th>Hash</th><th>Validation</th><th>Created</th><th>Action</th></tr></thead>
              <tbody>{versions.map((version) => (
                <tr key={version.id}>
                  <td>v{version.version}</td>
                  <td><code>{version.snapshotHash.slice(0, 16)}…</code></td>
                  <td>{version.validationStatus}</td>
                  <td>{new Date(version.createdAt).toLocaleString()}</td>
                  <td>{canActivate && <button className="button button--outline button--small" type="button" onClick={() => void activateVersion(version)} disabled={submitting === version.id || version.validationStatus !== "VALID"}>{submitting === version.id ? "Activating…" : "Activate"}</button>}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </section>

      <section className="dashboard-card">
        <div className="dashboard-card__heading"><h2>Activation history</h2></div>
        {history.length === 0 ? (
          <p>No activation attempts recorded.</p>
        ) : (
          <div className="dashboard-table-wrap">
            <table className="dashboard-table proxy-table">
              <thead><tr><th>Kind</th><th>Result</th><th>Configuration</th><th>Error</th><th>Time</th></tr></thead>
              <tbody>{history.map((entry) => (
                <tr key={entry.id}>
                  <td>{entry.kind}</td>
                  <td>{entry.status}</td>
                  <td><code>{entry.configurationVersionId ?? "None"}</code></td>
                  <td>{entry.errorCode ?? "None"}</td>
                  <td>{new Date(entry.createdAt).toLocaleString()}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
