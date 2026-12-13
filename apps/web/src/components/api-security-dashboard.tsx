"use client";

import { useEffect, useMemo, useState, type FormEvent } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";

interface Application {
  readonly id: string;
  readonly name: string;
}

interface DiscoveredEndpoint {
  readonly id: string;
  readonly hostname: string;
  readonly method: string;
  readonly routePattern: string;
  readonly requestTypes: readonly string[];
  readonly responseTypes: readonly string[];
  readonly statusCodes: Readonly<Record<string, number>>;
  readonly requestCount: string;
  readonly responseCount: string;
  readonly firstSeenAt: string;
  readonly lastSeenAt: string;
  readonly verifiedSchema: boolean;
}

interface ApiSchema {
  readonly id: string;
  readonly hostname: string;
  readonly name: string;
  readonly sourceFormat: "JSON" | "YAML";
  readonly version: number;
  readonly status: string;
  readonly mode: "MONITOR" | "ENFORCE";
  readonly enabled: boolean;
  readonly specificationHash: string;
  readonly desiredHash: string | null;
  readonly runtimeHash: string | null;
  readonly runtimeGeneration: number | null;
  readonly failureCode: string | null;
  readonly activatedAt: string | null;
  readonly updatedAt: string;
}

interface ApiPolicy {
  readonly id: string;
  readonly hostname: string;
  readonly enabled: boolean;
  readonly mode: "MONITOR" | "ENFORCE";
  readonly maxRequestBodyBytes: number;
  readonly invalidRequestThreshold: number;
  readonly invalidRequestWindowMs: number;
  readonly endpointRequestThreshold: number;
  readonly endpointWindowMs: number;
  readonly authFailureThreshold: number;
  readonly authFailureWindowMs: number;
  readonly expensivePathPrefixes: readonly string[];
  readonly version: number;
  readonly status: string;
  readonly desiredHash: string | null;
  readonly runtimeHash: string | null;
  readonly runtimeGeneration: number | null;
  readonly failureCode: string | null;
}

interface AbuseEvent {
  readonly id: string;
  readonly hostname: string;
  readonly endpointPattern: string;
  readonly category: string;
  readonly action: string;
  readonly method: string;
  readonly requestCount: string;
  readonly bucketAt: string;
  readonly lastSeenAt: string;
}

interface SchemaVersion {
  readonly version: number;
  readonly specificationHash: string;
  readonly createdAt: string;
}

interface PolicyVersion {
  readonly version: number;
  readonly createdAt: string;
}

export function canEditApiSecurity(role: string | undefined): boolean {
  return ["owner", "admin", "developer"].includes(role?.toLowerCase() ?? "");
}

export function ApiSecurityDashboard() {
  const { selectedOrganizationId, organizations } = useDashboard();
  const selectedOrganization = organizations.find((organization) => organization.id === selectedOrganizationId);
  const canEdit = canEditApiSecurity(selectedOrganization?.role);
  const [applications, setApplications] = useState<readonly Application[]>([]);
  const [applicationId, setApplicationId] = useState("");
  const [endpoints, setEndpoints] = useState<readonly DiscoveredEndpoint[]>([]);
  const [schemas, setSchemas] = useState<readonly ApiSchema[]>([]);
  const [policies, setPolicies] = useState<readonly ApiPolicy[]>([]);
  const [events, setEvents] = useState<readonly AbuseEvent[]>([]);
  const [schemaHistory, setSchemaHistory] = useState<readonly SchemaVersion[]>([]);
  const [policyHistory, setPolicyHistory] = useState<readonly PolicyVersion[]>([]);
  const [selectedSchemaId, setSelectedSchemaId] = useState("");
  const [selectedPolicyId, setSelectedPolicyId] = useState("");
  const [hostname, setHostname] = useState("");
  const [schemaName, setSchemaName] = useState("OpenAPI");
  const [schemaFormat, setSchemaFormat] = useState<"JSON" | "YAML">("YAML");
  const [schemaSource, setSchemaSource] = useState("");
  const [schemaMode, setSchemaMode] = useState<"MONITOR" | "ENFORCE">("MONITOR");
  const [schemaEnabled, setSchemaEnabled] = useState(false);
  const [policyMode, setPolicyMode] = useState<"MONITOR" | "ENFORCE">("MONITOR");
  const [policyEnabled, setPolicyEnabled] = useState(false);
  const [invalidThreshold, setInvalidThreshold] = useState(20);
  const [endpointThreshold, setEndpointThreshold] = useState(300);
  const [authThreshold, setAuthThreshold] = useState(10);
  const [bodyLimit, setBodyLimit] = useState(65_536);
  const [expensivePrefixes, setExpensivePrefixes] = useState("");
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  const selectedSchema = useMemo(
    () => schemas.find((schema) => schema.id === selectedSchemaId),
    [schemas, selectedSchemaId],
  );
  const selectedPolicy = useMemo(
    () => policies.find((policy) => policy.id === selectedPolicyId),
    [policies, selectedPolicyId],
  );

  async function load(applicationValue: string) {
    if (!selectedOrganizationId || !applicationValue) return;
    setError("");
    try {
      const query = `organizationId=${encodeURIComponent(selectedOrganizationId)}`;
      const [discovery, schemaData, policyData, abuse] = await Promise.all([
        apiRequest<{ endpoints: DiscoveredEndpoint[] }>(
          `/proxy-applications/${applicationValue}/api-security/discovery?${query}`,
        ),
        apiRequest<{ schemas: ApiSchema[] }>(
          `/proxy-applications/${applicationValue}/api-security/schemas?${query}`,
        ),
        apiRequest<{ policies: ApiPolicy[] }>(
          `/proxy-applications/${applicationValue}/api-security/policies?${query}`,
        ),
        apiRequest<{ events: AbuseEvent[] }>(
          `/proxy-applications/${applicationValue}/api-security/abuse-events?${query}`,
        ),
      ]);
      setEndpoints(discovery.endpoints);
      setSchemas(schemaData.schemas);
      setPolicies(policyData.policies);
      setEvents(abuse.events);
      const firstSchema = schemaData.schemas.find((schema) => schema.id === selectedSchemaId) ?? schemaData.schemas[0];
      setSelectedSchemaId(firstSchema?.id ?? "");
      if (firstSchema) {
        setHostname(firstSchema.hostname);
        setSchemaName(firstSchema.name);
        setSchemaMode(firstSchema.mode);
        setSchemaEnabled(firstSchema.enabled);
      }
      const firstPolicy = policyData.policies.find((policy) => policy.id === selectedPolicyId) ?? policyData.policies[0];
      setSelectedPolicyId(firstPolicy?.id ?? "");
      if (firstPolicy) {
        setHostname(firstPolicy.hostname);
        setPolicyEnabled(firstPolicy.enabled);
        setPolicyMode(firstPolicy.mode);
        setInvalidThreshold(firstPolicy.invalidRequestThreshold);
        setEndpointThreshold(firstPolicy.endpointRequestThreshold);
        setAuthThreshold(firstPolicy.authFailureThreshold);
        setBodyLimit(firstPolicy.maxRequestBodyBytes);
        setExpensivePrefixes(firstPolicy.expensivePathPrefixes.join("\n"));
      }
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load API security records.");
    }
  }

  useEffect(() => {
    if (!selectedOrganizationId) return;
    apiRequest<{ applications: Application[] }>(
      `/proxy-applications?organizationId=${selectedOrganizationId}&limit=100`,
    ).then((data) => {
      setApplications(data.applications ?? []);
      if (!applicationId && (data.applications ?? []).length) setApplicationId(data.applications[0]!.id);
    }).catch((reason) => setError(reason instanceof Error ? reason.message : "Could not load applications."));
  }, [selectedOrganizationId]);

  useEffect(() => {
    if (applicationId) void load(applicationId);
  }, [applicationId, selectedOrganizationId]);

  useEffect(() => {
    if (!selectedOrganizationId || !selectedSchemaId) {
      setSchemaHistory([]);
      return;
    }
    apiRequest<{ versions: SchemaVersion[] }>(
      `/api-security/schemas/${selectedSchemaId}/history?organizationId=${selectedOrganizationId}`,
    ).then((data) => setSchemaHistory(data.versions))
      .catch((reason) => setError(reason instanceof Error ? reason.message : "Could not load schema history."));
  }, [selectedOrganizationId, selectedSchemaId]);

  useEffect(() => {
    if (!selectedOrganizationId || !selectedPolicyId) {
      setPolicyHistory([]);
      return;
    }
    apiRequest<{ versions: PolicyVersion[] }>(
      `/api-security/policies/${selectedPolicyId}/history?organizationId=${selectedOrganizationId}`,
    ).then((data) => setPolicyHistory(data.versions))
      .catch((reason) => setError(reason instanceof Error ? reason.message : "Could not load policy history."));
  }, [selectedOrganizationId, selectedPolicyId]);

  async function importSchema(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!applicationId || !selectedOrganizationId) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/api-security/schemas/import?organizationId=${selectedOrganizationId}`,
        apiJson("POST", {
          hostname: hostname.trim(),
          name: schemaName.trim(),
          format: schemaFormat,
          source: schemaSource,
          mode: schemaMode,
          enabled: schemaEnabled,
        }),
      );
      setMessage("OpenAPI version saved as PENDING. Activate the configuration to request runtime synchronization.");
      await load(applicationId);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "OpenAPI import failed.");
    } finally {
      setBusy(false);
    }
  }

  async function savePolicy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!applicationId || !selectedOrganizationId) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const currentPolicy = policies.find((policy) => policy.id === selectedPolicyId);
      await apiRequest(
        `/proxy-applications/${applicationId}/api-security/policies?organizationId=${selectedOrganizationId}`,
        apiJson("PUT", {
          ...(currentPolicy ? { expectedVersion: currentPolicy.version } : {}),
          hostname: hostname.trim(),
          enabled: policyEnabled,
          mode: policyMode,
          maxRequestBodyBytes: bodyLimit,
          invalidRequestThreshold: invalidThreshold,
          invalidRequestWindowMs: 60_000,
          endpointRequestThreshold: endpointThreshold,
          endpointWindowMs: 60_000,
          authFailureThreshold: authThreshold,
          authFailureWindowMs: 60_000,
          expensivePathPrefixes: expensivePrefixes.split("\n").map((prefix) => prefix.trim()).filter(Boolean),
        }),
      );
      setMessage("Policy saved as PENDING. Runtime status changes only after acknowledgement.");
      await load(applicationId);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not save API security policy.");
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
      const result = await apiRequest<{ status: string; configurationVersion: number; snapshotHash: string }>(
        `/proxy-applications/${applicationId}/api-security/activate?organizationId=${selectedOrganizationId}`,
        apiJson("POST", {}),
      );
      setMessage(`Configuration v${result.configurationVersion} is PENDING runtime acknowledgement (${result.snapshotHash.slice(0, 12)}…).`);
      await load(applicationId);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not request runtime activation.");
    } finally {
      setBusy(false);
    }
  }

  async function rollback(type: "schemas" | "policies", id: string, version: number) {
    if (!selectedOrganizationId || !window.confirm(`Create a new pending version from version ${version}?`)) return;
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const currentPolicy = type === "policies" ? policies.find((policy) => policy.id === id) : undefined;
      await apiRequest(
        `/api-security/${type}/${id}/rollback/${version}?organizationId=${selectedOrganizationId}`,
        apiJson("POST", currentPolicy ? { expectedVersion: currentPolicy.version } : {}),
      );
      setMessage(`Rollback requested from v${version}; a new version is PENDING.`);
      if (applicationId) await load(applicationId);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Rollback failed.");
    } finally {
      setBusy(false);
    }
  }

  function chooseSchema(id: string) {
    setSelectedSchemaId(id);
    const schema = schemas.find((item) => item.id === id);
    if (!schema) return;
    setHostname(schema.hostname);
    setSchemaName(schema.name);
    setSchemaMode(schema.mode);
    setSchemaEnabled(schema.enabled);
  }

  function choosePolicy(id: string) {
    setSelectedPolicyId(id);
    const policy = policies.find((item) => item.id === id);
    if (!policy) return;
    setHostname(policy.hostname);
    setPolicyEnabled(policy.enabled);
    setPolicyMode(policy.mode);
    setInvalidThreshold(policy.invalidRequestThreshold);
    setEndpointThreshold(policy.endpointRequestThreshold);
    setAuthThreshold(policy.authFailureThreshold);
    setBodyLimit(policy.maxRequestBodyBytes);
    setExpensivePrefixes(policy.expensivePathPrefixes.join("\n"));
  }

  return (
    <section className="dashboard-page">
      <p className="dashboard-eyebrow">PROXY SECURITY</p>
      <h1>API security</h1>
      <p>Observed endpoints come from completed proxy requests. Discovery does not imply schema verification or runtime activation.</p>
      {error && <p className="dashboard-error" role="alert">{error}</p>}
      {message && <p className="dashboard-notice" role="status">{message}</p>}
      <div className="dashboard-form dashboard-form--inline">
        <label>Proxy application
          <select value={applicationId} onChange={(event) => setApplicationId(event.target.value)}>
            <option value="">Select an application</option>
            {applications.map((application) => <option key={application.id} value={application.id}>{application.name}</option>)}
          </select>
        </label>
        {!canEdit && <span role="status">Read-only access ({selectedOrganization?.role ?? "Viewer"}).</span>}
      </div>

      <section className="dashboard-card">
        <h2>Observed API endpoints</h2>
        <div className="dashboard-table-wrap">
          <table>
            <thead><tr><th>Hostname</th><th>Method</th><th>Path pattern</th><th>Requests</th><th>Status counts</th><th>Schema</th></tr></thead>
            <tbody>
              {endpoints.map((endpoint) => <tr key={endpoint.id}>
                <td>{endpoint.hostname}</td><td>{endpoint.method}</td><td><code>{endpoint.routePattern}</code></td>
                <td>{endpoint.requestCount}</td><td>{JSON.stringify(endpoint.statusCodes)}</td>
                <td>{endpoint.verifiedSchema ? "Verified by active schema" : "Discovered only"}</td>
              </tr>)}
              {endpoints.length === 0 && <tr><td colSpan={6}>No matching proxy traffic has been observed yet.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>

      <section className="dashboard-card">
        <h2>OpenAPI schema versions</h2>
        {schemas.length > 0 && <label>Schema
          <select value={selectedSchemaId} onChange={(event) => chooseSchema(event.target.value)}>
            {schemas.map((schema) => <option key={schema.id} value={schema.id}>{schema.hostname} · {schema.name} · v{schema.version} · {schema.status}</option>)}
          </select>
        </label>}
        {selectedSchema && <p>v{selectedSchema.version} · {selectedSchema.status} · {selectedSchema.mode} · runtime generation {selectedSchema.runtimeGeneration ?? "not acknowledged"} · {selectedSchema.failureCode ?? "no reported failure"}</p>}
        {canEdit && <form className="dashboard-form" onSubmit={(event) => void importSchema(event)}>
          <label>Eligible hostname<input value={hostname} onChange={(event) => setHostname(event.target.value)} required maxLength={253} /></label>
          <label>Schema name<input value={schemaName} onChange={(event) => setSchemaName(event.target.value)} required maxLength={120} /></label>
          <label>Format<select value={schemaFormat} onChange={(event) => setSchemaFormat(event.target.value as "JSON" | "YAML")}><option>YAML</option><option>JSON</option></select></label>
          <label>Mode<select value={schemaMode} onChange={(event) => setSchemaMode(event.target.value as "MONITOR" | "ENFORCE")}><option>MONITOR</option><option>ENFORCE</option></select></label>
          <label className="dashboard-checkbox"><input type="checkbox" checked={schemaEnabled} onChange={(event) => setSchemaEnabled(event.target.checked)} /> Include in next runtime configuration</label>
          <label>OpenAPI 3.x source<textarea value={schemaSource} onChange={(event) => setSchemaSource(event.target.value)} required rows={10} maxLength={2_000_000} spellCheck={false} /></label>
          <button className="button button--primary" disabled={busy || !applicationId}>Validate and import version</button>
        </form>}
        {schemaHistory.length > 0 && <ul>{schemaHistory.map((version) => <li key={version.version}>
          Version {version.version} · {version.specificationHash.slice(0, 12)} · {new Date(version.createdAt).toLocaleString()}
          {canEdit && selectedSchema && version.version !== selectedSchema.version &&
            <button type="button" className="button button--small button--outline" disabled={busy} onClick={() => void rollback("schemas", selectedSchema.id, version.version)}>Restore as new version</button>}
        </li>)}</ul>}
      </section>

      <section className="dashboard-card">
        <h2>API abuse policy</h2>
        {policies.length > 0 && <label>Policy
          <select value={selectedPolicyId} onChange={(event) => choosePolicy(event.target.value)}>
            {policies.map((policy) => <option key={policy.id} value={policy.id}>{policy.hostname} · v{policy.version} · {policy.status}</option>)}
          </select>
        </label>}
        {selectedPolicy && (
          <div>
            <p>Saved: v{selectedPolicy.version}</p>
            <p>Pending: {selectedPolicy.status === "PENDING" ? "awaiting runtime acknowledgement" : "no"}</p>
            <p>Active: {selectedPolicy.status === "ACTIVE" ? `acknowledged${selectedPolicy.runtimeGeneration ? ` · generation ${selectedPolicy.runtimeGeneration}` : ""}` : "no"}</p>
            <p>Failed: {selectedPolicy.status === "FAILED" ? (selectedPolicy.failureCode ?? "failed") : "no"}</p>
            <p>Unsupported: response-schema enforcement and authentication-policy enforcement are not provided; request validation, abuse thresholds, and discovery only.</p>
          </div>
        )}
        {canEdit && <form className="dashboard-form" onSubmit={(event) => void savePolicy(event)}>
          <label>Eligible hostname<input value={hostname} onChange={(event) => setHostname(event.target.value)} required maxLength={253} /></label>
          <label>Mode<select value={policyMode} onChange={(event) => setPolicyMode(event.target.value as "MONITOR" | "ENFORCE")}><option>MONITOR</option><option>ENFORCE</option></select></label>
          <label className="dashboard-checkbox"><input type="checkbox" checked={policyEnabled} onChange={(event) => setPolicyEnabled(event.target.checked)} /> Enable on next acknowledged runtime configuration</label>
          <label>Maximum inspected body bytes<input type="number" min={1024} max={262144} value={bodyLimit} onChange={(event) => setBodyLimit(Number(event.target.value))} /></label>
          <label>Invalid request threshold<input type="number" min={1} value={invalidThreshold} onChange={(event) => setInvalidThreshold(Number(event.target.value))} /></label>
          <label>Endpoint request threshold<input type="number" min={1} value={endpointThreshold} onChange={(event) => setEndpointThreshold(Number(event.target.value))} /></label>
          <label>Authentication failure threshold<input type="number" min={1} value={authThreshold} onChange={(event) => setAuthThreshold(Number(event.target.value))} /></label>
          <label>Expensive endpoint path prefixes, one per line<textarea value={expensivePrefixes} onChange={(event) => setExpensivePrefixes(event.target.value)} rows={3} /></label>
          <button className="button button--primary" disabled={busy || !applicationId}>Save policy version</button>
        </form>}
        {policyHistory.length > 0 && <ul>{policyHistory.map((version) => <li key={version.version}>
          Policy v{version.version} · {new Date(version.createdAt).toLocaleString()}
          {canEdit && selectedPolicy && version.version !== selectedPolicy.version &&
            <button type="button" className="button button--small button--outline" disabled={busy} onClick={() => void rollback("policies", selectedPolicy.id, version.version)}>Restore as new version</button>}
        </li>)}</ul>}
        {canEdit && <button className="button button--outline" type="button" disabled={busy || !applicationId} onClick={() => void activate()}>Request runtime synchronization</button>}
      </section>

      <section className="dashboard-card">
        <h2>API abuse events</h2>
        <div className="dashboard-table-wrap"><table>
          <thead><tr><th>When</th><th>Hostname</th><th>Endpoint</th><th>Category</th><th>Mode</th><th>Count</th></tr></thead>
          <tbody>{events.map((event) => <tr key={event.id}>
            <td>{new Date(event.lastSeenAt).toLocaleString()}</td><td>{event.hostname}</td><td><code>{event.endpointPattern}</code></td>
            <td>{event.category}</td><td>{event.action}</td><td>{event.requestCount}</td>
          </tr>)}
          {events.length === 0 && <tr><td colSpan={6}>No persisted API abuse events in the selected recent period.</td></tr>}</tbody>
        </table></div>
      </section>
    </section>
  );
}
