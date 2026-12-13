"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";

interface ApiKeySummary {
  readonly id: string;
  readonly name: string;
  readonly scopes: readonly string[];
  readonly expiresAt: string | null;
  readonly lastUsedAt: string | null;
  readonly revokedAt: string | null;
  readonly createdAt: string;
}

interface CreatedApiKey extends ApiKeySummary {
  readonly secret: string;
}

export function DashboardApiKeys() {
  const { selectedOrganizationId } = useDashboard();
  const [keys, setKeys] = useState<readonly ApiKeySummary[]>([]);
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<readonly string[]>(["projects:read"]);
  const [expiresOn, setExpiresOn] = useState("");
  const [oneTimeKey, setOneTimeKey] = useState("");
  const [loading, setLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const loadKeys = useCallback(async () => {
    if (!selectedOrganizationId) {
      setKeys([]);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const result = await apiRequest<{ apiKeys: ApiKeySummary[] }>(
        `/organizations/${selectedOrganizationId}/api-keys`,
      );
      setKeys(result.apiKeys);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load API keys.");
    } finally {
      setLoading(false);
    }
  }, [selectedOrganizationId]);

  useEffect(() => {
    setOneTimeKey("");
    void loadKeys();
  }, [loadKeys]);

  async function createKey(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    setError("");
    setNotice("");
    try {
      const payload = {
        name,
        scopes,
        ...(expiresOn
          ? { expiresAt: `${expiresOn}T23:59:59.000Z` }
          : {}),
      };
      const result = await apiRequest<{ apiKey: CreatedApiKey }>(
        `/organizations/${selectedOrganizationId}/api-keys`,
        apiJson("POST", payload),
      );
      setOneTimeKey(result.apiKey.secret);
      setName("");
      setExpiresOn("");
      setNotice("Copy this key now. Its secret cannot be viewed again.");
      await loadKeys();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not create API key.");
    } finally {
      setSubmitting(false);
    }
  }

  async function revokeKey(key: ApiKeySummary) {
    if (!window.confirm(`Revoke "${key.name}"? Applications using it will lose access.`)) {
      return;
    }
    setError("");
    try {
      await apiRequest<void>(`/api-keys/${key.id}`, apiJson("DELETE"));
      await loadKeys();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not revoke API key.");
    }
  }

  async function copyKey() {
    try {
      await navigator.clipboard.writeText(oneTimeKey);
      setNotice("API key copied to clipboard.");
    } catch {
      setError("Clipboard access was denied. Select and copy the key manually.");
    }
  }

  if (!selectedOrganizationId) {
    return (
      <div className="dashboard-page">
        <p className="eyebrow">DEVELOPER ACCESS</p>
        <h1>API keys</h1>
        <div className="dashboard-empty">
          <h2>Select or create an organization first</h2>
          <p>API keys are scoped to one organization.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="dashboard-page">
      <div className="dashboard-page__heading">
        <p className="eyebrow">DEVELOPER ACCESS</p>
        <h1>API keys</h1>
        <p>Create organization-scoped keys. The secret is only shown once.</p>
      </div>

      <section className="dashboard-card">
        <h2>Create an API key</h2>
        <p className="dashboard-note">
          Keys can grant read-only project access and storage access
          (storage:read / storage:write). Do not put keys in browser code or
          source control.
        </p>
        <form className="dashboard-form dashboard-form--inline" onSubmit={createKey}>
          <label htmlFor="api-key-name">Key name</label>
          <input
            id="api-key-name"
            required
            minLength={2}
            maxLength={120}
            value={name}
            onChange={(event) => setName(event.target.value)}
          />
          <fieldset>
            <legend>Permissions</legend>
            {[
              { value: "projects:read", label: "Read projects" },
              { value: "storage:read", label: "Read storage (buckets and objects)" },
              { value: "storage:write", label: "Write storage (upload, update, delete objects)" },
            ].map((scope) => (
              <label key={scope.value}>
                <input
                  type="checkbox"
                  checked={scopes.includes(scope.value)}
                  onChange={(event) => {
                    setScopes((current) =>
                      event.target.checked
                        ? [...current, scope.value]
                        : current.filter((value) => value !== scope.value),
                    );
                  }}
                />{" "}
                {scope.label}
              </label>
            ))}
          </fieldset>
          <label htmlFor="api-key-expiry">Optional expiry date</label>
          <input
            id="api-key-expiry"
            type="date"
            min={new Date().toISOString().slice(0, 10)}
            value={expiresOn}
            onChange={(event) => setExpiresOn(event.target.value)}
          />
          {error && <p className="form-alert" role="alert">{error}</p>}
          {notice && <p className="form-success" role="status">{notice}</p>}
          <button className="button button--primary" disabled={submitting}>
            {submitting ? "Creating..." : "Generate key"}
          </button>
        </form>
        {oneTimeKey && (
          <div className="api-key-reveal">
            <label htmlFor="new-api-key">New API key — copy it now</label>
            <div>
              <input id="new-api-key" readOnly value={oneTimeKey} onFocus={(event) => event.target.select()} />
              <button className="button button--small button--outline" type="button" onClick={copyKey}>
                Copy key
              </button>
              <button className="button button--small button--quiet" type="button" onClick={() => setOneTimeKey("")}>
                Hide
              </button>
            </div>
          </div>
        )}
      </section>

      <section className="dashboard-card">
        <div className="dashboard-card__heading">
          <div>
            <p className="eyebrow">ORGANIZATION KEYS</p>
            <h2>Key inventory</h2>
          </div>
          <button className="button button--small button--outline" type="button" onClick={() => void loadKeys()} disabled={loading}>
            {loading ? "Loading..." : "Refresh"}
          </button>
        </div>
        {loading && <p role="status">Loading API keys…</p>}
        {!loading && keys.length === 0 && (
          <div className="dashboard-empty">
            <h3>No API keys yet</h3>
            <p>Keys will appear here after they are created.</p>
          </div>
        )}
        {keys.length > 0 && (
          <div className="dashboard-table-wrap">
            <table className="dashboard-table">
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col">Permissions</th>
                  <th scope="col">Status</th>
                  <th scope="col">Last used</th>
                  <th scope="col" aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {keys.map((key) => (
                  <tr key={key.id}>
                    <td>{key.name}</td>
                    <td>{key.scopes.join(", ")}</td>
                    <td>
                      <span className={`dashboard-badge ${key.revokedAt ? "dashboard-badge--revoked" : ""}`}>
                        {key.revokedAt ? "Revoked" : key.expiresAt && Date.parse(key.expiresAt) < Date.now() ? "Expired" : "Active"}
                      </span>
                    </td>
                    <td>{key.lastUsedAt ? new Date(key.lastUsedAt).toLocaleString() : "Never"}</td>
                    <td>
                      {!key.revokedAt && (
                        <button className="button button--small button--quiet" type="button" onClick={() => void revokeKey(key)}>
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
