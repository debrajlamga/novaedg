"use client";

import { useEffect, useState, type FormEvent } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";

interface Certificate {
  readonly id: string;
  readonly primaryHostname: string;
  readonly status: string;
  readonly keyVersion: number;
  readonly challengeType: "HTTP_01" | "DNS_01";
  readonly notBefore: string | null;
  readonly notAfter: string | null;
  readonly serialNumber: string | null;
  readonly fingerprintSha256: string | null;
  readonly renewAt: string | null;
  readonly renewalDaysBefore: number;
  readonly activationStatus: string;
  readonly activeConfigurationVersion: number | null;
  readonly failureCode: string | null;
  readonly failureMessageRedacted: string | null;
  readonly updatedAt?: string;
  readonly hostnames: readonly { readonly hostname: string; readonly verificationStatus: string }[];
}

interface CertificateDetails extends Certificate {
  readonly challenges: readonly {
    readonly id: string;
    readonly hostname: string;
    readonly challengeType: "HTTP_01" | "DNS_01";
    readonly status: string;
    readonly validatedAt: string | null;
    readonly expiresAt: string | null;
    readonly errorCode: string | null;
  }[];
  readonly renewalJobs: readonly {
    readonly id: string;
    readonly status: string;
    readonly retryCount: number;
    readonly nextAttemptAt: string | null;
    readonly lastErrorCode: string | null;
    readonly lastErrorRedacted: string | null;
  }[];
}

interface CertificateList {
  readonly items: readonly Certificate[];
  readonly hasMore: boolean;
}

interface TlsOperations {
  readonly encryption: {
    readonly configured: boolean;
    readonly provider: string;
    readonly activeKeyVersion: number | null;
    readonly availableKeyVersions: readonly number[];
    readonly kmsOrHsmConfigured: boolean;
  };
  readonly keyRotation: {
    readonly status: string;
    readonly targetKeyVersion: number;
    readonly processedAccounts: number;
    readonly processedCertificates: number;
    readonly processedChallenges: number;
    readonly lastEntity: string | null;
    readonly lastSourceKeyVersion: number | null;
    readonly lastErrorCode: string | null;
    readonly startedAt: string;
    readonly completedAt: string | null;
  } | null;
  readonly acme: {
    readonly directoryUrl: string;
    readonly trustPolicy: string;
    readonly connectionStatus: string;
    readonly accounts: readonly { readonly status: string; readonly count: number }[];
  };
  readonly renewalWorker: {
    readonly status: string;
    readonly lastStartedAt: string | null;
    readonly lastCompletedAt: string | null;
    readonly lastErrorCode: string | null;
    readonly updatedAt: string | null;
  };
  readonly certificateStates: readonly {
    readonly status: string;
    readonly activationStatus: string;
    readonly count: number;
  }[];
  readonly activationFailures: readonly {
    readonly certificateId: string;
    readonly hostname: string;
    readonly status: string;
    readonly activationStatus: string;
    readonly errorCode: string | null;
    readonly message: string | null;
    readonly updatedAt: string;
  }[];
}

interface AcmeAccount {
  readonly id: string;
  readonly email: string;
  readonly directoryUrl: string;
  readonly status: string;
  readonly keyVersion: number;
  readonly accountUrl: string | null;
  readonly createdAt: string;
  readonly _count: { readonly certificates: number };
}

interface HistoryEntry {
  readonly id: string;
  readonly action: string;
  readonly status: string;
  readonly fingerprintSha256: string | null;
  readonly errorCode: string | null;
  readonly createdAt: string;
}

export function TlsCertificateDashboard() {
  const { selectedOrganizationId } = useDashboard();
  const [items, setItems] = useState<readonly Certificate[]>([]);
  const [accounts, setAccounts] = useState<readonly AcmeAccount[]>([]);
  const [hostname, setHostname] = useState("");
  const [accountEmail, setAccountEmail] = useState("");
  const [challengeType, setChallengeType] = useState<"HTTP_01" | "DNS_01">("HTTP_01");
  const [selectedCertificate, setSelectedCertificate] = useState<CertificateDetails | null>(null);
  const [history, setHistory] = useState<readonly HistoryEntry[]>([]);
  const [operations, setOperations] = useState<TlsOperations | null>(null);
  const [renewalDays, setRenewalDays] = useState("30");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  async function refresh() {
    if (!selectedOrganizationId) {
      setItems([]);
      setAccounts([]);
      setSelectedCertificate(null);
      setHistory([]);
      setOperations(null);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const organizationQuery = `organizationId=${encodeURIComponent(selectedOrganizationId)}`;
      const [certificates, acmeAccounts, tlsOperations] = await Promise.all([
        apiRequest<CertificateList>(`/tls/certificates?${organizationQuery}`),
        apiRequest<{ items: readonly AcmeAccount[] }>(`/tls/acme/accounts?${organizationQuery}`),
        apiRequest<TlsOperations>(`/tls/operations?${organizationQuery}`),
      ]);
      setItems(certificates.items);
      setAccounts(acmeAccounts.items);
      setOperations(tlsOperations);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load TLS settings.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void refresh();
  }, [selectedOrganizationId]);

  async function requestCertificate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedOrganizationId) return;
    setLoading(true);
    setError("");
    setNotice("");
    try {
      await apiRequest("/tls/certificates", apiJson("POST", {
        organizationId: selectedOrganizationId,
        hostnames: [hostname.trim().toLowerCase()],
        challengeType,
        renewalDaysBefore: Number(renewalDays),
      }));
      setHostname("");
      setNotice("Certificate issuance requested. The dashboard will show persisted challenge and worker status.");
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not request certificate.");
      setLoading(false);
    }
  }

  async function registerAccount(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedOrganizationId) return;
    setError("");
    setNotice("");
    try {
      await apiRequest("/tls/acme/accounts", apiJson("POST", {
        organizationId: selectedOrganizationId,
        email: accountEmail.trim(),
      }));
      setAccountEmail("");
      setNotice("ACME account registration queued. Its persisted status will update after the worker contacts the provider.");
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not register ACME account.");
    }
  }

  async function inspect(certificate: Certificate) {
    setError("");
    try {
      const [result, events] = await Promise.all([
        apiRequest<{ certificate: CertificateDetails }>(`/tls/certificates/${certificate.id}`),
        apiRequest<{ items: readonly HistoryEntry[] }>(`/tls/certificates/${certificate.id}/history`),
      ]);
      setSelectedCertificate(result.certificate);
      setHistory(events.items);
      setRenewalDays(String(result.certificate.renewalDaysBefore));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load certificate details.");
    }
  }

  async function renew(id: string) {
    setError("");
    setNotice("");
    try {
      await apiRequest(`/tls/certificates/${id}/renew`, apiJson("POST", {}));
      setNotice("Renewal queued.");
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not queue renewal.");
    }
  }

  async function replace(id: string) {
    setError("");
    setNotice("");
    try {
      await apiRequest(`/tls/certificates/${id}/replace`, apiJson("POST", {}));
      setNotice("Replacement issuance queued. The current active certificate remains in service until runtime acknowledgement.");
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not request certificate replacement.");
    }
  }

  async function updateRenewal(event: FormEvent<HTMLFormElement>, id: string) {
    event.preventDefault();
    setError("");
    setNotice("");
    try {
      const current = items.find((entry) => entry.id === id) ?? selectedCertificate;
      await apiRequest(`/tls/certificates/${id}/renewal`, apiJson("PATCH", {
        renewalDaysBefore: Number(renewalDays),
        ...(current?.updatedAt ? { expectedUpdatedAt: current.updatedAt } : {}),
      }));
      setNotice("Renewal configuration saved.");
      await inspect(items.find((entry) => entry.id === id) ?? selectedCertificate!);
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update renewal settings.");
    }
  }

  async function revoke(id: string) {
    if (!window.confirm("Revoke this certificate with its Certificate Authority? The active proxy certificate will stop being eligible.")) return;
    setError("");
    setNotice("");
    try {
      await apiRequest(`/tls/certificates/${id}/revoke`, apiJson("POST", {}));
      setNotice("The Certificate Authority confirmed revocation.");
      setSelectedCertificate(null);
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not revoke certificate.");
    }
  }

  async function remove(id: string) {
    if (!window.confirm("Delete this certificate and permanently remove its encrypted certificate and private-key materials?")) return;
    setError("");
    try {
      await apiRequest<void>(`/tls/certificates/${id}`, apiJson("DELETE"));
      setNotice("Certificate deleted.");
      setSelectedCertificate(null);
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not delete certificate.");
    }
  }

  return (
    <section>
      <p className="dashboard-eyebrow">PROXY TLS</p>
      <h1>TLS / SSL certificates</h1>
      <p>Manage ACME account state, certificate issuance, renewal and runtime activation.</p>
      {error && <p role="alert" className="dashboard-error">{error}</p>}
      {notice && <p role="status" className="dashboard-success">{notice}</p>}

      {operations && (
        <div className="dashboard-card" aria-label="TLS security diagnostics">
          <h2>Security and operations</h2>
          <p>Encryption: {operations.encryption.configured ? "Configured" : "Not configured"} · {operations.encryption.provider}</p>
          <p>Active key version: {operations.encryption.activeKeyVersion ?? "Unavailable"} · Available versions: {operations.encryption.availableKeyVersions.join(", ") || "None"}</p>
          <p>KMS/HSM: {operations.encryption.kmsOrHsmConfigured ? "Configured" : "Not configured"}</p>
          <p>ACME trust policy: {operations.acme.trustPolicy}</p>
          <p>ACME provider connection: {operations.acme.connectionStatus}</p>
          <p>Renewal worker: {operations.renewalWorker.status}
            {operations.renewalWorker.lastCompletedAt
              ? ` · Last completed ${new Date(operations.renewalWorker.lastCompletedAt).toLocaleString()}`
              : " · No completed cycle recorded"}
          </p>
          {operations.renewalWorker.lastErrorCode && <p role="alert">Worker error: {operations.renewalWorker.lastErrorCode}</p>}
          <h3>Key rotation</h3>
          {operations.keyRotation
            ? <p>{operations.keyRotation.status} · target v{operations.keyRotation.targetKeyVersion} · processed {operations.keyRotation.processedAccounts} accounts, {operations.keyRotation.processedCertificates} certificates, {operations.keyRotation.processedChallenges} challenges
              {operations.keyRotation.lastEntity
                ? ` · last ${operations.keyRotation.lastEntity} from v${operations.keyRotation.lastSourceKeyVersion}`
                : ""}
              {operations.keyRotation.lastErrorCode ? ` · ${operations.keyRotation.lastErrorCode}` : ""}
            </p>
            : <p>No key rotation has been recorded.</p>}
          <h3>Certificate and runtime failures</h3>
          {operations.activationFailures.length === 0
            ? <p>No persisted activation failures.</p>
            : operations.activationFailures.map((failure) => (
              <p key={failure.certificateId} role="alert">
                {failure.hostname} · {failure.status}/{failure.activationStatus}
                {failure.errorCode ? ` · ${failure.errorCode}` : ""}
                {failure.message ? ` · ${failure.message}` : ""}
              </p>
            ))}
        </div>
      )}

      <div className="dashboard-card">
        <h2>ACME accounts</h2>
        <form onSubmit={registerAccount}>
          <label>
            Account email
            <input type="email" value={accountEmail} onChange={(event) => setAccountEmail(event.target.value)} required maxLength={320} />
          </label>
          <button type="submit" disabled={loading || !selectedOrganizationId}>Register ACME account</button>
        </form>
        {accounts.length === 0 && <p>No ACME accounts are registered for this organization.</p>}
        {accounts.map((account) => (
          <article key={account.id}>
            <h3>{account.email}</h3>
            <p>Status: {account.status}</p>
            <p>Encrypted key version: {account.keyVersion}</p>
            <p>Directory: {account.directoryUrl}</p>
            <p>Certificates: {account._count.certificates}</p>
          </article>
        ))}
      </div>

      <form onSubmit={requestCertificate} className="dashboard-card">
        <h2>Request certificate</h2>
        <label>
          Hostname
          <input value={hostname} onChange={(event) => setHostname(event.target.value)} required maxLength={253} />
        </label>
        <label>
          Challenge
          <select value={challengeType} onChange={(event) => setChallengeType(event.target.value as "HTTP_01" | "DNS_01")}>
            <option value="HTTP_01">HTTP-01</option>
            <option value="DNS_01">DNS-01</option>
          </select>
        </label>
        <button type="submit" disabled={loading || !selectedOrganizationId}>Request certificate</button>
      </form>

      <div className="dashboard-card">
        <h2>Certificates</h2>
        {loading && <p role="status">Loading TLS records…</p>}
        {!loading && items.length === 0 && <p>No certificates have been requested.</p>}
        {items.map((certificate) => (
          <article key={certificate.id}>
            <h3>{certificate.primaryHostname}</h3>
            <p>Status: {certificate.status}</p>
            <p>Saved: {certificate.status === "PENDING" || certificate.status === "ISSUING" ? "issuance in progress" : "persisted"}</p>
            <p>Pending: {certificate.activationStatus === "PENDING" || certificate.activationStatus === "SYNCHRONIZING" ? "awaiting runtime acknowledgement" : "no"}</p>
            <p>Active: {certificate.status === "ACTIVE" && certificate.activationStatus === "ACTIVE" ? "acknowledged by TLS runtime" : "no"}</p>
            <p>Failed: {certificate.activationStatus === "FAILED" || certificate.status === "FAILED" ? (certificate.failureCode ?? "failed") : "no"}</p>
            <p>Expired: {certificate.status === "EXPIRED" || (certificate.notAfter !== null && new Date(certificate.notAfter).getTime() <= Date.now()) ? "yes" : "no"}</p>
            <p>Revoked: {certificate.status === "REVOKED" ? "yes" : "no"}</p>
            <p>Encrypted key version: {certificate.keyVersion}</p>
            <p>Challenge: {certificate.challengeType}</p>
            <p>Runtime activation: {certificate.activationStatus}</p>
            <p>Runtime configuration: {certificate.activeConfigurationVersion ?? "Not acknowledged"}</p>
            <p>Renewal scheduled: {certificate.renewAt ? new Date(certificate.renewAt).toLocaleString() : "Not scheduled"}</p>
            <p>Expires: {certificate.notAfter ? new Date(certificate.notAfter).toLocaleString() : "Unknown"}</p>
            {certificate.failureCode && <p role="alert">{certificate.failureCode}: {certificate.failureMessageRedacted}</p>}
            <button type="button" onClick={() => void inspect(certificate)}>Details and history</button>
            <button type="button" onClick={() => void renew(certificate.id)}>Renew now</button>
            <button type="button" onClick={() => void replace(certificate.id)}>Replace</button>
            <button type="button" onClick={() => void revoke(certificate.id)} disabled={certificate.status === "REVOKED"}>Revoke</button>
            <button type="button" onClick={() => void remove(certificate.id)}>Delete</button>
          </article>
        ))}
      </div>

      {selectedCertificate && (
        <div className="dashboard-card">
          <h2>Certificate details: {selectedCertificate.primaryHostname}</h2>
          <p>Serial: {selectedCertificate.serialNumber ?? "Pending"}</p>
          <p>SHA-256 fingerprint: {selectedCertificate.fingerprintSha256 ?? "Pending"}</p>
          <p>Validity: {selectedCertificate.notBefore ?? "Pending"} — {selectedCertificate.notAfter ?? "Pending"}</p>
          <h3>Challenges</h3>
          {selectedCertificate.challenges.length === 0 && <p>No challenge records are available yet.</p>}
          {selectedCertificate.challenges.map((challenge) => (
            <p key={challenge.id}>
              {challenge.hostname} · {challenge.challengeType} · {challenge.status}
              {challenge.errorCode ? ` · ${challenge.errorCode}` : ""}
              {challenge.expiresAt ? ` · expires ${new Date(challenge.expiresAt).toLocaleString()}` : ""}
            </p>
          ))}
          <h3>Renewal</h3>
          {selectedCertificate.renewalJobs.map((job) => (
            <p key={job.id}>
              {job.status} · retries {job.retryCount}
              {job.lastErrorCode ? ` · ${job.lastErrorCode}: ${job.lastErrorRedacted ?? ""}` : ""}
            </p>
          ))}
          <form onSubmit={(event) => void updateRenewal(event, selectedCertificate.id)}>
            <label>
              Renew days before expiry
              <input type="number" min={7} max={60} value={renewalDays} onChange={(event) => setRenewalDays(event.target.value)} required />
            </label>
            <button type="submit">Save renewal settings</button>
          </form>
          <h3>Lifecycle history</h3>
          {history.map((entry) => (
            <p key={entry.id}>
              {new Date(entry.createdAt).toLocaleString()} · {entry.action} · {entry.status}
              {entry.errorCode ? ` · ${entry.errorCode}` : ""}
            </p>
          ))}
        </div>
      )}
    </section>
  );
}
