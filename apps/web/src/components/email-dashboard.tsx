"use client";

import { useCallback, useEffect, useState } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";

type MessageStatus =
  | "QUEUED"
  | "PROCESSING"
  | "ACCEPTED_BY_REMOTE_MX"
  | "DELIVERED_UNKNOWN"
  | "DEFERRED"
  | "BOUNCED"
  | "FAILED";

interface EmailMessage {
  readonly id: string;
  readonly messageId: string;
  readonly from: string;
  readonly recipient: string;
  readonly subject: string;
  readonly templateId: string | null;
  readonly status: MessageStatus;
  readonly lastErrorCode: string | null;
  readonly remoteAcceptedAt: string | null;
  readonly createdAt: string;
}

interface EmailDomain {
  readonly id: string;
  readonly domain: string;
  readonly verifiedAt: string | null;
  readonly spfStatus: string;
  readonly dmarcStatus: string;
  readonly dkim: readonly {
    readonly selector: string;
    readonly createdAt: string;
    readonly active: boolean;
    readonly record: { readonly type: "TXT"; readonly name: string; readonly value: string };
  }[];
}

interface EmailOverview {
  readonly messageCounts: Partial<Record<MessageStatus, number>>;
  readonly queuedJobs: number;
  readonly deadLetterJobs: number;
}

interface EmailAttempt {
  readonly attemptNumber: number;
  readonly status: string;
  readonly mxHost: string | null;
  readonly smtpCode: number | null;
  readonly errorCode: string | null;
  readonly durationMs: number;
  readonly createdAt: string;
  readonly completedAt: string | null;
}

interface MessageDetail {
  readonly message: EmailMessage & { readonly attempts: readonly EmailAttempt[] };
}

interface DomainCreateResult {
  readonly domain: { readonly id: string; readonly domain: string };
  readonly verificationRecord: { readonly type: string; readonly name: string; readonly value: string };
  readonly dkimRecord: { readonly type: string; readonly name: string; readonly value: string };
  readonly spfGuidance: { readonly mechanisms: readonly string[]; readonly note: string } | null;
  readonly dmarcGuidance: { readonly type: string; readonly name: string; readonly value: string };
}

interface DomainDiagnostics {
  readonly domain: string;
  readonly ownershipVerified: boolean;
  readonly dns: {
    readonly spf: string;
    readonly spfEvaluation: string;
    readonly dkim: string;
    readonly dmarc: string;
    readonly spfRecords: number;
    readonly dmarcPolicy: string | null;
  };
  readonly alignment: { readonly dkim: boolean; readonly spf: string };
  readonly claims: { readonly publicDns: string; readonly deliverability: string };
}

function canManageEmail(role: string | undefined): boolean {
  return ["owner", "admin"].includes(role?.toLowerCase() ?? "");
}

function formatDate(value: string | null): string {
  return value ? new Date(value).toLocaleString() : "—";
}

export function EmailDashboard() {
  const { selectedOrganizationId, organizations } = useDashboard();
  const role = organizations.find((organization) =>
    organization.id === selectedOrganizationId
  )?.role;
  const [overview, setOverview] = useState<EmailOverview | null>(null);
  const [messages, setMessages] = useState<readonly EmailMessage[]>([]);
  const [domains, setDomains] = useState<readonly EmailDomain[]>([]);
  const [selectedMessage, setSelectedMessage] = useState<MessageDetail | null>(null);
  const [diagnostics, setDiagnostics] = useState<DomainDiagnostics | null>(null);
  const [createdDomain, setCreatedDomain] = useState<DomainCreateResult | null>(null);
  const [domainInput, setDomainInput] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");

  const load = useCallback(async () => {
    if (!selectedOrganizationId) {
      setOverview(null);
      setMessages([]);
      setDomains([]);
      setSelectedMessage(null);
      setDiagnostics(null);
      return;
    }
    try {
      const base = `/organizations/${selectedOrganizationId}/email`;
      const [nextOverview, nextMessages, nextDomains] = await Promise.all([
        apiRequest<EmailOverview>(`${base}/overview`),
        apiRequest<{ messages: EmailMessage[] }>(`${base}/messages?take=50`),
        apiRequest<{ domains: EmailDomain[] }>(`${base}/domains`),
      ]);
      setOverview(nextOverview);
      setMessages(nextMessages.messages);
      setDomains(nextDomains.domains);
      setError("");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load persisted email data.");
    }
  }, [selectedOrganizationId]);

  useEffect(() => {
    void load();
    const interval = window.setInterval(() => void load(), 15_000);
    return () => window.clearInterval(interval);
  }, [load]);

  async function createDomain(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedOrganizationId) return;
    setBusy("domain-create");
    setError("");
    try {
      const result = await apiRequest<DomainCreateResult>(
        `/organizations/${selectedOrganizationId}/email/domains`,
        apiJson("POST", { domain: domainInput }),
      );
      setCreatedDomain(result);
      setDomainInput("");
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not add this sender domain.");
    } finally {
      setBusy("");
    }
  }

  async function verifyDomain(domainId: string) {
    if (!selectedOrganizationId) return;
    setBusy(domainId);
    setError("");
    try {
      await apiRequest(
        `/organizations/${selectedOrganizationId}/email/domains/${domainId}/verify`,
        apiJson("POST", {}),
      );
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not verify this sender domain.");
    } finally {
      setBusy("");
    }
  }

  async function inspectDomain(domainId: string) {
    if (!selectedOrganizationId) return;
    setBusy(domainId);
    setError("");
    try {
      const result = await apiRequest<DomainDiagnostics>(
        `/organizations/${selectedOrganizationId}/email/domains/${domainId}/diagnostics`,
        apiJson("GET"),
      );
      setDiagnostics(result);
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not inspect sender-domain DNS.");
    } finally {
      setBusy("");
    }
  }

  async function openMessage(messageId: string) {
    if (!selectedOrganizationId) return;
    setError("");
    try {
      setSelectedMessage(await apiRequest<MessageDetail>(
        `/organizations/${selectedOrganizationId}/email/messages/${messageId}`,
      ));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load message details.");
    }
  }

  async function retryMessage(messageId: string) {
    if (!selectedOrganizationId) return;
    setBusy(messageId);
    setError("");
    try {
      await apiRequest(
        `/organizations/${selectedOrganizationId}/email/messages/${messageId}/retry`,
        apiJson("POST", {}),
      );
      setSelectedMessage(null);
      await load();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not retry this message.");
    } finally {
      setBusy("");
    }
  }

  if (!selectedOrganizationId) {
    return <section className="dashboard-card"><h1>Email</h1><p>Select an organization to view its persisted email queue.</p></section>;
  }

  const statuses: readonly MessageStatus[] = [
    "QUEUED",
    "PROCESSING",
    "ACCEPTED_BY_REMOTE_MX",
    "DELIVERED_UNKNOWN",
    "DEFERRED",
    "BOUNCED",
    "FAILED",
  ];

  return (
    <div className="dashboard-page">
      <header className="dashboard-page__header">
        <div>
          <p className="eyebrow">Email infrastructure</p>
          <h1>Email delivery</h1>
          <p>Persisted queue state and sender-domain DNS observations. Remote MX acceptance does not confirm inbox delivery.</p>
        </div>
        <button className="button button--outline" type="button" onClick={() => void load()}>Refresh</button>
      </header>
      {error && <p className="form-alert" role="alert">{error}</p>}

      <section className="dashboard-card" aria-label="Email delivery overview">
        <div className="dashboard-card__heading"><h2>Queue overview</h2></div>
        <div className="analytics-metric-grid">
          {statuses.map((status) => (
            <article className="analytics-metric" key={status}>
              <span>{status.replaceAll("_", " ").toLowerCase()}</span>
              <strong>{overview?.messageCounts[status] ?? "—"}</strong>
            </article>
          ))}
          <article className="analytics-metric"><span>queued jobs</span><strong>{overview?.queuedJobs ?? "—"}</strong></article>
          <article className="analytics-metric"><span>dead-letter jobs</span><strong>{overview?.deadLetterJobs ?? "—"}</strong></article>
        </div>
      </section>

      <section className="dashboard-card" aria-label="Sender domains">
        <div className="dashboard-card__heading"><h2>Sender domains</h2></div>
        {canManageEmail(role) && (
          <form className="form-grid" onSubmit={(event) => void createDomain(event)}>
            <label>
              Domain name
              <input value={domainInput} onChange={(event) => setDomainInput(event.target.value)} maxLength={253} required />
            </label>
            <button className="button button--primary" type="submit" disabled={busy === "domain-create"}>
              {busy === "domain-create" ? "Adding…" : "Add sender domain"}
            </button>
          </form>
        )}
        {createdDomain && (
          <div className="form-alert" role="status">
            <strong>Publish these DNS records, then verify ownership.</strong>
            <pre>{`${createdDomain.verificationRecord.name} TXT ${createdDomain.verificationRecord.value}\n${createdDomain.dkimRecord.name} TXT ${createdDomain.dkimRecord.value}\n${createdDomain.dmarcGuidance.name} TXT ${createdDomain.dmarcGuidance.value}`}</pre>
            {createdDomain.spfGuidance && <p>{createdDomain.spfGuidance.note}</p>}
          </div>
        )}
        {domains.length === 0 ? <p>No sender domains have been persisted for this organization.</p> : (
          <div className="dashboard-table-wrap">
            <table className="dashboard-table">
              <thead><tr><th>Domain</th><th>Ownership</th><th>SPF</th><th>DKIM selector</th><th>DMARC</th><th>Actions</th></tr></thead>
              <tbody>
                {domains.map((domain) => (
                  <tr key={domain.id}>
                    <td>{domain.domain}</td>
                    <td>{domain.verifiedAt ? `Verified ${formatDate(domain.verifiedAt)}` : "Pending"}</td>
                    <td>{domain.spfStatus}</td>
                    <td>{domain.dkim[0] ? `${domain.dkim[0].selector} (${domain.dkim[0].active ? "active" : "pending DNS"})` : "Missing"}</td>
                    <td>{domain.dmarcStatus}</td>
                    <td>
                      {canManageEmail(role) && !domain.verifiedAt && (
                        <button className="button button--small button--outline" type="button" disabled={busy === domain.id} onClick={() => void verifyDomain(domain.id)}>Verify</button>
                      )}
                      {" "}
                      <button className="button button--small button--outline" type="button" disabled={busy === domain.id} onClick={() => void inspectDomain(domain.id)}>DNS check</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {diagnostics && (
          <div role="status">
            <h3>DNS observations for {diagnostics.domain}</h3>
            <p>SPF: {diagnostics.dns.spf}; SPF evaluation: {diagnostics.dns.spfEvaluation}; DKIM: {diagnostics.dns.dkim}; DMARC: {diagnostics.dns.dmarc}; DMARC policy: {diagnostics.dns.dmarcPolicy ?? "not found"}.</p>
            <p>DKIM alignment: {diagnostics.alignment.dkim ? "configured and aligned" : "not confirmed"}; SPF alignment: {diagnostics.alignment.spf}. Public DNS is {diagnostics.claims.publicDns}; deliverability is {diagnostics.claims.deliverability}.</p>
          </div>
        )}
      </section>

      <section className="dashboard-card" aria-label="Persisted email messages">
        <div className="dashboard-card__heading"><h2>Messages</h2></div>
        {messages.length === 0 ? <p>No persisted messages are available.</p> : (
          <div className="dashboard-table-wrap">
            <table className="dashboard-table">
              <thead><tr><th>Message</th><th>Recipient</th><th>Subject</th><th>Status</th><th>Created</th></tr></thead>
              <tbody>
                {messages.map((message) => (
                  <tr key={message.id}>
                    <td><button className="button button--text" type="button" onClick={() => void openMessage(message.id)}>{message.messageId}</button></td>
                    <td>{message.recipient}</td>
                    <td>{message.subject}</td>
                    <td>{message.status}</td>
                    <td>{formatDate(message.createdAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selectedMessage && (
        <section className="dashboard-card" aria-label="Message delivery attempts">
          <div className="dashboard-card__heading">
            <h2>Message detail</h2>
            <button className="button button--small button--outline" type="button" onClick={() => setSelectedMessage(null)}>Close</button>
          </div>
          <p>{selectedMessage.message.from} → {selectedMessage.message.recipient}</p>
          <p><strong>{selectedMessage.message.status}</strong>{selectedMessage.message.lastErrorCode ? ` · ${selectedMessage.message.lastErrorCode}` : ""}</p>
          <p>Remote MX accepted at: {formatDate(selectedMessage.message.remoteAcceptedAt)}. Inbox delivery is not confirmed.</p>
          {canManageEmail(role) && selectedMessage.message.status === "FAILED" && (
            <button className="button button--outline" type="button" disabled={busy === selectedMessage.message.id} onClick={() => void retryMessage(selectedMessage.message.id)}>Retry failed message</button>
          )}
          <div className="dashboard-table-wrap">
            <table className="dashboard-table">
              <thead><tr><th>Attempt</th><th>Result</th><th>MX host</th><th>SMTP code</th><th>Error</th><th>Duration</th><th>Started</th></tr></thead>
              <tbody>
                {selectedMessage.message.attempts.map((attempt) => (
                  <tr key={`${attempt.attemptNumber}-${attempt.createdAt}`}>
                    <td>{attempt.attemptNumber}</td>
                    <td>{attempt.status}</td>
                    <td>{attempt.mxHost ?? "—"}</td>
                    <td>{attempt.smtpCode ?? "—"}</td>
                    <td>{attempt.errorCode ?? "—"}</td>
                    <td>{attempt.durationMs} ms</td>
                    <td>{formatDate(attempt.createdAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
