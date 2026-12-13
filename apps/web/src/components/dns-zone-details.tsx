"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiBlob, apiJson, apiRequest } from "@/lib/api";

const recordTypes = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA", "PTR"] as const;
type DnsRecordType = (typeof recordTypes)[number];
type DnsZoneStatus = "PENDING" | "ACTIVE" | "PAUSED" | "ERROR";

interface DnsZone {
  readonly id: string;
  readonly organizationId: string;
  readonly projectId: string | null;
  readonly domain: string;
  readonly status: DnsZoneStatus;
  readonly defaultTtl: number;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly _count: { readonly records: number };
  readonly soa: {
    readonly id: string;
    readonly mname: string;
    readonly rname: string;
    readonly serial: string;
    readonly refresh: string;
    readonly retry: string;
    readonly expire: string;
    readonly minimum: string;
    readonly ttl: number;
  } | null;
  readonly nameservers: readonly { readonly id: string; readonly content: string; readonly ttl: number }[];
}

interface DnsRecord {
  readonly id: string;
  readonly zoneId: string;
  readonly name: string;
  readonly type: DnsRecordType;
  readonly content: string;
  readonly ttl: number;
  readonly priority: number | null;
  readonly weight: number | null;
  readonly port: number | null;
  readonly caaFlags: number | null;
  readonly caaTag: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

interface DnsHistoryEntry {
  readonly id: string;
  readonly actorId: string | null;
  readonly operation: string;
  readonly zoneDomain: string;
  readonly previousValue: unknown;
  readonly newValue: unknown;
  readonly createdAt: string;
}

interface DnsImportPreview {
  readonly valid: boolean;
  readonly applied: boolean;
  readonly errors?: readonly string[] | undefined;
  readonly records?: readonly {
    readonly name: string;
    readonly type: DnsRecordType;
    readonly content: string;
  }[] | undefined;
  readonly soa?: { readonly mname: string; readonly rname: string; readonly serial: string } | null | undefined;
}

interface DnsLookupResult {
  readonly domain: string;
  readonly type: string;
  readonly records: unknown;
  readonly responseStatus: "NOERROR" | "NXDOMAIN" | "SERVFAIL" | "TIMEOUT";
  readonly durationMs: number;
  readonly resolverUsed: string | null;
}

interface AuthoritativeStatus {
  readonly authoritative: {
    readonly listening: boolean;
    readonly publicOperational: boolean;
  };
}

interface DnssecStatus {
  readonly zoneId: string;
  readonly domain: string;
  readonly publicOperational: boolean;
  readonly status: "DISABLED" | "ENABLED" | "SIGNING" | "VALID" | "INVALID" | "ERROR";
  readonly signatureStatus: string;
  readonly signedSnapshotActive: boolean;
  readonly activeZoneVersion: number | null;
  readonly activeSerial: string | null;
  readonly signatureCount: number;
  readonly nsecCount: number;
  readonly independentValidationStatus: "NOT_TESTED" | "LOCAL_VALIDATED";
  readonly nsecMode: string;
  readonly signedSerial: string;
  readonly signedSourceHash: string | null;
  readonly expiresAt: string | null;
  readonly lastSignedAt: string | null;
  readonly lastValidationAt: string | null;
  readonly lastError: string | null;
  readonly signingJob: {
    readonly status: "PENDING" | "RUNNING" | "RETRY_SCHEDULED" | "WAITING_ROLLOVER" | "SUCCEEDED" | "FAILED";
    readonly attempts: number;
    readonly availableAt: string;
    readonly lastError: string | null;
    readonly updatedAt: string;
  } | null;
  readonly parentDsRequired: boolean;
  readonly keys: readonly {
    readonly id: string;
    readonly role: "KSK" | "ZSK";
    readonly status: string;
    readonly keyTag: number;
    readonly algorithm: number;
    readonly flags: number;
  }[];
  readonly ds: readonly {
    readonly keyTag: number;
    readonly algorithm: number;
    readonly digestType: number;
    readonly digest: string;
  }[];
}

interface RecordEditorState {
  readonly name: string;
  readonly type: DnsRecordType;
  readonly content: string;
  readonly ttl: string;
  readonly priority: string;
  readonly weight: string;
  readonly port: string;
  readonly caaFlags: string;
  readonly caaTag: string;
}

const blankRecord = (ttl: number): RecordEditorState => ({
  name: "@",
  type: "A",
  content: "",
  ttl: String(ttl),
  priority: "",
  weight: "",
  port: "",
  caaFlags: "0",
  caaTag: "issue",
});

function editorForRecord(record: DnsRecord): RecordEditorState {
  return {
    name: record.name,
    type: record.type,
    content: record.content,
    ttl: String(record.ttl),
    priority: record.priority === null ? "" : String(record.priority),
    weight: record.weight === null ? "" : String(record.weight),
    port: record.port === null ? "" : String(record.port),
    caaFlags: record.caaFlags === null ? "0" : String(record.caaFlags),
    caaTag: record.caaTag ?? "issue",
  };
}

function statusLabel(status: string): string {
  return status.charAt(0) + status.slice(1).toLowerCase();
}

function serializeSnapshot(value: unknown): string {
  return value === null ? "—" : JSON.stringify(value, null, 2);
}

export function DnsZoneDetails({ zoneId }: { readonly zoneId: string }) {
  const router = useRouter();
  const { organizations } = useDashboard();
  const [zone, setZone] = useState<DnsZone | null>(null);
  const [records, setRecords] = useState<readonly DnsRecord[]>([]);
  const [recordCursor, setRecordCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<readonly DnsHistoryEntry[]>([]);
  const [historyCursor, setHistoryCursor] = useState<string | null>(null);
  const [recordTypeFilter, setRecordTypeFilter] = useState("");
  const [searchInput, setSearchInput] = useState("");
  const [recordSearch, setRecordSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [loadingRecords, setLoadingRecords] = useState(false);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingRecord, setEditingRecord] = useState<DnsRecord | null>(null);
  const [editor, setEditor] = useState<RecordEditorState>(blankRecord(3_600));
  const [defaultTtl, setDefaultTtl] = useState("");
  const [zoneFile, setZoneFile] = useState("");
  const [zoneFileName, setZoneFileName] = useState("");
  const [importPreview, setImportPreview] = useState<DnsImportPreview | null>(null);
  const [lookupDomain, setLookupDomain] = useState("");
  const [lookupType, setLookupType] = useState("A");
  const [lookupResult, setLookupResult] = useState<DnsLookupResult | null>(null);
  const [lookupLoading, setLookupLoading] = useState(false);
  const [dnssec, setDnssec] = useState<DnssecStatus | null>(null);
  const [authoritativeListening, setAuthoritativeListening] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);

  const membership = zone
    ? organizations.find((organization) => organization.id === zone.organizationId)
    : undefined;
  const canWriteRecords = ["owner", "admin", "developer"].includes(
    membership?.role ?? "",
  );
  const canManageZone = ["owner", "admin"].includes(membership?.role ?? "");
  const activeDnssecKeyCount =
    dnssec?.keys.filter((key) => key.status === "ACTIVE").length ?? 0;
  const hasActiveZsk = dnssec?.keys.some(
    (key) => key.role === "ZSK" && key.status === "ACTIVE",
  ) ?? false;

  const loadZone = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [zoneResponse, recordResponse, historyResponse, dnssecResponse, authoritativeResponse] = await Promise.all([
        apiRequest<{ zone: DnsZone }>(`/dns/zones/${zoneId}`),
        apiRequest<{
          records: DnsRecord[];
          pagination: { nextCursor: string | null };
        }>(`/dns/zones/${zoneId}/records?limit=50`),
        apiRequest<{
          history: DnsHistoryEntry[];
          pagination: { nextCursor: string | null };
        }>(`/dns/zones/${zoneId}/history?limit=25`),
        apiRequest<{ dnssec: DnssecStatus }>(
          `/dns/zones/${zoneId}/dnssec`,
        ).catch(() => null),
        apiRequest<AuthoritativeStatus>(
          "/authoritative/status",
        ).catch(() => null),
      ]);
      setZone(zoneResponse.zone);
      setLookupDomain((current) => current || zoneResponse.zone.domain);
      setDefaultTtl(String(zoneResponse.zone.defaultTtl));
      setRecords(recordResponse.records);
      setRecordCursor(recordResponse.pagination.nextCursor);
      setHistory(historyResponse.history);
      setHistoryCursor(historyResponse.pagination.nextCursor);
      setDnssec(dnssecResponse?.dnssec ?? null);
      setAuthoritativeListening(authoritativeResponse?.authoritative.listening ?? false);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load DNS zone.");
    } finally {
      setLoading(false);
    }
  }, [zoneId]);

  useEffect(() => {
    void loadZone();
  }, [loadZone]);

  async function loadRecords(
    cursor?: string,
    filters: { readonly search: string; readonly type: string } = {
      search: recordSearch,
      type: recordTypeFilter,
    },
  ) {
    setLoadingRecords(true);
    setError("");
    try {
      const query = new URLSearchParams({ limit: "50" });
      if (cursor) query.set("cursor", cursor);
      if (filters.type) query.set("type", filters.type);
      if (filters.search) query.set("search", filters.search);
      const result = await apiRequest<{
        records: DnsRecord[];
        pagination: { nextCursor: string | null };
      }>(`/dns/zones/${zoneId}/records?${query.toString()}`);
      setRecords((current) => cursor ? [...current, ...result.records] : result.records);
      setRecordCursor(result.pagination.nextCursor);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load DNS records.");
    } finally {
      setLoadingRecords(false);
    }
  }

  async function loadMoreHistory() {
    if (!historyCursor) return;
    setLoadingHistory(true);
    setError("");
    try {
      const result = await apiRequest<{
        history: DnsHistoryEntry[];
        pagination: { nextCursor: string | null };
      }>(`/dns/zones/${zoneId}/history?limit=25&cursor=${encodeURIComponent(historyCursor)}`);
      setHistory((current) => [...current, ...result.history]);
      setHistoryCursor(result.pagination.nextCursor);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load DNS history.");
    } finally {
      setLoadingHistory(false);
    }
  }

  function openCreateEditor() {
    setEditingRecord(null);
    setEditor(blankRecord(zone?.defaultTtl ?? 3_600));
    setEditorOpen(true);
  }

  function openEditEditor(record: DnsRecord) {
    setEditingRecord(record);
    setEditor(editorForRecord(record));
    setEditorOpen(true);
  }

  async function enableDnssec() {
    setSubmitting(true);
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/dns/zones/${zoneId}/dnssec/enable`,
        apiJson("POST"),
      );
      setNotice("DNSSEC enabled locally. A parent DS record is not configured.");
      await loadZone();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not enable DNSSEC.");
    } finally {
      setSubmitting(false);
    }
  }

  async function generateDnssecKeys() {
    setSubmitting(true);
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/dns/zones/${zoneId}/dnssec/keys`,
        apiJson("POST"),
      );
      setNotice("Local KSK and ZSK generated. Private keys were not returned.");
      await loadZone();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not generate DNSSEC keys.");
    } finally {
      setSubmitting(false);
    }
  }

  async function signDnssec() {
    setSubmitting(true);
    setError("");
    setNotice("");
    try {
      const result = await apiRequest<{
        signing: { active: boolean; activation: string };
      }>(
        `/dns/zones/${zoneId}/dnssec/sign`,
        apiJson("POST"),
      );
      setNotice(
        result.signing.active
          ? "Signed snapshot validated and activated locally. Public DNSSEC is not operational."
          : "Signed snapshot created locally but is not loaded by the authoritative server.",
      );
      await loadZone();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not sign the local zone.");
    } finally {
      setSubmitting(false);
    }
  }

  async function validateDnssec() {
    setSubmitting(true);
    setError("");
    setNotice("");
    try {
      const result = await apiRequest<{
        validation: { status: string; validSignatureCount: number; invalidSignatureCount: number };
      }>(`/dns/zones/${zoneId}/dnssec/validate`);
      setNotice(`DNSSEC validation: ${result.validation.status}; ${result.validation.validSignatureCount} valid, ${result.validation.invalidSignatureCount} invalid.`);
      await loadZone();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not validate DNSSEC.");
    } finally {
      setSubmitting(false);
    }
  }

  async function disableDnssec() {
    if (!window.confirm("Disable DNSSEC locally and remove stored signatures/NSEC records?")) return;
    setSubmitting(true);
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/dns/zones/${zoneId}/dnssec/disable`,
        apiJson("POST"),
      );
      setNotice("Local DNSSEC disabled.");
      await loadZone();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not disable DNSSEC.");
    } finally {
      setSubmitting(false);
    }
  }

  async function rolloverDnssec() {
    setSubmitting(true);
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/dns/zones/${zoneId}/dnssec/rollover`,
        apiJson("POST"),
      );
      setNotice("Local ZSK rollover initiated. DNSSEC signing has been queued.");
      await loadZone();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not initiate DNSSEC rollover.");
    } finally {
      setSubmitting(false);
    }
  }

  async function saveRecord(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    setError("");
    setNotice("");
    const payload = {
      name: editor.name,
      type: editor.type,
      content: editor.content,
      ttl: Number(editor.ttl),
      ...(editor.type === "MX" || editor.type === "SRV"
        ? { priority: Number(editor.priority) }
        : {}),
      ...(editor.type === "SRV"
        ? { weight: Number(editor.weight), port: Number(editor.port) }
        : {}),
      ...(editor.type === "CAA"
        ? { caaFlags: Number(editor.caaFlags), caaTag: editor.caaTag }
        : {}),
    };
    try {
      await apiRequest(
        editingRecord
          ? `/dns/records/${editingRecord.id}`
          : `/dns/zones/${zoneId}/records`,
        apiJson(editingRecord ? "PATCH" : "POST", payload),
      );
      setEditorOpen(false);
      setNotice(editingRecord ? "DNS record updated." : "DNS record added.");
      await loadRecords();
      await loadZone();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not save DNS record.");
    } finally {
      setSubmitting(false);
    }
  }

  async function deleteRecord(record: DnsRecord) {
    if (!window.confirm(`Delete ${record.name} ${record.type} record?`)) return;
    setError("");
    setNotice("");
    try {
      await apiRequest<void>(`/dns/records/${record.id}`, apiJson("DELETE"));
      setNotice(`${record.type} record deleted.`);
      await loadRecords();
      await loadZone();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not delete DNS record.");
    }
  }

  async function saveZoneTtl(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/dns/zones/${zoneId}`,
        apiJson("PATCH", { defaultTtl: Number(defaultTtl) }),
      );
      setNotice("Zone default TTL updated. Existing record TTL values were not changed.");
      await loadZone();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update zone settings.");
    } finally {
      setSubmitting(false);
    }
  }

  async function pauseZone() {
    if (!zone || !window.confirm(`Pause control-plane changes for ${zone.domain}?`)) return;
    setError("");
    setNotice("");
    try {
      await apiRequest(`/dns/zones/${zone.id}/pause`, apiJson("POST"));
      setNotice("Zone paused in the control plane; no public authoritative DNS service is configured.");
      await loadZone();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not pause the zone.");
    }
  }

  async function activateZone() {
    if (!zone) return;
    setError("");
    setNotice("");
    try {
      await apiRequest(`/dns/zones/${zone.id}/activate`, apiJson("POST"));
      await loadZone();
    } catch (reason) {
      const message = reason instanceof Error ? reason.message : "Authoritative DNS is not configured.";
      await loadZone();
      setError(message);
    }
  }

  async function deleteZone() {
    if (!zone || !window.confirm(`Delete ${zone.domain} and all DNS records? This cannot be undone.`)) {
      return;
    }
    setSubmitting(true);
    setError("");
    try {
      await apiRequest<void>(`/dns/zones/${zone.id}`, apiJson("DELETE"));
      router.push("/dashboard/dns");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not delete the DNS zone.");
    } finally {
      setSubmitting(false);
    }
  }

  async function previewImport() {
    if (!zoneFile) {
      setError("Choose a BIND zone file before previewing.");
      return;
    }
    setSubmitting(true);
    setError("");
    setNotice("");
    try {
      const result = await apiRequest<{
        valid: boolean;
        applied: boolean;
        errors?: string[];
        records?: DnsImportPreview["records"];
        soa?: DnsImportPreview["soa"];
      }>(`/dns/zones/${zoneId}/import`, apiJson("POST", { zoneFile }));
      setImportPreview(result);
      if (!result.valid) setError("The zone file has validation errors. No records were imported.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not preview the zone file.");
    } finally {
      setSubmitting(false);
    }
  }

  async function applyImport() {
    if (!zoneFile || !importPreview?.valid) return;
    if (!window.confirm("Import these validated records additively? Existing records will not be overwritten; any conflict rejects the full import.")) {
      return;
    }
    setSubmitting(true);
    setError("");
    setNotice("");
    try {
      const result = await apiRequest<{
        importedRecords: number;
      }>(`/dns/zones/${zoneId}/import`, apiJson("POST", { zoneFile, apply: true }));
      setNotice(`Imported ${result.importedRecords} records. The zone remains unpublished.`);
      setImportPreview(null);
      setZoneFile("");
      setZoneFileName("");
      if (fileInput.current) fileInput.current.value = "";
      await loadZone();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The zone-file import could not be applied.");
    } finally {
      setSubmitting(false);
    }
  }

  async function exportZone() {
    if (!zone) return;
    setError("");
    try {
      const blob = await apiBlob(`/dns/zones/${zone.id}/export`);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `${zone.domain}.zone`;
      anchor.click();
      setTimeout(() => URL.revokeObjectURL(url), 1_000);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not export the zone file.");
    }
  }

  async function runLookup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLookupLoading(true);
    setError("");
    setLookupResult(null);
    try {
      const query = new URLSearchParams({
        domain: lookupDomain.trim(),
        type: lookupType,
      });
      const result = await apiRequest<{ lookup: DnsLookupResult }>(
        `/dns/diagnostics/lookup?${query.toString()}`,
      );
      setLookupResult(result.lookup);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "DNS lookup failed.");
    } finally {
      setLookupLoading(false);
    }
  }

  if (loading && !zone) {
    return <div className="dashboard-loading" role="status">Loading DNS zone…</div>;
  }

  if (!zone) {
    return (
      <div className="dashboard-page">
        <div className="dashboard-page__heading">
          <p className="eyebrow">DNS CONTROL PLANE</p>
          <h1>DNS zone</h1>
        </div>
        {error && <p className="form-alert" role="alert">{error}</p>}
        <Link className="button button--outline" href="/dashboard/dns">Back to DNS zones</Link>
      </div>
    );
  }

  return (
    <div className="dashboard-page">
      <div className="dashboard-page__heading">
        <p className="eyebrow">DNS CONTROL PLANE</p>
        <div className="dns-zone-title">
          <div>
            <h1>{zone.domain}</h1>
            <p>
              Stored zone configuration ·{" "}
              {authoritativeListening
                ? "local authoritative DNS is listening"
                : "authoritative DNS is not configured"}
            </p>
          </div>
          <span className={`dashboard-badge dns-status dns-status--${zone.status.toLowerCase()}`}>
            {statusLabel(zone.status)}
          </span>
        </div>
      </div>

      {error && <p className="form-alert" role="alert">{error}</p>}
      {notice && <p className="form-success" role="status">{notice}</p>}

      {dnssec && (
        <section className="dashboard-card" aria-label="DNSSEC status">
          <div className="dashboard-card__heading">
            <div>
              <p className="eyebrow">DNSSEC AUTHORITATIVE STATUS</p>
              <h2>{dnssec.signatureStatus}</h2>
            </div>
            <span className="dashboard-badge">
              {dnssec.publicOperational ? "PUBLIC_VALIDATED" : "PUBLIC_NOT_VERIFIED"}
            </span>
          </div>
          <p>
            Signing state: {dnssec.status} · Signed snapshot:{" "}
            {dnssec.signedSnapshotActive ? "ACTIVE" : "INACTIVE"} · NSEC:{" "}
            {dnssec.nsecMode}
          </p>
          {dnssec.signingJob && (
            <p>
              Signing job: {dnssec.signingJob.status} · Attempts:{" "}
              {dnssec.signingJob.attempts}
              {dnssec.signingJob.lastError
                ? ` · Last error: ${dnssec.signingJob.lastError}`
                : ""}
            </p>
          )}
          <p>
            Active zone version: {dnssec.activeZoneVersion ?? "—"} · SOA serial:{" "}
            {dnssec.activeSerial ?? dnssec.signedSerial} · RRSIGs:{" "}
            {dnssec.signatureCount} · NSEC records: {dnssec.nsecCount}
          </p>
          <p>
            Signature expires:{" "}
            {dnssec.expiresAt
              ? new Date(dnssec.expiresAt).toLocaleString()
              : "—"}{" "}
            · Independent validation: {dnssec.independentValidationStatus}
          </p>
          {dnssec.parentDsRequired && (
            <p className="dashboard-note">
              Parent DS records are not configured. Local signatures do not prove public DNSSEC delegation.
            </p>
          )}
          {dnssec.lastError && (
            <p className="form-alert" role="status">{dnssec.lastError}</p>
          )}
          {dnssec.keys.length > 0 && (
            <div className="dns-history-values">
              {dnssec.keys.map((key) => (
                <pre key={key.id}>
                  {key.role} {key.status} · key tag {key.keyTag} · algorithm {key.algorithm}
                </pre>
              ))}
            </div>
          )}
          {dnssec.ds.length > 0 && (
            <pre>{dnssec.ds.map((ds) => `DS ${ds.keyTag} ${ds.algorithm} ${ds.digestType} ${ds.digest}`).join("\n")}</pre>
          )}
          {canManageZone && (
            <div className="button-row">
              {dnssec.status === "DISABLED" && (
                <button className="button button--small button--outline" type="button" onClick={() => void enableDnssec()} disabled={submitting}>
                  Enable locally
                </button>
              )}
              {dnssec.status !== "DISABLED" && dnssec.keys.length === 0 && (
                <button className="button button--small button--outline" type="button" onClick={() => void generateDnssecKeys()} disabled={submitting}>
                  Generate KSK/ZSK
                </button>
              )}
              {dnssec.status !== "DISABLED" && activeDnssecKeyCount >= 2 && (
                <>
                  <button className="button button--small button--outline" type="button" onClick={() => void signDnssec()} disabled={submitting}>
                    Sign local zone
                  </button>
                  <button className="button button--small button--outline" type="button" onClick={() => void validateDnssec()} disabled={submitting}>
                    Validate signatures
                  </button>
                  {hasActiveZsk && (
                    <button className="button button--small button--outline" type="button" onClick={() => void rolloverDnssec()} disabled={submitting}>
                      Rollover ZSK
                    </button>
                  )}
                </>
              )}
              {dnssec.status !== "DISABLED" && (
                <button className="button button--small button--quiet dns-danger-action" type="button" onClick={() => void disableDnssec()} disabled={submitting}>
                  Disable DNSSEC
                </button>
              )}
            </div>
          )}
        </section>
      )}

      <section className="dashboard-card">
        <div className="dashboard-card__heading">
          <div>
            <p className="eyebrow">ZONE RECORDS</p>
            <h2>
              {zone._count.records} {zone._count.records === 1 ? "record" : "records"}
            </h2>
          </div>
          <div className="dns-toolbar">
            <button
              className="button button--small button--outline"
              type="button"
              onClick={() => void exportZone()}
              disabled={!zone.soa}
            >
              Export BIND file
            </button>
            {canWriteRecords && (
              <button className="button button--small button--primary" type="button" onClick={openCreateEditor}>
                Add record
              </button>
            )}
          </div>
        </div>

        <form
          className="dns-filter-form"
          onSubmit={(event) => {
            event.preventDefault();
            const nextSearch = searchInput.trim();
            setRecordSearch(nextSearch);
            void loadRecords(undefined, { search: nextSearch, type: recordTypeFilter });
          }}
        >
          <label>
            <span>Search records</span>
            <input
              value={searchInput}
              maxLength={253}
              onChange={(event) => setSearchInput(event.target.value)}
            />
          </label>
          <label>
            <span>Record type</span>
            <select
              value={recordTypeFilter}
              onChange={(event) => setRecordTypeFilter(event.target.value)}
            >
              <option value="">All types</option>
              {recordTypes.map((type) => <option key={type} value={type}>{type}</option>)}
            </select>
          </label>
          <button className="button button--small button--outline" type="submit">
            Apply filters
          </button>
        </form>

        {loadingRecords && records.length === 0 && <p role="status">Loading records…</p>}
        {!loadingRecords && records.length === 0 && (
          <div className="dashboard-empty">
            <h3>No matching DNS records</h3>
            <p>Add records or change the search and type filters.</p>
          </div>
        )}
        {records.length > 0 && (
          <div className="dashboard-table-wrap">
            <table className="dashboard-table dns-table">
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col">Type</th>
                  <th scope="col">Content</th>
                  <th scope="col">TTL</th>
                  <th scope="col">Priority</th>
                  {canWriteRecords && <th scope="col">Actions</th>}
                </tr>
              </thead>
              <tbody>
                {records.map((record) => (
                  <tr key={record.id}>
                    <td><code>{record.name}</code></td>
                    <td><span className="dns-type-chip">{record.type}</span></td>
                    <td className="dns-record-content">{record.content}</td>
                    <td>{record.ttl}</td>
                    <td>{record.priority ?? "—"}</td>
                    {canWriteRecords && (
                      <td>
                        <div className="dns-row-actions">
                          <button
                            className="button button--small button--quiet"
                            type="button"
                            onClick={() => openEditEditor(record)}
                            aria-label={`Edit ${record.name} ${record.type} record`}
                          >
                            Edit
                          </button>
                          <button
                            className="button button--small button--quiet dns-danger-action"
                            type="button"
                            onClick={() => void deleteRecord(record)}
                            aria-label={`Delete ${record.name} ${record.type} record`}
                          >
                            Delete
                          </button>
                        </div>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {recordCursor && (
          <button
            className="button button--small button--outline dns-load-more"
            type="button"
            onClick={() => void loadRecords(recordCursor)}
            disabled={loadingRecords}
          >
            {loadingRecords ? "Loading…" : "Load more records"}
          </button>
        )}

        {editorOpen && canWriteRecords && (
          <form className="dns-record-editor" onSubmit={saveRecord}>
            <div className="dashboard-card__heading">
              <h3>{editingRecord ? "Edit DNS record" : "Add DNS record"}</h3>
              <button
                className="button button--small button--quiet"
                type="button"
                onClick={() => setEditorOpen(false)}
              >
                Cancel
              </button>
            </div>
            <div className="dns-editor-grid">
              <label>
                Record type
                <select
                  required
                  value={editor.type}
                  onChange={(event) => setEditor((current) => ({
                    ...current,
                    type: event.target.value as DnsRecordType,
                  }))}
                >
                  {recordTypes.map((type) => <option key={type} value={type}>{type}</option>)}
                </select>
              </label>
              <label>
                Name (relative to zone)
                <input
                  required
                  maxLength={253}
                  value={editor.name}
                  onChange={(event) => setEditor((current) => ({ ...current, name: event.target.value }))}
                />
              </label>
              <label className="dns-editor-content">
                Content
                <textarea
                  required
                  rows={editor.type === "TXT" ? 3 : 2}
                  maxLength={4096}
                  value={editor.content}
                  onChange={(event) => setEditor((current) => ({ ...current, content: event.target.value }))}
                />
              </label>
              <label>
                TTL (seconds)
                <input
                  required
                  type="number"
                  min={0}
                  max={2147483647}
                  value={editor.ttl}
                  onChange={(event) => setEditor((current) => ({ ...current, ttl: event.target.value }))}
                />
              </label>
              {(editor.type === "MX" || editor.type === "SRV") && (
                <label>
                  Priority
                  <input
                    required
                    type="number"
                    min={0}
                    max={65535}
                    value={editor.priority}
                    onChange={(event) => setEditor((current) => ({ ...current, priority: event.target.value }))}
                  />
                </label>
              )}
              {editor.type === "SRV" && (
                <>
                  <label>
                    Weight
                    <input
                      required
                      type="number"
                      min={0}
                      max={65535}
                      value={editor.weight}
                      onChange={(event) => setEditor((current) => ({ ...current, weight: event.target.value }))}
                    />
                  </label>
                  <label>
                    Port
                    <input
                      required
                      type="number"
                      min={0}
                      max={65535}
                      value={editor.port}
                      onChange={(event) => setEditor((current) => ({ ...current, port: event.target.value }))}
                    />
                  </label>
                </>
              )}
              {editor.type === "CAA" && (
                <>
                  <label>
                    Flags
                    <input
                      required
                      type="number"
                      min={0}
                      max={255}
                      value={editor.caaFlags}
                      onChange={(event) => setEditor((current) => ({ ...current, caaFlags: event.target.value }))}
                    />
                  </label>
                  <label>
                    CAA tag
                    <select
                      value={editor.caaTag}
                      onChange={(event) => setEditor((current) => ({ ...current, caaTag: event.target.value }))}
                    >
                      <option value="issue">issue</option>
                      <option value="issuewild">issuewild</option>
                      <option value="iodef">iodef</option>
                    </select>
                  </label>
                </>
              )}
            </div>
            <p className="dashboard-note">
              CNAME records cannot share an owner name with other record types. CNAME is not permitted at the zone apex.
            </p>
            <div className="dns-toolbar">
              <button className="button button--primary" disabled={submitting}>
                {submitting ? "Saving…" : "Save record"}
              </button>
              <button className="button button--outline" type="button" onClick={() => setEditorOpen(false)}>
                Cancel
              </button>
            </div>
          </form>
        )}
      </section>

      <div className="dns-two-column">
        <section className="dashboard-card">
          <p className="eyebrow">ZONE SETTINGS</p>
          <h2>Configuration</h2>
          <dl className="dashboard-details">
            <div><dt>Status</dt><dd>{statusLabel(zone.status)}</dd></div>
            <div><dt>Project</dt><dd>{zone.projectId ?? "Not linked"}</dd></div>
            <div><dt>Authoritative nameservers</dt><dd>{zone.nameservers.length === 0 ? "Not assigned" : zone.nameservers.map((entry) => entry.content).join(", ")}</dd></div>
            <div><dt>Created</dt><dd>{new Date(zone.createdAt).toLocaleString()}</dd></div>
            <div><dt>Last updated</dt><dd>{new Date(zone.updatedAt).toLocaleString()}</dd></div>
          </dl>
          {!zone.soa && (
            <p className="dashboard-note">
              No SOA record is configured. Import a complete BIND zone file to retain SOA data and enable standard zone-file export.
            </p>
          )}
          {zone.soa && (
            <dl className="dashboard-details">
              <div><dt>SOA primary server</dt><dd>{zone.soa.mname}</dd></div>
              <div><dt>SOA mailbox</dt><dd>{zone.soa.rname}</dd></div>
              <div><dt>SOA serial</dt><dd>{zone.soa.serial}</dd></div>
            </dl>
          )}
          {canManageZone && (
            <>
              <form className="dashboard-form dns-ttl-form" onSubmit={saveZoneTtl}>
                <label htmlFor="dns-default-ttl">Default TTL (seconds)</label>
                <input
                  id="dns-default-ttl"
                  required
                  type="number"
                  min={0}
                  max={2147483647}
                  value={defaultTtl}
                  onChange={(event) => setDefaultTtl(event.target.value)}
                />
                <button className="button button--small button--outline" disabled={submitting}>
                  Save setting
                </button>
              </form>
              <div className="dns-toolbar dns-zone-operations">
                {zone.status !== "ACTIVE" && (
                  <button className="button button--small button--outline" type="button" onClick={() => void activateZone()}>
                    Request activation
                  </button>
                )}
                {zone.status !== "PAUSED" && (
                  <button className="button button--small button--quiet" type="button" onClick={() => void pauseZone()}>
                    Pause
                  </button>
                )}
                <button className="button button--small button--quiet dns-danger-action" type="button" onClick={() => void deleteZone()} disabled={submitting}>
                  Delete zone
                </button>
              </div>
              <p className="account-form__hint">
                {authoritativeListening
                  ? "This local authoritative server can activate and serve the zone."
                  : "Activation requires an authoritative DNS provider and will not change this zone today."}
              </p>
            </>
          )}
        </section>

        <section className="dashboard-card">
          <p className="eyebrow">BIND ZONE FILE</p>
          <h2>Import records</h2>
          <p className="dashboard-note">
            Import is additive. Preview validates the complete file first; conflicting or invalid batches are not partially applied.
          </p>
          {canWriteRecords ? (
            <div className="dashboard-form dns-import-form">
              <label htmlFor="dns-zone-file">Choose a zone file</label>
              <input
                ref={fileInput}
                id="dns-zone-file"
                type="file"
                accept=".zone,.txt,text/plain"
                onChange={async (event) => {
                  const file = event.target.files?.[0];
                  setImportPreview(null);
                  setZoneFileName(file?.name ?? "");
                  if (!file) {
                    setZoneFile("");
                    return;
                  }
                  if (file.size > 1_048_576) {
                    setZoneFile("");
                    setZoneFileName("");
                    if (fileInput.current) fileInput.current.value = "";
                    setError("Zone files may not exceed 1 MiB.");
                    return;
                  }
                  setError("");
                  try {
                    setZoneFile(await file.text());
                  } catch {
                    setZoneFile("");
                    setZoneFileName("");
                    setError("Could not read the selected zone file.");
                  }
                }}
              />
              {zoneFileName && <p className="account-form__hint">Selected: {zoneFileName}</p>}
              <button className="button button--small button--outline" type="button" onClick={() => void previewImport()} disabled={submitting || !zoneFile}>
                {submitting ? "Validating…" : "Preview import"}
              </button>
              {importPreview && (
                <div className={importPreview.valid ? "form-success" : "form-alert"} role={importPreview.valid ? "status" : "alert"}>
                  {importPreview.valid
                    ? `${importPreview.records?.length ?? 0} records validated. No changes have been applied yet.`
                    : `Import rejected: ${importPreview.errors?.join("; ") ?? "validation failed"}`}
                </div>
              )}
              {importPreview?.valid && importPreview.soa && (
                <p className="account-form__hint">
                  SOA: {importPreview.soa.mname} · serial {importPreview.soa.serial}
                </p>
              )}
              {importPreview?.valid && (importPreview.records?.length ?? 0) > 0 && (
                <>
                  <div className="dashboard-table-wrap dns-import-preview">
                    <table className="dashboard-table">
                      <thead>
                        <tr>
                          <th scope="col">Name</th>
                          <th scope="col">Type</th>
                          <th scope="col">Content</th>
                        </tr>
                      </thead>
                      <tbody>
                        {importPreview.records?.slice(0, 20).map((record, index) => (
                          <tr key={`${record.name}-${record.type}-${index}`}>
                            <td><code>{record.name}</code></td>
                            <td>{record.type}</td>
                            <td className="dns-record-content">{record.content}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  {(importPreview.records?.length ?? 0) > 20 && (
                    <p className="account-form__hint">
                      Showing the first 20 of {importPreview.records?.length} validated records.
                    </p>
                  )}
                </>
              )}
              {importPreview?.valid && (
                <button className="button button--primary" type="button" onClick={() => void applyImport()} disabled={submitting}>
                  Apply validated import
                </button>
              )}
            </div>
          ) : (
            <p className="account-form__hint">Your organization role is read-only for DNS configuration changes.</p>
          )}
        </section>
      </div>

      <section className="dashboard-card">
        <p className="eyebrow">RECURSIVE DNS DIAGNOSTICS</p>
        <h2>Look up DNS records</h2>
        <p className="dashboard-note">
          Queries use the server-configured recursive resolvers. Results diagnose public DNS; they do not prove this NOVAEDGE zone is authoritative.
        </p>
        <form className="dns-filter-form dns-lookup-form" onSubmit={runLookup}>
          <label>
            <span>Domain</span>
            <input
              required
              maxLength={253}
              value={lookupDomain}
              onChange={(event) => setLookupDomain(event.target.value)}
            />
          </label>
          <label>
            <span>Query type</span>
            <select value={lookupType} onChange={(event) => setLookupType(event.target.value)}>
              {["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "CAA"].map((type) => (
                <option key={type} value={type}>{type}</option>
              ))}
            </select>
          </label>
          <button className="button button--small button--outline" type="submit" disabled={lookupLoading}>
            {lookupLoading ? "Querying…" : "Run lookup"}
          </button>
        </form>
        {lookupResult && (
          <div className="dns-lookup-result" role="status">
            <dl className="dashboard-details">
              <div><dt>Query</dt><dd>{lookupResult.type} {lookupResult.domain}</dd></div>
              <div><dt>Response</dt><dd>{lookupResult.responseStatus}</dd></div>
              <div><dt>Duration</dt><dd>{lookupResult.durationMs} ms</dd></div>
              <div><dt>Resolver</dt><dd>{lookupResult.resolverUsed ?? "Unavailable"}</dd></div>
            </dl>
            <pre>{JSON.stringify(lookupResult.records, null, 2) ?? "[]"}</pre>
          </div>
        )}
      </section>

      <section className="dashboard-card">
        <div className="dashboard-card__heading">
          <div>
            <p className="eyebrow">AUDIT TRAIL</p>
            <h2>Zone history</h2>
          </div>
        </div>
        {history.length === 0 ? (
          <div className="dashboard-empty"><p>No DNS changes recorded yet.</p></div>
        ) : (
          <div className="dashboard-table-wrap">
            <table className="dashboard-table dns-history-table">
              <thead>
                <tr>
                  <th scope="col">Operation</th>
                  <th scope="col">Actor</th>
                  <th scope="col">Changed</th>
                  <th scope="col">Time</th>
                </tr>
              </thead>
              <tbody>
                {history.map((entry) => (
                  <tr key={entry.id}>
                    <td><code>{entry.operation}</code></td>
                    <td><code>{entry.actorId ?? "System"}</code></td>
                    <td>
                      <details>
                        <summary>View values</summary>
                        <div className="dns-history-values">
                          <div>
                            <strong>Before</strong>
                            <pre>{serializeSnapshot(entry.previousValue)}</pre>
                          </div>
                          <div>
                            <strong>After</strong>
                            <pre>{serializeSnapshot(entry.newValue)}</pre>
                          </div>
                        </div>
                      </details>
                    </td>
                    <td>{new Date(entry.createdAt).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {historyCursor && (
          <button className="button button--small button--outline dns-load-more" type="button" onClick={() => void loadMoreHistory()} disabled={loadingHistory}>
            {loadingHistory ? "Loading…" : "Load more history"}
          </button>
        )}
      </section>
    </div>
  );
}
