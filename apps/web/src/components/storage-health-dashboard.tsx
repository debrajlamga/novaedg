"use client";

import { useCallback, useEffect, useState } from "react";
import { apiJson, apiRequest } from "@/lib/api";

interface HealthSnapshot {
  readonly id: string;
  readonly available: boolean;
  readonly initialized: boolean;
  readonly usedBytes: string;
  readonly maximumBytes: string;
  readonly utilizationPercent: string | null;
  readonly objectCount: string;
  readonly corruptObjectCount: string;
  readonly dbObjectCount: string;
  readonly missingObjectCount: string;
  readonly metadataMismatchCount: string;
  readonly interruptedMultipartCount: string;
  readonly staleMultipartCount: string;
  readonly versionInconsistentCount: string;
  readonly replicationStatus: string;
  readonly readLatencyMs: string | null;
  readonly writeLatencyMs: string | null;
  readonly failures: Record<string, string>;
  readonly collectedAt: string;
}

interface ScanSummary {
  readonly id: string;
  readonly status: string;
  readonly scannedCount: number;
  readonly verifiedCount: number;
  readonly corruptCount: number;
  readonly missingCount: number;
  readonly metadataMismatchCount: number;
  readonly errorCount: number;
  readonly supersededScannedCount: number;
  readonly supersededVerifiedCount: number;
  readonly tombstonedCount: number;
  readonly startedAt: string;
  readonly completedAt: string | null;
}

interface Finding {
  readonly id: string;
  readonly scanId: string;
  readonly organizationId: string;
  readonly bucketId: string;
  readonly objectId: string;
  readonly kind: string;
  readonly detail: string | null;
  readonly createdAt: string;
}

interface HealthSummary {
  readonly lagMinutes: number | null;
  readonly snapshot: HealthSnapshot | null;
  readonly activeScan: ScanSummary | null;
  readonly lastCompletedScan: ScanSummary | null;
}

function formatDate(value: string | null): string {
  return value ? new Date(value).toLocaleString() : "—";
}

export function StorageHealthDashboard() {
  const [summary, setSummary] = useState<HealthSummary | null>(null);
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [summaryData, scanData, findingData] = await Promise.all([
        apiRequest<HealthSummary>("/platform/storage-health/summary"),
        apiRequest<{ scans: ScanSummary[] }>("/platform/storage-health/scans?limit=10"),
        apiRequest<{ findings: Finding[] }>("/platform/storage-health/findings?limit=50"),
      ]);
      setSummary(summaryData);
      setScans(scanData.scans);
      setFindings(findingData.findings);
    } catch {
      setError("Unable to load storage health. Staff administrator access is required.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const collect = async () => {
    await apiRequest("/platform/storage-health/collect", apiJson("POST", {}));
    await load();
  };

  const scan = async () => {
    await apiRequest("/platform/storage-health/scans", apiJson("POST", { batchSize: 100, maxBatches: 10 }));
    await load();
  };

  const resume = async (scanId: string) => {
    await apiRequest(`/platform/storage-health/scans/${scanId}/resume`, apiJson("POST", { maxBatches: 10 }));
    await load();
  };

  const snapshot = summary?.snapshot ?? null;
  const failures = snapshot?.failures ?? {};

  return (
    <section>
      <h2>Storage health</h2>
      <p>
        Native object store availability, capacity, integrity, and
        recovery status from server-confirmed measurements. Integrity
        scans are read-only and never repair automatically.
      </p>
      {error && <p className="form-alert" role="alert">{error}</p>}
      <div>
        <button type="button" onClick={() => void collect()} disabled={loading}>
          Collect health now
        </button>{" "}
        <button type="button" onClick={() => void scan()} disabled={loading}>
          Run integrity scan
        </button>{" "}
        <button type="button" onClick={() => void load()} disabled={loading}>
          Refresh
        </button>
      </div>
      {snapshot ? (
        <dl>
          <div><dt>Available</dt><dd>{snapshot.available ? "Yes" : "No"}</dd></div>
          <div><dt>Initialized</dt><dd>{snapshot.initialized ? "Yes" : "No"}</dd></div>
          <div><dt>Utilization</dt><dd>{snapshot.utilizationPercent ? `${snapshot.utilizationPercent}%` : "Unavailable"}</dd></div>
          <div><dt>Used bytes</dt><dd>{snapshot.usedBytes}</dd></div>
          <div><dt>Maximum bytes</dt><dd>{snapshot.maximumBytes}</dd></div>
          <div><dt>Native objects</dt><dd>{snapshot.objectCount}</dd></div>
          <div><dt>Database objects</dt><dd>{snapshot.dbObjectCount}</dd></div>
          <div><dt>Corrupt objects</dt><dd>{snapshot.corruptObjectCount}</dd></div>
          <div><dt>Missing objects</dt><dd>{snapshot.missingObjectCount}</dd></div>
          <div><dt>Metadata mismatches</dt><dd>{snapshot.metadataMismatchCount}</dd></div>
          <div><dt>Interrupted multipart</dt><dd>{snapshot.interruptedMultipartCount}</dd></div>
          <div><dt>Stale multipart (&gt;24h)</dt><dd>{snapshot.staleMultipartCount}</dd></div>
          <div><dt>Version inconsistencies</dt><dd>{snapshot.versionInconsistentCount}</dd></div>
          <div><dt>Replication</dt><dd>{snapshot.replicationStatus}</dd></div>
          <div><dt>Read probe</dt><dd>{snapshot.readLatencyMs ? `${snapshot.readLatencyMs} ms` : "Unavailable"}</dd></div>
          <div><dt>Filesystem probe</dt><dd>{snapshot.writeLatencyMs ? `${snapshot.writeLatencyMs} ms` : "Unavailable"}</dd></div>
          <div><dt>Collected</dt><dd>{formatDate(snapshot.collectedAt)}</dd></div>
          <div><dt>Health lag</dt><dd>{summary?.lagMinutes === null || summary?.lagMinutes === undefined ? "No snapshot yet" : `${summary.lagMinutes} min`}</dd></div>
        </dl>
      ) : (
        <p>No storage health snapshot recorded yet. Run a collection to populate.</p>
      )}
      {Object.keys(failures).length > 0 && (
        <>
          <h3>Collection failures</h3>
          <table>
            <thead><tr><th>Check</th><th>Reason</th></tr></thead>
            <tbody>
              {Object.entries(failures).map(([name, reason]) => (
                <tr key={name}><td>{name}</td><td>{reason}</td></tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      <h3>Integrity scans</h3>
      {scans.length === 0 ? (
        <p>No integrity scans recorded.</p>
      ) : (
        <table>
          <thead>
            <tr><th>Status</th><th>Scanned</th><th>Verified</th><th>Superseded</th><th>Tombstoned</th><th>Corrupt</th><th>Missing</th><th>Mismatch</th><th>Errors</th><th>Started</th><th>Completed</th><th /></tr>
          </thead>
          <tbody>
            {scans.map((scanRow) => (
              <tr key={scanRow.id}>
                <td>{scanRow.status}</td>
                <td>{scanRow.scannedCount}</td>
                <td>{scanRow.verifiedCount}</td>
                <td>{scanRow.supersededVerifiedCount}/{scanRow.supersededScannedCount}</td>
                <td>{scanRow.tombstonedCount}</td>
                <td>{scanRow.corruptCount}</td>
                <td>{scanRow.missingCount}</td>
                <td>{scanRow.metadataMismatchCount}</td>
                <td>{scanRow.errorCount}</td>
                <td>{formatDate(scanRow.startedAt)}</td>
                <td>{formatDate(scanRow.completedAt)}</td>
                <td>
                  {scanRow.status === "RUNNING" && (
                    <button type="button" onClick={() => void resume(scanRow.id)}>Resume</button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h3>Integrity findings</h3>
      {findings.length === 0 ? (
        <p>No integrity findings recorded.</p>
      ) : (
        <table>
          <thead>
            <tr><th>Kind</th><th>Organization</th><th>Bucket</th><th>Object</th><th>Detail</th><th>Found</th></tr>
          </thead>
          <tbody>
            {findings.map((finding) => (
              <tr key={finding.id}>
                <td>{finding.kind}</td>
                <td>{finding.organizationId}</td>
                <td>{finding.bucketId}</td>
                <td>{finding.objectId}</td>
                <td>{finding.detail ?? "—"}</td>
                <td>{formatDate(finding.createdAt)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
