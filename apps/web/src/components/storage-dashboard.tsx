"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { ApiError, apiBlob, apiJson, apiRequest } from "@/lib/api";

interface StorageBucket {
  readonly id: string;
  readonly name: string;
  readonly visibility: string;
  readonly quotaBytes: string;
  readonly versioningEnabled: boolean;
  readonly cors: unknown;
  readonly lifecycle: unknown;
  readonly createdAt: string;
  readonly updatedAt: string;
}

interface StorageObject {
  readonly id: string;
  readonly bucketId: string;
  readonly key: string;
  readonly generation: number;
  readonly sizeBytes: string;
  readonly sha256: string;
  readonly contentType: string;
  readonly etag: string;
  readonly metadata: Record<string, string>;
  readonly isLatest: boolean;
  readonly createdAt: string;
  readonly updatedAt: string;
}

interface StorageUsage {
  readonly bucketCount: number;
  readonly objectCount: string;
  readonly totalBytes: string;
  readonly buckets: ReadonlyArray<{
    readonly bucketId: string;
    readonly name: string;
    readonly objectCount: number;
    readonly totalBytes: string;
    readonly quotaBytes: string;
  }>;
}

interface MultipartUpload {
  readonly uploadId: string;
  readonly key: string;
  readonly status: string;
  readonly createdAt: string;
}

interface MultipartPart {
  readonly partNumber: number;
  readonly etag: string;
  readonly sizeBytes: number;
}

interface SignedUrlRecord {
  readonly id: string;
  readonly objectKey: string;
  readonly operation: string;
  readonly expiresAt: string;
  readonly revokedAt: string | null;
  readonly createdAt: string;
}

function formatBytes(value: string | number): string {
  const bytes = typeof value === "string" ? Number(BigInt(value)) : value;
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let size = bytes;
  let unit = "B";
  for (const candidate of units) {
    size /= 1024;
    unit = candidate;
    if (size < 1024) break;
  }
  return `${size.toFixed(2)} ${unit}`;
}

function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) return error.message;
  return "The request could not be completed.";
}

export function StorageDashboard() {
  const { selectedOrganizationId, loading: dashboardLoading } = useDashboard();
  const [buckets, setBuckets] = useState<StorageBucket[]>([]);
  const [usage, setUsage] = useState<StorageUsage | null>(null);
  const [selectedBucketId, setSelectedBucketId] = useState("");
  const [objects, setObjects] = useState<StorageObject[]>([]);
  const [versions, setVersions] = useState<StorageObject[]>([]);
  const [versionKey, setVersionKey] = useState("");
  const [multipartUploads, setMultipartUploads] = useState<MultipartUpload[]>([]);
  const [multipartParts, setMultipartParts] = useState<MultipartPart[]>([]);
  const [signedUrls, setSignedUrls] = useState<SignedUrlRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const [newBucketName, setNewBucketName] = useState("");
  const [newBucketVisibility, setNewBucketVisibility] = useState<"PRIVATE" | "PUBLIC_READ">("PRIVATE");
  const [newBucketVersioning, setNewBucketVersioning] = useState(false);
  const [uploadKey, setUploadKey] = useState("");
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [signedKey, setSignedKey] = useState("");
  const [signedOperation, setSignedOperation] = useState<"GET" | "PUT">("GET");
  const [signedTtl, setSignedTtl] = useState(3600);
  const [issuedToken, setIssuedToken] = useState("");
  const [metadataKey, setMetadataKey] = useState("");
  const [metadataContentType, setMetadataContentType] = useState("");
  const [metadataJson, setMetadataJson] = useState("{}");

  const basePath = useMemo(
    () => `/organizations/${selectedOrganizationId}/storage`,
    [selectedOrganizationId],
  );

  const loadBuckets = useCallback(async () => {
    if (!selectedOrganizationId) return;
    const result = await apiRequest<{ buckets: StorageBucket[] }>(
      `${basePath}/buckets`,
    );
    setBuckets(result.buckets);
    setSelectedBucketId((current) =>
      result.buckets.some((bucket) => bucket.id === current)
        ? current
        : (result.buckets[0]?.id ?? ""),
    );
  }, [basePath, selectedOrganizationId]);

  const loadUsage = useCallback(async () => {
    if (!selectedOrganizationId) return;
    const result = await apiRequest<{ usage: StorageUsage }>(`${basePath}/usage`);
    setUsage(result.usage);
  }, [basePath, selectedOrganizationId]);

  const loadObjects = useCallback(async () => {
    if (!selectedOrganizationId || !selectedBucketId) {
      setObjects([]);
      return;
    }
    const result = await apiRequest<{ objects: StorageObject[] }>(
      `${basePath}/buckets/${selectedBucketId}/objects`,
    );
    setObjects(result.objects);
  }, [basePath, selectedBucketId, selectedOrganizationId]);

  const loadMultipart = useCallback(async () => {
    if (!selectedOrganizationId || !selectedBucketId) {
      setMultipartUploads([]);
      return;
    }
    const result = await apiRequest<{ uploads: MultipartUpload[] }>(
      `${basePath}/buckets/${selectedBucketId}/multipart`,
    );
    setMultipartUploads(result.uploads);
  }, [basePath, selectedBucketId, selectedOrganizationId]);

  const loadSignedUrls = useCallback(async () => {
    if (!selectedOrganizationId || !selectedBucketId) {
      setSignedUrls([]);
      return;
    }
    const result = await apiRequest<{ signedUrls: SignedUrlRecord[] }>(
      `${basePath}/buckets/${selectedBucketId}/signed-urls`,
    );
    setSignedUrls(result.signedUrls);
  }, [basePath, selectedBucketId, selectedOrganizationId]);

  const refreshAll = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      await Promise.all([loadBuckets(), loadUsage()]);
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setLoading(false);
    }
  }, [loadBuckets, loadUsage]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    if (!selectedBucketId) return;
    let cancelled = false;
    setLoading(true);
    Promise.all([loadObjects(), loadMultipart(), loadSignedUrls()])
      .catch((caught: unknown) => {
        if (!cancelled) setError(errorMessage(caught));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [loadObjects, loadMultipart, loadSignedUrls, selectedBucketId]);

  async function runAction(action: () => Promise<void>, success: string) {
    setError("");
    setNotice("");
    try {
      await action();
      setNotice(success);
    } catch (caught) {
      setError(errorMessage(caught));
    }
  }

  async function createBucket() {
    await runAction(async () => {
      const result = await apiRequest<{ bucket: StorageBucket }>(
        `${basePath}/buckets`,
        apiJson("POST", {
          name: newBucketName,
          visibility: newBucketVisibility,
          versioningEnabled: newBucketVersioning,
        }),
      );
      setNewBucketName("");
      setSelectedBucketId(result.bucket.id);
      await Promise.all([loadBuckets(), loadUsage()]);
    }, "Bucket created and confirmed by the server.");
  }

  async function deleteBucket(bucket: StorageBucket) {
    await runAction(async () => {
      await apiRequest(`${basePath}/buckets/${bucket.id}`, { method: "DELETE" });
      if (selectedBucketId === bucket.id) setSelectedBucketId("");
      await Promise.all([loadBuckets(), loadUsage()]);
    }, `Bucket ${bucket.name} deleted.`);
  }

  async function uploadObject() {
    if (!uploadFile || !uploadKey.trim()) {
      setError("Choose a file and an object key first.");
      return;
    }
    await runAction(async () => {
      const apiBase =
        process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://127.0.0.1:3001";
      const response = await fetch(
        `${apiBase}/api/v1${basePath}/buckets/${selectedBucketId}/objects/${encodeURIComponent(uploadKey.trim())}`,
        {
          method: "PUT",
          credentials: "include",
          headers: { "content-type": uploadFile.type || "application/octet-stream" },
          body: uploadFile,
        },
      );
      if (!response.ok) {
        throw new ApiError(`Upload failed (${response.status})`, response.status);
      }
      setUploadKey("");
      setUploadFile(null);
      await Promise.all([loadObjects(), loadUsage()]);
    }, "Object uploaded and confirmed by the server.");
  }

  async function downloadObject(object: StorageObject) {
    await runAction(async () => {
      const blob = await apiBlob(
        `${basePath}/buckets/${selectedBucketId}/objects/${encodeURIComponent(object.key)}`,
      );
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = object.key.split("/").pop() ?? object.key;
      anchor.click();
      URL.revokeObjectURL(url);
    }, `Downloaded ${object.key}.`);
  }

  async function deleteObject(object: StorageObject) {
    await runAction(async () => {
      await apiRequest(
        `${basePath}/buckets/${selectedBucketId}/objects/${encodeURIComponent(object.key)}`,
        { method: "DELETE" },
      );
      await Promise.all([loadObjects(), loadUsage()]);
    }, `Object ${object.key} deleted.`);
  }

  async function updateMetadata() {
    let metadata: Record<string, string>;
    try {
      const parsed: unknown = JSON.parse(metadataJson);
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        throw new Error("Metadata must be a JSON object of strings.");
      }
      metadata = {};
      for (const [name, value] of Object.entries(parsed)) {
        if (typeof value !== "string") {
          throw new Error("Metadata values must be strings.");
        }
        metadata[name] = value;
      }
    } catch (caught) {
      setError(errorMessage(caught));
      return;
    }
    await runAction(async () => {
      await apiRequest(
        `${basePath}/buckets/${selectedBucketId}/objects/${encodeURIComponent(metadataKey.trim())}`,
        apiJson("PATCH", {
          ...(metadataContentType.trim()
            ? { contentType: metadataContentType.trim() }
            : {}),
          metadata,
        }),
      );
      await loadObjects();
    }, "Object metadata updated and confirmed by the server.");
  }

  async function loadVersions(key: string) {
    await runAction(async () => {
      const result = await apiRequest<{ versions: StorageObject[] }>(
        `${basePath}/buckets/${selectedBucketId}/object-versions?key=${encodeURIComponent(key)}`,
      );
      setVersionKey(key);
      setVersions(result.versions);
    }, `Loaded versions for ${key}.`);
  }

  async function rollbackTo(object: StorageObject) {
    await runAction(async () => {
      await apiRequest(
        `${basePath}/buckets/${selectedBucketId}/object-rollback`,
        apiJson("POST", { key: object.key, generation: object.generation }),
      );
      await Promise.all([loadObjects(), loadVersions(object.key)]);
    }, `Rolled back ${object.key} to generation ${object.generation}.`);
  }

  async function createSignedUrl() {
    await runAction(async () => {
      const result = await apiRequest<{
        token: string;
        expiresAt: string;
        operation: string;
        key: string;
      }>(
        `${basePath}/buckets/${selectedBucketId}/signed-urls`,
        apiJson("POST", {
          key: signedKey.trim(),
          operation: signedOperation,
          ttlSeconds: signedTtl,
        }),
      );
      setIssuedToken(result.token);
      await loadSignedUrls();
    }, "Signed URL created. The token is shown once — copy it now.");
  }

  async function revokeSignedUrl(record: SignedUrlRecord) {
    await runAction(async () => {
      await apiRequest(
        `${basePath}/buckets/${selectedBucketId}/signed-urls/${record.id}`,
        { method: "DELETE" },
      );
      await loadSignedUrls();
    }, "Signed URL revoked.");
  }

  async function loadParts(uploadId: string) {
    await runAction(async () => {
      const result = await apiRequest<{ parts: MultipartPart[] }>(
        `${basePath}/buckets/${selectedBucketId}/multipart/${uploadId}/parts`,
      );
      setMultipartParts(result.parts);
    }, "Loaded uploaded parts.");
  }

  async function abortUpload(uploadId: string) {
    await runAction(async () => {
      await apiRequest(
        `${basePath}/buckets/${selectedBucketId}/multipart/${uploadId}`,
        { method: "DELETE" },
      );
      setMultipartParts([]);
      await loadMultipart();
    }, "Multipart upload aborted.");
  }

  const selectedBucket = buckets.find((bucket) => bucket.id === selectedBucketId);

  if (dashboardLoading) {
    return <p role="status">Loading storage…</p>;
  }
  if (!selectedOrganizationId) {
    return <p role="status">Select an organization to manage storage.</p>;
  }

  return (
    <section aria-labelledby="storage-heading">
      <h1 id="storage-heading">Object storage</h1>
      <p>
        Buckets and objects are stored on NOVAEDGE-operated infrastructure.
        Status below reflects server-confirmed persisted data only.
      </p>

      {error ? (
        <p role="alert" className="form-error">
          {error}{" "}
          <button type="button" onClick={() => void refreshAll()}>
            Retry
          </button>
        </p>
      ) : null}
      {notice ? (
        <p role="status" className="form-success">
          {notice}
        </p>
      ) : null}

      <section aria-labelledby="storage-usage-heading">
        <h2 id="storage-usage-heading">Usage</h2>
        {loading && !usage ? <p role="status">Loading usage…</p> : null}
        {usage ? (
          <dl>
            <dt>Buckets</dt>
            <dd>{usage.bucketCount}</dd>
            <dt>Objects (all retained generations)</dt>
            <dd>{usage.objectCount}</dd>
            <dt>Total stored</dt>
            <dd>{formatBytes(usage.totalBytes)}</dd>
          </dl>
        ) : null}
        {usage && usage.buckets.length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>Bucket</th>
                <th>Objects</th>
                <th>Stored</th>
                <th>Quota</th>
              </tr>
            </thead>
            <tbody>
              {usage.buckets.map((bucket) => (
                <tr key={bucket.bucketId}>
                  <td>{bucket.name}</td>
                  <td>{bucket.objectCount}</td>
                  <td>{formatBytes(bucket.totalBytes)}</td>
                  <td>{formatBytes(bucket.quotaBytes)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : null}
      </section>

      <section aria-labelledby="storage-buckets-heading">
        <h2 id="storage-buckets-heading">Buckets</h2>
        {loading && buckets.length === 0 ? <p role="status">Loading buckets…</p> : null}
        {!loading && buckets.length === 0 ? (
          <p>No buckets yet. Create your first bucket below.</p>
        ) : null}
        <ul>
          {buckets.map((bucket) => (
            <li key={bucket.id}>
              <button
                type="button"
                onClick={() => setSelectedBucketId(bucket.id)}
                aria-current={bucket.id === selectedBucketId ? "true" : undefined}
              >
                {bucket.name}
              </button>{" "}
              ({bucket.visibility}
              {bucket.versioningEnabled ? ", versioning on" : ""}){" "}
              <button type="button" onClick={() => void deleteBucket(bucket)}>
                Delete
              </button>
            </li>
          ))}
        </ul>

        <form
          onSubmit={(event) => {
            event.preventDefault();
            void createBucket();
          }}
        >
          <label>
            Bucket name{" "}
            <input
              value={newBucketName}
              onChange={(event) => setNewBucketName(event.target.value)}
              required
            />
          </label>{" "}
          <label>
            Visibility{" "}
            <select
              value={newBucketVisibility}
              onChange={(event) =>
                setNewBucketVisibility(event.target.value as "PRIVATE" | "PUBLIC_READ")
              }
            >
              <option value="PRIVATE">Private</option>
              <option value="PUBLIC_READ">Public read</option>
            </select>
          </label>{" "}
          <label>
            <input
              type="checkbox"
              checked={newBucketVersioning}
              onChange={(event) => setNewBucketVersioning(event.target.checked)}
            />{" "}
            Enable versioning
          </label>{" "}
          <button type="submit">Create bucket</button>
        </form>
      </section>

      {selectedBucket ? (
        <>
          <section aria-labelledby="storage-objects-heading">
            <h2 id="storage-objects-heading">
              Objects in {selectedBucket.name}
            </h2>
            {loading && objects.length === 0 ? (
              <p role="status">Loading objects…</p>
            ) : null}
            {!loading && objects.length === 0 ? (
              <p>This bucket is empty.</p>
            ) : null}
            <table>
              <thead>
                <tr>
                  <th>Key</th>
                  <th>Size</th>
                  <th>Type</th>
                  <th>Generation</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {objects.map((object) => (
                  <tr key={object.id}>
                    <td>{object.key}</td>
                    <td>{formatBytes(object.sizeBytes)}</td>
                    <td>{object.contentType}</td>
                    <td>{object.generation}</td>
                    <td>
                      <button type="button" onClick={() => void downloadObject(object)}>
                        Download
                      </button>{" "}
                      <button type="button" onClick={() => void loadVersions(object.key)}>
                        Versions
                      </button>{" "}
                      <button type="button" onClick={() => void deleteObject(object)}>
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>

            {versionKey ? (
              <div>
                <h3>Versions of {versionKey}</h3>
                {versions.length === 0 ? <p>No versions found.</p> : null}
                <ul>
                  {versions.map((version) => (
                    <li key={version.id}>
                      Generation {version.generation} — {formatBytes(version.sizeBytes)}{" "}
                      {version.isLatest ? "(current)" : ""}{" "}
                      {!version.isLatest ? (
                        <button type="button" onClick={() => void rollbackTo(version)}>
                          Roll back
                        </button>
                      ) : null}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}

            <form
              onSubmit={(event) => {
                event.preventDefault();
                void uploadObject();
              }}
            >
              <label>
                Object key{" "}
                <input
                  value={uploadKey}
                  onChange={(event) => setUploadKey(event.target.value)}
                  required
                />
              </label>{" "}
              <label>
                File{" "}
                <input
                  type="file"
                  onChange={(event) => setUploadFile(event.target.files?.[0] ?? null)}
                  required
                />
              </label>{" "}
              <button type="submit">Upload</button>
            </form>
          </section>

          <section aria-labelledby="storage-metadata-heading">
            <h2 id="storage-metadata-heading">Update object metadata</h2>
            <form
              onSubmit={(event) => {
                event.preventDefault();
                void updateMetadata();
              }}
            >
              <label>
                Object key{" "}
                <input
                  value={metadataKey}
                  onChange={(event) => setMetadataKey(event.target.value)}
                  required
                />
              </label>{" "}
              <label>
                Content type{" "}
                <input
                  value={metadataContentType}
                  onChange={(event) => setMetadataContentType(event.target.value)}
                />
              </label>{" "}
              <label>
                Metadata (JSON object){" "}
                <input
                  value={metadataJson}
                  onChange={(event) => setMetadataJson(event.target.value)}
                />
              </label>{" "}
              <button type="submit">Update metadata</button>
            </form>
          </section>

          <section aria-labelledby="storage-multipart-heading">
            <h2 id="storage-multipart-heading">Multipart uploads</h2>
            {multipartUploads.length === 0 ? (
              <p>No in-progress multipart uploads.</p>
            ) : (
              <ul>
                {multipartUploads.map((upload) => (
                  <li key={upload.uploadId}>
                    {upload.key} — {upload.status} (started{" "}
                    {new Date(upload.createdAt).toLocaleString()}){" "}
                    <button type="button" onClick={() => void loadParts(upload.uploadId)}>
                      List parts
                    </button>{" "}
                    <button type="button" onClick={() => void abortUpload(upload.uploadId)}>
                      Abort
                    </button>
                  </li>
                ))}
              </ul>
            )}
            {multipartParts.length > 0 ? (
              <ul>
                {multipartParts.map((part) => (
                  <li key={part.partNumber}>
                    Part {part.partNumber} — {formatBytes(part.sizeBytes)}
                  </li>
                ))}
              </ul>
            ) : null}
          </section>

          <section aria-labelledby="storage-signed-heading">
            <h2 id="storage-signed-heading">Signed URLs</h2>
            <form
              onSubmit={(event) => {
                event.preventDefault();
                void createSignedUrl();
              }}
            >
              <label>
                Object key{" "}
                <input
                  value={signedKey}
                  onChange={(event) => setSignedKey(event.target.value)}
                  required
                />
              </label>{" "}
              <label>
                Operation{" "}
                <select
                  value={signedOperation}
                  onChange={(event) =>
                    setSignedOperation(event.target.value as "GET" | "PUT")
                  }
                >
                  <option value="GET">Download (GET)</option>
                  <option value="PUT">Upload (PUT)</option>
                </select>
              </label>{" "}
              <label>
                TTL (seconds){" "}
                <input
                  type="number"
                  min={1}
                  max={604800}
                  value={signedTtl}
                  onChange={(event) => setSignedTtl(Number(event.target.value))}
                />
              </label>{" "}
              <button type="submit">Create signed URL</button>
            </form>
            {issuedToken ? (
              <p>
                Token (shown once): <code>{issuedToken}</code>
              </p>
            ) : null}
            {signedUrls.length === 0 ? (
              <p>No signed URLs issued for this bucket.</p>
            ) : (
              <ul>
                {signedUrls.map((record) => (
                  <li key={record.id}>
                    {record.objectKey} — {record.operation}, expires{" "}
                    {new Date(record.expiresAt).toLocaleString()}
                    {record.revokedAt ? " (revoked)" : ""}{" "}
                    {!record.revokedAt ? (
                      <button type="button" onClick={() => void revokeSignedUrl(record)}>
                        Revoke
                      </button>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </section>
        </>
      ) : null}
    </section>
  );
}
