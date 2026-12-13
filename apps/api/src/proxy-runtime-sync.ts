import { log } from "./logger.js";
import {
  parseProxyCachePurgeAcknowledgementBatch,
  parseProxyCachePurgeBatch,
  parseProxyRuntimeManifest,
  readProxySyncFile,
  writeProxySyncFile,
} from "./proxy-sync-protocol.js";
import type { StartedProxyRuntime } from "./proxy-runtime.js";

const pollIntervalMs = 1_000;

function observedManifestMetadata(value: unknown): {
  readonly generation: number | null;
  readonly hash: string | null;
} {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return { generation: null, hash: null };
  }
  const record = value as Record<string, unknown>;
  const generation =
    Number.isSafeInteger(record.generation) &&
      (record.generation as number) > 0
      ? record.generation as number
      : null;
  const hash =
    typeof record.hash === "string" && /^[a-f0-9]{64}$/.test(record.hash)
      ? record.hash
      : null;
  return { generation, hash };
}

function safeRuntimeErrorCode(error: unknown): string {
  if (error instanceof Error && error.message.includes("TLS certificate")) {
    return error.message.includes("unavailable")
      ? "tls_certificate_unavailable"
      : "tls_certificate_validation_failed";
  }
  if (error instanceof Error && error.message.includes("cache storage")) {
    return "cache_storage_unavailable";
  }
  if (error instanceof Error && error.message.includes("hash")) {
    return "snapshot_integrity_failed";
  }
  if (error instanceof Error && error.message.includes("stale")) {
    return "stale_runtime_generation";
  }
  if (error instanceof Error && error.message.includes("hostname")) {
    return "runtime_route_conflict";
  }
  return "runtime_validation_failed";
}

export function startProxyRuntimeSynchronization(
  runtime: StartedProxyRuntime,
  directory: string,
  logger: {
    readonly info: (message: string, fields: Record<string, string | number | boolean>) => void;
    readonly error: (message: string, fields: Record<string, string | number | boolean>) => void;
  } = {
    info: (message, fields) => log("info", message, fields),
    error: (message, fields) => log("error", message, fields),
  },
): { readonly stop: () => Promise<void> } {
  let stopping = false;
  let inFlight: Promise<void> | null = null;
  let lastObservedGeneration: number | null = null;
  let lastObservedHash: string | null = null;
  let lastErrorCode: string | null = null;
  const processedPurges = new Map<string, {
    readonly id: string;
    readonly entriesRemoved: number;
    readonly bytesRemoved: number;
    readonly errorCode: "cache_storage_unavailable" | "cache_purge_failed" | null;
  }>();

  const acknowledge = async (
    observedGeneration: number | null,
    observedHash: string | null,
    errorCode: string | null,
  ): Promise<void> => {
    const active = runtime.status();
    await writeProxySyncFile(directory, "acknowledgement.json", {
      schemaVersion: 1,
      observedGeneration,
      observedHash,
      activeGeneration: active.generation,
      activeHash: active.hash,
      applications: active.applications,
      tlsCertificates: active.tlsCertificates,
      cacheMetrics: active.cacheMetrics.map((application) => ({
        organizationId: application.organizationId,
        applicationId: application.applicationId,
        settings: application.settings,
        metrics: application.metrics,
      })),
      errorCode,
      updatedAt: new Date().toISOString(),
    });
  };

  const processCachePurges = async (): Promise<void> => {
    let raw: unknown | null;
    try {
      raw = await readProxySyncFile(directory, "cache-purges.json");
    } catch (error) {
      logger.error("Proxy cache purge request file could not be read", {
        errorType: error instanceof Error ? error.name : "UnknownError",
      });
      return;
    }
    if (raw === null) return;

    let batch;
    try {
      batch = parseProxyCachePurgeBatch(raw);
    } catch (error) {
      logger.error("Proxy cache purge request file is invalid", {
        errorType: error instanceof Error ? error.name : "UnknownError",
      });
      return;
    }

    try {
      const previousRaw = await readProxySyncFile(
        directory,
        "cache-purge-acknowledgements.json",
      );
      if (previousRaw !== null) {
        const previous = parseProxyCachePurgeAcknowledgementBatch(previousRaw);
        for (const result of previous.results) {
          processedPurges.set(result.id, result);
        }
      }
    } catch (error) {
      logger.error("Previous proxy cache purge acknowledgements are invalid", {
        errorType: error instanceof Error ? error.name : "UnknownError",
      });
    }

    const activeIds = new Set(batch.requests.map((request) => request.id));
    const results = [];
    for (const request of batch.requests) {
      let result = processedPurges.get(request.id);
      if (!result) {
        try {
          const target = request.scope === "URL"
            ? {
              scope: request.scope,
              hostname: request.hostname,
              requestTarget: request.requestTarget,
            }
            : request.scope === "PREFIX"
              ? {
                scope: request.scope,
                hostname: request.hostname,
                pathPrefix: request.pathPrefix,
              }
              : request.scope === "HOSTNAME"
                ? { scope: request.scope, hostname: request.hostname }
                : { scope: request.scope };
          const purged = await runtime.purgeCache(
            request.organizationId,
            request.applicationId,
            target,
          );
          result = {
            id: request.id,
            entriesRemoved: purged.entriesRemoved,
            bytesRemoved: purged.bytesRemoved,
            errorCode: null,
          };
        } catch (error) {
          result = {
            id: request.id,
            entriesRemoved: 0,
            bytesRemoved: 0,
            errorCode: error instanceof Error &&
                error.message.includes("storage is unavailable")
              ? "cache_storage_unavailable"
              : "cache_purge_failed",
          };
          logger.error("Proxy cache purge failed", {
            requestId: request.id,
            errorType: error instanceof Error ? error.name : "UnknownError",
            errorCode: result.errorCode ?? "unknown",
          });
        }
        processedPurges.set(request.id, result);
      }
      results.push(result);
    }
    for (const requestId of processedPurges.keys()) {
      if (!activeIds.has(requestId)) processedPurges.delete(requestId);
    }
    await writeProxySyncFile(directory, "cache-purge-acknowledgements.json", {
      schemaVersion: 1,
      results,
      updatedAt: new Date().toISOString(),
    });
  };

  const processManifest = async (): Promise<void> => {
    let raw: unknown | null;
    try {
      raw = await readProxySyncFile(directory, "manifest.json");
    } catch (error) {
      logger.error("Proxy synchronization manifest read failed", {
        errorType: error instanceof Error ? error.name : "UnknownError",
      });
      return;
    }
    if (raw === null) {
      await acknowledge(
        lastObservedGeneration,
        lastObservedHash,
        lastErrorCode,
      );
      return;
    }

    const observed = observedManifestMetadata(raw);
    lastObservedGeneration = observed.generation;
    lastObservedHash = observed.hash;
    try {
      const manifest = parseProxyRuntimeManifest(raw);
      await runtime.reload(
        manifest.configuration,
        manifest.generation,
        manifest.hash,
        manifest.applications,
      );
      lastErrorCode = null;
      await acknowledge(manifest.generation, manifest.hash, null);
    } catch (error) {
      const errorCode = safeRuntimeErrorCode(error);
      lastErrorCode = errorCode;
      logger.error("Proxy runtime synchronization rejected a manifest", {
        errorCode,
        errorType: error instanceof Error ? error.name : "UnknownError",
        ...(observed.generation === null ? {} : { generation: observed.generation }),
      });
      await acknowledge(observed.generation, observed.hash, errorCode);
    }
  };

  const tick = (): void => {
    if (stopping || inFlight) return;
    inFlight = processManifest()
      .then(processCachePurges)
      .catch((error: unknown) => {
        logger.error("Proxy runtime synchronization failed", {
          errorType: error instanceof Error ? error.name : "UnknownError",
        });
      })
      .finally(() => {
        inFlight = null;
      });
  };

  tick();
  const timer = setInterval(tick, pollIntervalMs);
  timer.unref();

  return {
    stop: async () => {
      stopping = true;
      if (timer) clearInterval(timer);
      await inFlight;
    },
  };
}
