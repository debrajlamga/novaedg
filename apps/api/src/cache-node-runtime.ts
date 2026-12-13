import { z } from "zod";
import { parseEdgeCredentialHeader } from "./edge-network.js";
import {
  type ProxyCachePurgeTarget,
  type ProxyCachePurgeResult,
  normalizeCacheRequestTarget,
} from "./proxy-cache-store.js";
import { normalizeProxyHostname } from "./proxy-config.js";

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const maximumResponseBytes = 128 * 1024;
const deliverySchema = z.object({
  id: z.string().uuid(),
  purgeJobId: z.string().uuid(),
  organizationId: z.string().uuid(),
  applicationId: z.string().uuid(),
  regionId: z.string().uuid(),
  scope: z.enum(["URL", "PREFIX", "HOSTNAME", "ZONE", "APPLICATION"]),
  target: z.string().min(1).max(2048),
  hostname: z.string().min(1).max(253).nullable(),
  createdAt: z.string().datetime(),
  expiresAt: z.string().datetime(),
}).strict();
const deliveryResponseSchema = z.object({
  deliveries: z.array(deliverySchema).max(20),
}).strict();

export interface CacheNodeAgentOptions {
  readonly apiBaseUrl: string;
  readonly organizationId: string;
  readonly nodeId: string;
  readonly credential: string;
  readonly purgeCache: (
    organizationId: string,
    applicationId: string,
    target: ProxyCachePurgeTarget,
  ) => Promise<ProxyCachePurgeResult>;
  readonly pollIntervalMs?: number;
  readonly requestTimeoutMs?: number;
  readonly maximumBackoffMs?: number;
  readonly signal: AbortSignal;
  readonly onEvent?: (
    event: "purge_succeeded" | "purge_failed" | "retrying",
  ) => void;
}

class CacheNodeAgentError extends Error {
  constructor(
    message: string,
    readonly fatal: boolean,
  ) {
    super(message);
    this.name = "CacheNodeAgentError";
  }
}

function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.replace(/^\[|\]$/gu, "").toLowerCase();
  return normalized === "localhost" ||
    normalized === "127.0.0.1" ||
    normalized === "::1";
}

function validateOptions(options: CacheNodeAgentOptions): URL {
  if (!uuidPattern.test(options.organizationId) || !uuidPattern.test(options.nodeId)) {
    throw new Error("Cache node identity is invalid");
  }
  const parsedCredential = parseEdgeCredentialHeader(`Bearer ${options.credential}`);
  if (!parsedCredential || parsedCredential.nodeId !== options.nodeId) {
    throw new Error("Cache node credential does not match the configured node identity");
  }
  let baseUrl: URL;
  try {
    baseUrl = new URL(options.apiBaseUrl);
  } catch {
    throw new Error("Cache node control-plane URL is invalid");
  }
  if (
    !["https:", "http:"].includes(baseUrl.protocol) ||
    baseUrl.username ||
    baseUrl.password ||
    baseUrl.search ||
    baseUrl.hash ||
    (baseUrl.protocol !== "https:" && !isLoopbackHostname(baseUrl.hostname))
  ) {
    throw new Error("Cache node control-plane URL must use verified HTTPS");
  }
  const pollIntervalMs = options.pollIntervalMs ?? 1_000;
  const requestTimeoutMs = options.requestTimeoutMs ?? 5_000;
  const maximumBackoffMs = options.maximumBackoffMs ?? 30_000;
  if (
    !Number.isInteger(pollIntervalMs) || pollIntervalMs < 250 || pollIntervalMs > 60_000 ||
    !Number.isInteger(requestTimeoutMs) || requestTimeoutMs < 500 || requestTimeoutMs > 30_000 ||
    !Number.isInteger(maximumBackoffMs) || maximumBackoffMs < 1_000 || maximumBackoffMs > 120_000
  ) {
    throw new Error("Cache node polling limits are invalid");
  }
  return baseUrl;
}

function endpoint(baseUrl: URL, organizationId: string, nodeId: string, suffix: string): URL {
  const prefix = baseUrl.pathname.replace(/\/+$/u, "");
  const url = new URL(baseUrl);
  url.pathname = `${prefix}/api/v1/organizations/${organizationId}/edge/nodes/${nodeId}/cdn-purge-deliveries${suffix}`;
  return url;
}

async function readBoundedJson(response: Response): Promise<unknown> {
  const declaredLength = Number(response.headers.get("content-length"));
  if (Number.isFinite(declaredLength) && declaredLength > maximumResponseBytes) {
    await response.body?.cancel();
    throw new CacheNodeAgentError("Control-plane response exceeds the size limit", true);
  }
  if (!response.body) throw new CacheNodeAgentError("Control-plane response body is missing", true);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maximumResponseBytes) {
        await reader.cancel();
        throw new CacheNodeAgentError("Control-plane response exceeds the size limit", true);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown;
  } catch {
    throw new CacheNodeAgentError("Control-plane response is not valid JSON", true);
  }
}

function targetForDelivery(delivery: z.infer<typeof deliverySchema>): ProxyCachePurgeTarget {
  switch (delivery.scope) {
    case "URL":
      if (!delivery.hostname) throw new Error("Purge hostname is missing");
      return {
        scope: "URL",
        hostname: normalizeProxyHostname(delivery.hostname),
        requestTarget: normalizeCacheRequestTarget(delivery.target),
      };
    case "PREFIX":
      if (!delivery.hostname) throw new Error("Purge hostname is missing");
      return {
        scope: "PREFIX",
        hostname: normalizeProxyHostname(delivery.hostname),
        pathPrefix: normalizeCacheRequestTarget(delivery.target),
      };
    case "HOSTNAME":
      if (!delivery.hostname) throw new Error("Purge hostname is missing");
      if (normalizeProxyHostname(delivery.hostname) !== normalizeProxyHostname(delivery.target)) {
        throw new Error("Purge hostname does not match its target");
      }
      return { scope: "HOSTNAME", hostname: normalizeProxyHostname(delivery.hostname) };
    case "ZONE":
      return { scope: "ZONE", zone: normalizeProxyHostname(delivery.target) };
    case "APPLICATION":
      if (delivery.target !== delivery.applicationId) {
        throw new Error("Application purge target does not match its application identity");
      }
      return { scope: "APPLICATION" };
  }
}

async function requestJson(
  url: URL,
  options: {
    readonly method?: "GET" | "POST";
    readonly credential: string;
    readonly body?: unknown;
    readonly timeoutMs: number;
    readonly signal: AbortSignal;
  },
): Promise<unknown> {
  const response = await fetch(url, {
    method: options.method ?? "GET",
    redirect: "error",
    headers: {
      authorization: `Bearer ${options.credential}`,
      ...(options.body === undefined ? {} : { "content-type": "application/json" }),
    },
    ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
    signal: AbortSignal.any([options.signal, AbortSignal.timeout(options.timeoutMs)]),
  });
  if (!response.ok) {
    await response.body?.cancel();
    const fatal = response.status === 401 ||
      response.status === 403 ||
      (response.status >= 400 && response.status < 500 &&
        ![408, 409, 429].includes(response.status));
    throw new CacheNodeAgentError(
      response.status === 401 || response.status === 403
        ? "Cache node authentication was rejected"
        : `Cache node control-plane request failed with status ${response.status}`,
      fatal,
    );
  }
  return readBoundedJson(response);
}

async function acknowledge(
  options: CacheNodeAgentOptions,
  baseUrl: URL,
  delivery: z.infer<typeof deliverySchema>,
  result: { readonly status: "COMPLETE" | "FAILED"; readonly entriesRemoved: number; readonly bytesRemoved: number; readonly errorCode: string | null },
): Promise<void> {
  const url = endpoint(
    baseUrl,
    options.organizationId,
    options.nodeId,
    `/${delivery.purgeJobId}/ack`,
  );
  await requestJson(url, {
    method: "POST",
    credential: options.credential,
    body: result,
    timeoutMs: options.requestTimeoutMs ?? 5_000,
    signal: options.signal,
  });
}

function delay(milliseconds: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(finish, milliseconds);
    function finish(): void {
      clearTimeout(timer);
      signal.removeEventListener("abort", finish);
      resolve();
    }
    signal.addEventListener("abort", finish, { once: true });
  });
}

export async function runCacheNodeAgent(options: CacheNodeAgentOptions): Promise<void> {
  const baseUrl = validateOptions(options);
  const pollUrl = endpoint(baseUrl, options.organizationId, options.nodeId, "");
  let failures = 0;
  while (!options.signal.aborted) {
    try {
      const payload = await requestJson(pollUrl, {
        credential: options.credential,
        timeoutMs: options.requestTimeoutMs ?? 5_000,
        signal: options.signal,
      });
      const parsed = deliveryResponseSchema.safeParse(payload);
      if (!parsed.success) {
        throw new CacheNodeAgentError("Control-plane delivery response is invalid", true);
      }
      failures = 0;
      for (const delivery of parsed.data.deliveries) {
        if (options.signal.aborted) break;
        const createdAt = Date.parse(delivery.createdAt);
        const expiresAt = Date.parse(delivery.expiresAt);
        if (
          delivery.organizationId !== options.organizationId ||
          Date.parse(delivery.createdAt) > Date.now() ||
          expiresAt <= Date.now() ||
          expiresAt <= createdAt
        ) {
          await acknowledge(options, baseUrl, delivery, {
            status: "FAILED",
            entriesRemoved: 0,
            bytesRemoved: 0,
            errorCode: "purge_delivery_stale",
          });
          options.onEvent?.("purge_failed");
          continue;
        }
        try {
          const result = await options.purgeCache(
            delivery.organizationId,
            delivery.applicationId,
            targetForDelivery(delivery),
          );
          await acknowledge(options, baseUrl, delivery, {
            status: "COMPLETE",
            entriesRemoved: result.entriesRemoved,
            bytesRemoved: result.bytesRemoved,
            errorCode: null,
          });
          options.onEvent?.("purge_succeeded");
        } catch {
          await acknowledge(options, baseUrl, delivery, {
            status: "FAILED",
            entriesRemoved: 0,
            bytesRemoved: 0,
            errorCode: "cache_purge_failed",
          });
          options.onEvent?.("purge_failed");
        }
      }
      await delay(options.pollIntervalMs ?? 1_000, options.signal);
    } catch (error) {
      if (options.signal.aborted) return;
      if (error instanceof CacheNodeAgentError && error.fatal) throw error;
      failures = Math.min(failures + 1, 8);
      options.onEvent?.("retrying");
      const backoff = Math.min(
        options.maximumBackoffMs ?? 30_000,
        (options.pollIntervalMs ?? 1_000) * (2 ** failures),
      );
      await delay(backoff, options.signal);
    }
  }
}

export function startCacheNodeAgent(options: Omit<CacheNodeAgentOptions, "signal">): {
  readonly stop: () => Promise<void>;
  readonly completion: Promise<void>;
} {
  const controller = new AbortController();
  const completion = runCacheNodeAgent({ ...options, signal: controller.signal });
  return {
    stop: async () => {
      controller.abort();
      await completion;
    },
    completion,
  };
}
