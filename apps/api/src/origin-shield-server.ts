import { createHash } from "node:crypto";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import {
  getProxyRouteOrigins,
  normalizeOriginHostname,
  systemOriginAddressResolver,
  validateResolvedOriginAddresses,
  type OriginAddressResolver,
  type ProxyConfiguration,
  type ProxyOriginRouteConfiguration,
  type ProxyRouteConfiguration,
  type ResolvedOriginAddress,
} from "./proxy-config.js";
import { proxyOriginRoutingKey } from "./proxy-routing.js";
import {
  ShieldAuthError,
  emptyBodySha256,
  shieldErrorHeader,
  stripShieldHeaders,
  verifyShieldRequestSignature,
  type ShieldNonceStoreLike,
  type VerifiedShieldRequest,
} from "./shield-auth.js";

export interface ShieldSenderCredential {
  /** Every currently active credential hash for the node (rotation window). */
  readonly tokenHashes: readonly string[];
  /** The sender node's own organization; requests must claim exactly it. */
  readonly organizationId: string;
  /** Node-level credential expiry (EdgeNode.credentialExpiresAt). */
  readonly expiresAt: Date | null;
  /** Node-level credential revocation (EdgeNode.credentialRevokedAt). */
  readonly revokedAt: Date | null;
  readonly nodeStatus: string;
}

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;

export type ShieldCredentialResolver = (
  nodeId: string,
) => Promise<ShieldSenderCredential | null>;

export interface OriginShieldServerOptions {
  readonly shieldNodeId: string;
  readonly shieldRegionId: string;
  readonly shieldHostname?: string;
  readonly shieldPort?: number;
  readonly resolveSenderCredential: ShieldCredentialResolver;
  readonly nonceStore: ShieldNonceStoreLike;
  readonly resolver?: OriginAddressResolver;
  /** Cap on queued fill waiters per tenant scope (default 1000). */
  readonly maxFillWaiters?: number;
  readonly logger?: {
    readonly info: (message: string, fields: Readonly<Record<string, string | number | boolean>>) => void;
    readonly error: (message: string, fields: Readonly<Record<string, string | number | boolean>>) => void;
  };
  /** Bounded response size eligible for single-flight coalescing replay. */
  readonly maxCoalesceBytes?: number;
  readonly tls?: {
    readonly certificatePem: string | Buffer;
    readonly privateKeyPem: string | Buffer;
  };
}

export interface OriginShieldMetricsSnapshot {
  readonly requestsTotal: number;
  readonly authenticatedTotal: number;
  readonly authenticationFailuresTotal: number;
  readonly forbiddenTotal: number;
  readonly originFailuresTotal: number;
  readonly coalescedFollowersTotal: number;
  readonly coalesceOverflowTotal: number;
  readonly concurrencyRejectedTotal: number;
}

interface BufferedShieldResponse {
  readonly statusCode: number;
  readonly headers: http.OutgoingHttpHeaders;
  readonly body: Buffer;
}

interface CoalesceEntry {
  readonly promise: Promise<BufferedShieldResponse | null>;
  resolve: (value: BufferedShieldResponse | null) => void;
  settled: boolean;
}

const varyHeaderNames = ["accept", "accept-encoding", "accept-language", "origin"] as const;
const hopByHopHeaders = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "trailers",
  "transfer-encoding",
  "upgrade",
]);

function pinnedLookup(
  addresses: readonly ResolvedOriginAddress[],
): NonNullable<http.RequestOptions["lookup"]> {
  const address = addresses[0]!;
  return ((_hostname, options, callback) => {
    if (typeof options === "object" && options !== null && options.all) {
      callback(null, [{ address: address.address, family: address.family }]);
      return;
    }
    callback(null, address.address, address.family);
  }) as NonNullable<http.RequestOptions["lookup"]>;
}

function originHostHeader(origin: ProxyOriginRouteConfiguration): string {
  const hostname = isIP(origin.originHostname) === 6
    ? `[${origin.originHostname}]`
    : origin.originHostname;
  return `${hostname}:${origin.originPort}`;
}

function shieldError(
  response: http.ServerResponse,
  statusCode: number,
  code: string,
): void {
  if (response.destroyed || response.writableEnded) return;
  const body = JSON.stringify({ error: code });
  response.writeHead(statusCode, {
    "content-type": "application/json",
    "content-length": String(Buffer.byteLength(body)),
    [shieldErrorHeader]: "true",
    "cache-control": "no-store",
  });
  response.end(body);
}

class FillSemaphore {
  private active = 0;
  private readonly waiters: Array<{
    readonly resolve: (acquired: boolean) => void;
    readonly timer: NodeJS.Timeout;
  }> = [];

  constructor(
    private readonly limit: number,
    private readonly maxWaiters: number = 1000,
  ) {}

  async acquire(timeoutMs: number): Promise<boolean> {
    if (this.active < this.limit) {
      this.active++;
      return true;
    }
    if (this.waiters.length >= this.maxWaiters) return false;
    return new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => {
        const index = this.waiters.findIndex((waiter) => waiter.timer === timer);
        if (index >= 0) this.waiters.splice(index, 1);
        resolve(false);
      }, Math.max(1, timeoutMs));
      this.waiters.push({ resolve, timer });
    });
  }

  release(): void {
    const next = this.waiters.shift();
    if (next) {
      clearTimeout(next.timer);
      next.resolve(true);
      return;
    }
    this.active = Math.max(0, this.active - 1);
  }
}

export function createOriginShieldServer(
  configuration: ProxyConfiguration,
  options: OriginShieldServerOptions,
): {
  readonly server: http.Server | https.Server;
  readonly metrics: () => OriginShieldMetricsSnapshot;
  readonly close: () => Promise<void>;
} {
  const resolver = options.resolver ?? systemOriginAddressResolver;
  const logger = options.logger ?? { info: () => undefined, error: () => undefined };
  const maxCoalesceBytes = options.maxCoalesceBytes ?? 8 * 1024 * 1024;
  const metrics = {
    requestsTotal: 0,
    authenticatedTotal: 0,
    authenticationFailuresTotal: 0,
    forbiddenTotal: 0,
    originFailuresTotal: 0,
    coalescedFollowersTotal: 0,
    coalesceOverflowTotal: 0,
    concurrencyRejectedTotal: 0,
  };
  const semaphores = new Map<string, FillSemaphore>();
  const inFlight = new Map<string, CoalesceEntry>();
  const routesByHostname = new Map<string, ProxyRouteConfiguration>();
  for (const route of configuration.routes) {
    routesByHostname.set(route.hostname, route);
  }

  function semaphoreFor(scopeKey: string, limit: number): FillSemaphore {
    let semaphore = semaphores.get(scopeKey);
    if (!semaphore) {
      semaphore = new FillSemaphore(limit, options.maxFillWaiters ?? 1000);
      semaphores.set(scopeKey, semaphore);
    }
    return semaphore;
  }

  function coalesceKey(
    verified: VerifiedShieldRequest,
    headers: http.IncomingHttpHeaders,
  ): string {
    const hash = createHash("sha256");
    hash.update(verified.method.toUpperCase());
    hash.update("\0");
    hash.update(verified.organizationId);
    hash.update("\0");
    hash.update(verified.applicationId);
    hash.update("\0");
    hash.update(verified.hostname);
    hash.update("\0");
    hash.update(verified.originScope);
    hash.update("\0");
    hash.update(verified.path);
    for (const name of varyHeaderNames) {
      hash.update("\0");
      const value = headers[name];
      hash.update(Array.isArray(value) ? value.join(",") : (value ?? ""));
    }
    return hash.digest("hex");
  }

  async function fetchOrigin(
    route: ProxyRouteConfiguration,
    origin: ProxyOriginRouteConfiguration,
    verified: VerifiedShieldRequest,
    requestHeaders: http.IncomingHttpHeaders,
  ): Promise<http.IncomingMessage> {
    const pinned = await Promise.race([
      validateResolvedOriginAddresses(
        configuration,
        route,
        resolver,
        origin,
      ),
      new Promise<never>((_resolve, reject) => {
        setTimeout(() => reject(new Error("shield_origin_timeout")), origin.requestTimeoutMs);
      }),
    ]);
    const headers: Record<string, string | string[]> = {};
    for (const [name, value] of Object.entries(requestHeaders)) {
      if (value === undefined) continue;
      const lower = name.toLowerCase();
      if (lower === "host" || hopByHopHeaders.has(lower)) continue;
      if (lower.startsWith("x-novaedge-shield-")) continue;
      if (
        lower === "x-forwarded-for" || lower === "x-forwarded-host" ||
        lower === "x-forwarded-proto" || lower === "x-forwarded-port" ||
        lower === "x-forwarded-prefix" || lower === "x-forwarded-ssl" ||
        lower === "via" || lower === "forwarded" || lower === "x-real-ip" ||
        lower === "x-request-id"
      ) {
        continue;
      }
      headers[lower] = value;
    }
    headers.host = originHostHeader(origin);
    headers["x-forwarded-host"] = verified.hostname;
    const requestOptions: http.RequestOptions = {
      hostname: origin.originHostname,
      port: origin.originPort,
      method: verified.method,
      // The edge signs the full origin path (base path already included);
      // prefixing again here would double-apply originBasePath.
      path: verified.path,
      headers,
      agent: false,
      lookup: pinnedLookup(pinned),
      maxHeaderSize: configuration.maxHeaderSizeBytes,
    };
    const originRequest = origin.originProtocol === "https"
      ? https.request({
        ...requestOptions,
        rejectUnauthorized: origin.tlsVerification,
        ...(isIP(origin.originHostname) === 0
          ? { servername: origin.originHostname }
          : {}),
      })
      : http.request(requestOptions);
    const timeoutTimer = setTimeout(() => {
      originRequest.destroy(new Error("shield_origin_timeout"));
    }, origin.requestTimeoutMs);
    return new Promise<http.IncomingMessage>((resolve, reject) => {
      let settled = false;
      originRequest.once("response", (upstream) => {
        settled = true;
        clearTimeout(timeoutTimer);
        // Body-stall deadline: without this a trickling origin pins the
        // semaphore slot, the client socket and any coalescing entry.
        upstream.setTimeout(origin.responseTimeoutMs, () => {
          upstream.destroy(new Error("shield_origin_timeout"));
        });
        resolve(upstream);
      });
      originRequest.once("error", (error) => {
        clearTimeout(timeoutTimer);
        if (!settled) reject(error);
      });
      originRequest.end();
    });
  }

  function writeUpstreamHeaders(
    response: http.ServerResponse,
    upstream: http.IncomingMessage,
    shieldCacheStatus: "MISS" | "BYPASS" = "MISS",
  ): void {
    const headers: http.OutgoingHttpHeaders = {};
    for (const [name, value] of Object.entries(upstream.headers)) {
      const lower = name.toLowerCase();
      if (hopByHopHeaders.has(lower) || lower.startsWith("x-novaedge-shield-")) {
        continue;
      }
      headers[name] = value;
    }
    headers["x-novaedge-shield"] = "pass";
    headers["x-novaedge-shield-cache"] = shieldCacheStatus;
    response.writeHead(upstream.statusCode ?? 502, headers);
  }

  async function serveBuffered(
    response: http.ServerResponse,
    buffered: BufferedShieldResponse,
    isHead: boolean,
  ): Promise<void> {
    if (response.destroyed || response.writableEnded) return;
    response.writeHead(buffered.statusCode, {
      ...buffered.headers,
      "x-novaedge-shield-cache": "COALESCED",
    });
    if (!isHead) response.end(buffered.body);
    else response.end();
  }

  async function handleShieldRequest(
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): Promise<void> {
    metrics.requestsTotal++;
    const method = (request.method ?? "GET").toUpperCase();
    const path = request.url ?? "/";
    if (method !== "GET" && method !== "HEAD") {
      shieldError(response, 405, "shield_method_not_allowed");
      return;
    }
    const contentLengthHeader = request.headers["content-length"];
    const contentLength = contentLengthHeader === undefined
      ? 0
      : Number(contentLengthHeader);
    if (!Number.isSafeInteger(contentLength) || contentLength !== 0) {
      shieldError(response, 400, "shield_body_not_allowed");
      return;
    }
    const sourceNodeId = request.headers["x-novaedge-shield-source-node"];
    // Cheap format gate before any credential-store access: unauthenticated
    // floods must not turn into one database query per request.
    if (typeof sourceNodeId !== "string" || !uuidPattern.test(sourceNodeId)) {
      metrics.authenticationFailuresTotal++;
      shieldError(response, 401, "shield_auth_failed");
      return;
    }
    let credential: ShieldSenderCredential | null;
    try {
      credential = await options.resolveSenderCredential(sourceNodeId);
    } catch {
      credential = null;
    }
    const now = new Date();
    if (
      !credential ||
      credential.tokenHashes.length === 0 ||
      credential.revokedAt !== null ||
      (credential.expiresAt !== null && credential.expiresAt <= now) ||
      credential.nodeStatus === "DECOMMISSIONED" ||
      credential.nodeStatus === "QUARANTINED"
    ) {
      metrics.authenticationFailuresTotal++;
      shieldError(response, 401, "shield_auth_failed");
      return;
    }
    let verified: VerifiedShieldRequest | undefined;
    let lastAuthError: unknown;
    for (const tokenHash of credential.tokenHashes) {
      try {
        verified = await verifyShieldRequestSignature({
          headers: request.headers,
          method,
          path,
          contentLength,
          bodySha256: emptyBodySha256,
          expectedTargetNodeId: options.shieldNodeId,
          senderTokenHash: tokenHash,
          nonceStore: options.nonceStore,
        });
        break;
      } catch (error) {
        lastAuthError = error;
        // Only a signature mismatch may fall through to the next active
        // credential (rotation window); every other failure is terminal.
        // The nonce is claimed inside verify only after the signature
        // matches, so failed attempts never burn nonces.
        if (!(error instanceof ShieldAuthError && error.code === "shield_auth_invalid_signature")) {
          break;
        }
      }
    }
    if (!verified) {
      metrics.authenticationFailuresTotal++;
      logger.error("Origin shield authentication failed", {
        shieldNodeId: options.shieldNodeId,
        sourceNodeId,
        errorCode: lastAuthError instanceof ShieldAuthError ? lastAuthError.code : "unknown_error",
      });
      shieldError(response, 401, "shield_auth_failed");
      return;
    }
    // Sender-node → organization binding: a credential may only ever act
    // for its own node's organization, never for another tenant's routes.
    if (verified.organizationId.toLowerCase() !== credential.organizationId.toLowerCase()) {
      metrics.forbiddenTotal++;
      shieldError(response, 403, "shield_sender_organization_mismatch");
      return;
    }
    metrics.authenticatedTotal++;
    if (verified.regionId.toLowerCase() !== options.shieldRegionId.toLowerCase()) {
      metrics.forbiddenTotal++;
      shieldError(response, 403, "shield_region_mismatch");
      return;
    }
    const route = routesByHostname.get(verified.hostname);
    if (
      !route ||
      route.organizationId !== verified.organizationId ||
      route.applicationId !== verified.applicationId
    ) {
      metrics.forbiddenTotal++;
      shieldError(response, 403, "shield_route_not_found");
      return;
    }
    const policy = route.shield?.policies.find(
      (candidate) => candidate.regionId.toLowerCase() === verified.regionId.toLowerCase(),
    );
    if (!policy || route.shield?.hostname !== verified.hostname) {
      metrics.forbiddenTotal++;
      shieldError(response, 403, "shield_policy_not_found");
      return;
    }
    const origin = getProxyRouteOrigins(route).find(
      (candidate) =>
        candidate.enabled &&
        ((candidate.originId !== undefined &&
          candidate.originId.toLowerCase() === verified.originScope.toLowerCase()) ||
          proxyOriginRoutingKey(candidate) === verified.originScope),
    );
    if (!origin) {
      metrics.forbiddenTotal++;
      shieldError(response, 403, "shield_origin_not_found");
      return;
    }
    const loopbackAlias = (hostname: string): string => {
      const normalized = normalizeOriginHostname(hostname);
      return normalized === "localhost" || normalized === "0.0.0.0"
        ? "127.0.0.1"
        : normalized;
    };
    if (
      options.shieldHostname &&
      loopbackAlias(options.shieldHostname) === loopbackAlias(origin.originHostname) &&
      options.shieldPort === origin.originPort
    ) {
      metrics.forbiddenTotal++;
      shieldError(response, 403, "shield_loop_detected");
      return;
    }

    const scopeKey = `${verified.organizationId}\0${verified.applicationId}`;
    const semaphore = semaphoreFor(scopeKey, policy.fillConcurrency);

    const isHead = method === "HEAD";
    const dedupKey = policy.deduplicateOriginRequests
      ? coalesceKey(verified, request.headers)
      : null;
    let leaderEntry: CoalesceEntry | undefined;
    let semaphoreAcquired = false;
    let semaphoreReleased = false;
    const releaseOnce = (): void => {
      if (semaphoreReleased) return;
      semaphoreReleased = true;
      if (dedupKey && leaderEntry && inFlight.get(dedupKey) === leaderEntry) {
        inFlight.delete(dedupKey);
      }
      if (semaphoreAcquired) semaphore.release();
    };

    // Coalescing is decided BEFORE acquiring a fill slot: followers wait on
    // the leader's buffered response without consuming fill concurrency.
    // A follower whose leader failed/overflowed gets one chance to become
    // the next leader instead of every follower fetching independently.
    if (dedupKey) {
      for (let attempt = 0; attempt < 2 && !leaderEntry; attempt++) {
        const existing = inFlight.get(dedupKey);
        if (!existing) {
          let resolveEntry: (value: BufferedShieldResponse | null) => void = () => undefined;
          const promise = new Promise<BufferedShieldResponse | null>((resolve) => {
            resolveEntry = resolve;
          });
          leaderEntry = { promise, resolve: resolveEntry, settled: false };
          inFlight.set(dedupKey, leaderEntry);
          break;
        }
        metrics.coalescedFollowersTotal++;
        let buffered: BufferedShieldResponse | null;
        try {
          buffered = await Promise.race([
            existing.promise,
            new Promise<null>((resolve) => {
              setTimeout(() => resolve(null), origin.requestTimeoutMs);
            }),
          ]);
        } catch {
          metrics.originFailuresTotal++;
          shieldError(response, 502, "shield_origin_unavailable");
          return;
        }
        if (buffered) {
          await serveBuffered(response, buffered, isHead);
          return;
        }
        // Leader failed, overflowed or timed out: loop once to try to
        // become the next leader rather than fetching uncoalesced.
      }
    }

    const acquired = await semaphore.acquire(origin.requestTimeoutMs);
    if (!acquired) {
      if (leaderEntry && !leaderEntry.settled) {
        leaderEntry.settled = true;
        leaderEntry.resolve(null);
      }
      if (dedupKey && leaderEntry && inFlight.get(dedupKey) === leaderEntry) {
        inFlight.delete(dedupKey);
      }
      metrics.concurrencyRejectedTotal++;
      shieldError(response, 503, "shield_fill_concurrency_exceeded");
      return;
    }
    semaphoreAcquired = true;
    try {
      const upstream = await fetchOrigin(route, origin, verified, request.headers);
      if (leaderEntry) {
        // Tee the origin stream to this client while buffering (bounded)
        // for coalesced followers.
        const chunks: Buffer[] = [];
        let bufferedBytes = 0;
        let overflow = false;
        let bufferedHeaders: http.OutgoingHttpHeaders = {};
        const bufferedStatus = upstream.statusCode ?? 502;
        const collect = (chunk: Buffer): void => {
          if (overflow) return;
          bufferedBytes += chunk.length;
          if (bufferedBytes > maxCoalesceBytes) {
            overflow = true;
            chunks.length = 0;
            metrics.coalesceOverflowTotal++;
            return;
          }
          chunks.push(chunk);
        };
        upstream.on("data", collect);
        upstream.once("end", () => {
          if (leaderEntry && !leaderEntry.settled) {
            leaderEntry.settled = true;
            leaderEntry.resolve(
              overflow
                ? null
                : {
                  statusCode: bufferedStatus,
                  headers: bufferedHeaders,
                  body: Buffer.concat(chunks),
                },
            );
          }
          releaseOnce();
        });
        const capturedHeaders: http.OutgoingHttpHeaders = {};
        for (const [name, value] of Object.entries(upstream.headers)) {
          const lower = name.toLowerCase();
          if (hopByHopHeaders.has(lower) || lower.startsWith("x-novaedge-shield-")) {
            continue;
          }
          capturedHeaders[name] = value;
        }
        capturedHeaders["x-novaedge-shield"] = "pass";
        bufferedHeaders = capturedHeaders;
        writeUpstreamHeaders(response, upstream, "MISS");
        upstream.pipe(response);
        upstream.once("error", () => {
          if (leaderEntry && !leaderEntry.settled) {
            leaderEntry.settled = true;
            leaderEntry.resolve(null);
          }
          metrics.originFailuresTotal++;
          releaseOnce();
          if (!response.destroyed) response.destroy();
        });
        response.once("close", () => {
          // Leader client went away: stop downloading and release any
          // coalesced followers immediately instead of letting them wait
          // for a body nobody will consume.
          upstream.destroy();
          if (leaderEntry && !leaderEntry.settled) {
            leaderEntry.settled = true;
            leaderEntry.resolve(null);
          }
          releaseOnce();
        });
      } else {
        writeUpstreamHeaders(response, upstream, "BYPASS");
        upstream.pipe(response);
        upstream.once("end", releaseOnce);
        upstream.once("error", () => {
          metrics.originFailuresTotal++;
          releaseOnce();
          if (!response.destroyed) response.destroy();
        });
        response.once("close", () => {
          upstream.destroy();
          releaseOnce();
        });
      }
    } catch (error) {
      metrics.originFailuresTotal++;
      logger.error("Origin shield origin fetch failed", {
        shieldNodeId: options.shieldNodeId,
        organizationId: verified.organizationId,
        applicationId: verified.applicationId,
        hostname: verified.hostname,
        originScope: verified.originScope,
        errorType: error instanceof Error ? error.name : "UnknownError",
      });
      if (leaderEntry && !leaderEntry.settled) {
        leaderEntry.settled = true;
        leaderEntry.resolve(null);
      }
      const timedOut = error instanceof Error &&
        error.message === "shield_origin_timeout";
      shieldError(
        response,
        timedOut ? 504 : 502,
        timedOut ? "shield_origin_timeout" : "shield_origin_unavailable",
      );
      releaseOnce();
    }
  }

  const handler = (
    request: http.IncomingMessage,
    response: http.ServerResponse,
  ): void => {
    const path = (request.url ?? "").split("?")[0];
    if (path === "/v1/health" && request.method === "GET") {
      const body = JSON.stringify({ status: "ok" });
      response.writeHead(200, {
        "content-type": "application/json",
        "content-length": String(Buffer.byteLength(body)),
      });
      response.end(body);
      return;
    }
    if (path === "/v1/metrics" && request.method === "GET") {
      const snapshot = {
        requestsTotal: metrics.requestsTotal,
        authenticatedTotal: metrics.authenticatedTotal,
        authenticationFailuresTotal: metrics.authenticationFailuresTotal,
        forbiddenTotal: metrics.forbiddenTotal,
        originFailuresTotal: metrics.originFailuresTotal,
        coalescedFollowersTotal: metrics.coalescedFollowersTotal,
        coalesceOverflowTotal: metrics.coalesceOverflowTotal,
        concurrencyRejectedTotal: metrics.concurrencyRejectedTotal,
      };
      const lines = [
        `# TYPE novaedge_origin_shield_requests_total counter`,
        `novaedge_origin_shield_requests_total ${snapshot.requestsTotal}`,
        `novaedge_origin_shield_authenticated_total ${snapshot.authenticatedTotal}`,
        `novaedge_origin_shield_authentication_failures_total ${snapshot.authenticationFailuresTotal}`,
        `novaedge_origin_shield_forbidden_total ${snapshot.forbiddenTotal}`,
        `novaedge_origin_shield_origin_failures_total ${snapshot.originFailuresTotal}`,
        `novaedge_origin_shield_coalesced_followers_total ${snapshot.coalescedFollowersTotal}`,
        `novaedge_origin_shield_coalesce_overflow_total ${snapshot.coalesceOverflowTotal}`,
        `novaedge_origin_shield_concurrency_rejected_total ${snapshot.concurrencyRejectedTotal}`,
        "",
      ];
      const body = lines.join("\n");
      response.writeHead(200, {
        "content-type": "text/plain; version=0.0.4",
        "content-length": String(Buffer.byteLength(body)),
      });
      response.end(body);
      return;
    }
    void handleShieldRequest(request, response).catch(() => {
      metrics.originFailuresTotal++;
      shieldError(response, 502, "shield_internal_error");
    });
  };

  const server = options.tls
    ? https.createServer(
      {
        cert: options.tls.certificatePem,
        key: options.tls.privateKeyPem,
        maxHeaderSize: 16 * 1024,
      },
      handler,
    )
    : http.createServer({ maxHeaderSize: 16 * 1024 }, handler);
  server.headersTimeout = 10_000;
  // Whole-request bound covering the longest legitimate origin exchange
  // (connect+headers+body); per-origin timers inside fetchOrigin are the
  // primary deadlines, this only caps slow-loris style socket pinning.
  server.requestTimeout = 330_000;
  server.keepAliveTimeout = 5_000;

  return {
    server,
    metrics: () => ({ ...metrics }),
    close: async () => {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeIdleConnections?.();
      });
    },
  };
}

export { stripShieldHeaders };
