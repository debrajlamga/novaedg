import { randomUUID } from "node:crypto";
import { isIP } from "node:net";
import http, {
  type IncomingHttpHeaders,
  type IncomingMessage,
  type OutgoingHttpHeaders,
  type Server,
  type ServerResponse,
} from "node:http";
import https from "node:https";
import { Transform } from "node:stream";
import type { AddressInfo, Socket } from "node:net";
import {
  normalizeProxyHostname,
  parseProxyConfiguration,
  parseProxyRuntimeConfiguration,
  ProxyConfigurationError,
  systemOriginAddressResolver,
  validateResolvedOriginAddresses,
  getProxyRouteOrigins,
  getProxyRouteRoutingSettings,
  type ProxyOriginRouteConfiguration,
  type OriginAddressResolver,
  type ProxyConfiguration,
  type ProxyRouteConfiguration,
  type ResolvedOriginAddress,
} from "./proxy-config.js";
import { log } from "./logger.js";
import { configurationHash } from "./canonical-json.js";
import type {
  ProxyRuntimeApplication,
  ProxyRuntimeApplicationSnapshot,
} from "./proxy-sync-protocol.js";
import {
  createOriginSelectionState,
  proxyOriginRoutingKey,
  selectOriginCandidates,
  type RuntimeOriginHealth,
} from "./proxy-routing.js";

export type { ProxyRuntimeApplication } from "./proxy-sync-protocol.js";

const supportedMethods = new Set([
  "GET",
  "HEAD",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "OPTIONS",
]);

const requestHopByHopHeaders = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "expect",
]);

const responseHopByHopHeaders = new Set(requestHopByHopHeaders);

const untrustedForwardingHeaders = new Set([
  "forwarded",
  "via",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-forwarded-port",
  "x-forwarded-prefix",
  "x-forwarded-ssl",
  "x-real-ip",
  "x-request-id",
]);

export type ProxyLogFields = Readonly<Record<
  string,
  string | number | boolean
>>;

export interface ProxyRuntimeLogger {
  readonly info: (message: string, fields: ProxyLogFields) => void;
  readonly error: (message: string, fields: ProxyLogFields) => void;
}

export interface ProxyRuntimeOptions {
  readonly resolver?: OriginAddressResolver;
  readonly logger?: ProxyRuntimeLogger;
  readonly testOnlyHttpsCa?: Buffer;
  readonly testOnlyCreateConnection?: () => Socket;
}

export interface StartedProxyRuntime {
  readonly server: Server;
  readonly address: AddressInfo;
  readonly close: () => Promise<void>;
  readonly reload: (
    configuration: ProxyConfiguration,
    generation: number,
    hash: string,
    applications: readonly ProxyRuntimeApplicationSnapshot[],
  ) => Promise<void>;
  readonly status: () => ProxyRuntimeStatus;
}

export interface ProxyRuntimeStatus {
  readonly generation: number;
  readonly hash: string | null;
  readonly routeCount: number;
  readonly applications: readonly ProxyRuntimeApplication[];
}

const reloadableProxyServers = new WeakMap<
  Server,
  {
    readonly reload: (
      configuration: ProxyConfiguration,
      generation: number,
      hash: string,
      applications: readonly ProxyRuntimeApplicationSnapshot[],
    ) => Promise<void>;
    readonly status: () => ProxyRuntimeStatus;
    readonly configuration: () => ProxyConfiguration;
  }
>();

class ProxyTimeoutError extends Error {
  constructor(readonly phase: "request" | "connect" | "resolution") {
    super("Upstream timed out");
    this.name = "ProxyTimeoutError";
  }
}

class RequestBodyLimitError extends Error {
  constructor() {
    super("Request body exceeds configured limit");
    this.name = "RequestBodyLimitError";
  }
}

class RequestBodyLimiter extends Transform {
  private receivedBytes = 0;

  constructor(private readonly maximumBytes: number) {
    super();
  }

  override _transform(
    chunk: Buffer,
    _encoding: BufferEncoding,
    callback: (error?: Error | null, data?: Buffer) => void,
  ): void {
    this.receivedBytes += chunk.length;
    if (this.receivedBytes > this.maximumBytes) {
      callback(new RequestBodyLimitError());
      return;
    }
    callback(null, chunk);
  }
}

function defaultLogger(): ProxyRuntimeLogger {
  return {
    info: (message, fields) => log("info", message, { ...fields }),
    error: (message, fields) => log("error", message, { ...fields }),
  };
}

function connectionTokens(
  headers: IncomingHttpHeaders,
): ReadonlySet<string> {
  const values = headers.connection;
  const parts = Array.isArray(values) ? values : values ? [values] : [];
  return new Set(
    parts.flatMap((value) => value.split(","))
      .map((token) => token.trim().toLowerCase())
      .filter((token) => /^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(token)),
  );
}

export function filterProxyHeaders(
  headers: IncomingHttpHeaders,
  additionalBlocked: ReadonlySet<string> = new Set(),
  direction: "request" | "response" = "request",
): OutgoingHttpHeaders {
  const blocked = new Set([
    ...(direction === "request"
      ? requestHopByHopHeaders
      : responseHopByHopHeaders),
    ...additionalBlocked,
  ]);
  const result: OutgoingHttpHeaders = {};
  for (const [name, value] of Object.entries(headers)) {
    if (
      value === undefined ||
      blocked.has(name.toLowerCase()) ||
      untrustedForwardingHeaders.has(name.toLowerCase())
    ) {
      continue;
    }
    result[name] = value;
  }
  return result;
}

function validRequestTarget(requestTarget: string | undefined): string | null {
  if (
    !requestTarget ||
    !requestTarget.startsWith("/") ||
    requestTarget.startsWith("//") ||
    requestTarget.includes("\\") ||
    requestTarget.includes("#") ||
    /[\u0000-\u001f\u007f]/.test(requestTarget)
  ) {
    return null;
  }
  return requestTarget;
}

function routeHostname(
  request: IncomingMessage,
): { readonly hostname: string } | { readonly error: "missing" | "malformed" } {
  const hostHeaders: string[] = [];
  for (let index = 0; index < request.rawHeaders.length; index += 2) {
    if (request.rawHeaders[index]?.toLowerCase() === "host") {
      const value = request.rawHeaders[index + 1];
      if (value !== undefined) hostHeaders.push(value);
    }
  }
  if (hostHeaders.length !== 1) {
    return { error: hostHeaders.length === 0 ? "missing" : "malformed" };
  }

  const hostHeader = hostHeaders[0];
  if (
    !hostHeader ||
    hostHeader.trim() !== hostHeader ||
    /[\s/@\\?#\u0000-\u001f\u007f]/.test(hostHeader)
  ) {
    return { error: "malformed" };
  }
  const authority = /^([^:]+)(?::([0-9]{1,5}))?$/.exec(hostHeader);
  const rawHostname = authority?.[1];
  const rawPort = authority?.[2];
  if (
    !rawHostname ||
    (rawPort !== undefined &&
      (Number(rawPort) < 1 || Number(rawPort) > 65_535))
  ) {
    return { error: "malformed" };
  }
  try {
    return { hostname: normalizeProxyHostname(rawHostname) };
  } catch {
    return { error: "malformed" };
  }
}

function makeOriginHostHeader(origin: ProxyOriginRouteConfiguration): string {
  const hostname = isIP(origin.originHostname) === 6
    ? `[${origin.originHostname}]`
    : origin.originHostname;
  return `${hostname}:${origin.originPort}`;
}

function pinnedLookup(
  addresses: readonly ResolvedOriginAddress[],
): NonNullable<http.RequestOptions["lookup"]> {
  const address = addresses[0];
  if (!address) {
    throw new ProxyConfigurationError("No validated origin address is available");
  }
  return ((_hostname, options, callback) => {
    if (typeof options === "object" && options !== null && options.all) {
      callback(null, [{ address: address.address, family: address.family }]);
      return;
    }
    callback(null, address.address, address.family);
  }) as NonNullable<http.RequestOptions["lookup"]>;
}

function errorStatus(error: unknown): {
  readonly statusCode: number;
  readonly code: string;
} {
  if (error instanceof ProxyTimeoutError) {
    return {
      statusCode: 504,
      code: error.phase === "connect"
        ? "upstream_connect_timeout"
        : "upstream_timeout",
    };
  }
  if (error instanceof RequestBodyLimitError) {
    return { statusCode: 413, code: "request_body_too_large" };
  }
  if (error instanceof ProxyConfigurationError) {
    return { statusCode: 502, code: "upstream_unavailable" };
  }
  return { statusCode: 502, code: "upstream_error" };
}

function sendProxyError(
  response: ServerResponse,
  requestId: string,
  statusCode: number,
  code: string,
): void {
  if (response.destroyed || response.headersSent) {
    response.destroy();
    return;
  }
  const body = JSON.stringify({ error: { code, requestId } });
  response.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body),
    "cache-control": "no-store",
    "x-request-id": requestId,
    "connection": "close",
  });
  response.end(body);
}

function normalizeContentLength(
  headers: IncomingHttpHeaders,
): number | null {
  const raw = headers["content-length"];
  if (raw === undefined) return null;
  if (Array.isArray(raw) || !/^(?:0|[1-9][0-9]*)$/.test(raw)) return Number.NaN;
  const length = Number(raw);
  return Number.isSafeInteger(length) ? length : Number.NaN;
}

interface RouteRuntimeState {
  readonly hostnameEligible: boolean;
  readonly healthByOriginKey: ReadonlyMap<string, RuntimeOriginHealth>;
}

function createRouteRuntimeStates(
  applications: readonly ProxyRuntimeApplicationSnapshot[],
): ReadonlyMap<string, RouteRuntimeState> {
  const states = new Map<string, RouteRuntimeState>();
  for (const application of applications) {
    const healthByOriginKey = new Map(
      (application.routingState?.origins ?? []).map((origin) => [
        origin.originKey,
        origin,
      ]),
    );
    const eligibleHostnames = new Set(
      application.routingState?.eligibleHostnames ??
        application.configuration.routes
          .filter((route) => route.enabled)
          .map((route) => route.hostname),
    );
    for (const route of application.configuration.routes) {
      if (states.has(route.hostname)) {
        throw new ProxyConfigurationError("Runtime hostname is assigned to multiple applications");
      }
      states.set(route.hostname, {
        hostnameEligible: eligibleHostnames.has(route.hostname),
        healthByOriginKey,
      });
    }
  }
  return states;
}

export async function createProxyHttpServer(
  configuration: ProxyConfiguration,
  options: ProxyRuntimeOptions = {},
): Promise<Server> {
  if (
    (options.testOnlyHttpsCa !== undefined ||
      options.testOnlyCreateConnection !== undefined) &&
    configuration.mode !== "local-development"
  ) {
    throw new Error("Proxy test-only options require local-development mode");
  }
  const resolver = options.resolver ?? systemOriginAddressResolver;
  const logger = options.logger ?? defaultLogger();
  const initialConfiguration = parseProxyConfiguration(configuration);

  let activeSnapshot = {
    configuration: initialConfiguration,
    routes: new Map(
      initialConfiguration.routes.map((route) => [route.hostname, route] as const),
    ),
    generation: 0,
    hash: null as string | null,
    applications: [] as readonly ProxyRuntimeApplication[],
    routingByHostname: new Map<string, RouteRuntimeState>() as ReadonlyMap<
      string,
      RouteRuntimeState
    >,
  };
  const originSelectionState = createOriginSelectionState();
  const temporaryOriginExclusions = new Map<string, number>();
  let activeRequests = 0;

  const server = http.createServer(
    { maxHeaderSize: initialConfiguration.maxHeaderSizeBytes },
    (request, response) => {
      const requestSnapshot = activeSnapshot;
      const requestConfiguration = requestSnapshot.configuration;
      const requestId = randomUUID();
      const startedAt = Date.now();
      let route: ProxyRouteConfiguration | undefined;
      let originStartedAt: number | undefined;
      let originDurationMs: number | undefined;
      let statusCode = 0;
      let errorCategory = "none";
      let finished = false;
      let counted = false;
      let upstreamRequest: http.ClientRequest | undefined;
      let upstreamResponseStream: IncomingMessage | undefined;
      let upstreamAgent: http.Agent | undefined;
      let requestTimeout: NodeJS.Timeout | undefined;

      const finish = (): void => {
        if (finished) return;
        finished = true;
        if (requestTimeout) clearTimeout(requestTimeout);
        upstreamAgent?.destroy();
        if (counted) activeRequests -= 1;
        const fields: Record<string, string | number | boolean> = {
          requestId,
          method: request.method ?? "UNKNOWN",
          statusCode: statusCode || response.statusCode,
          durationMs: Math.max(0, Date.now() - startedAt),
          errorCategory,
        };
        if (route) fields.hostname = route.hostname;
        if (originDurationMs !== undefined) {
          fields.originDurationMs = originDurationMs;
        }
        logger.info("Proxy request completed", fields);
      };

      response.setHeader("x-request-id", requestId);
      response.once("finish", finish);
      response.once("close", () => {
        if (!response.writableEnded) {
          errorCategory = "client_disconnected";
          statusCode = 499;
          upstreamRequest?.destroy();
          upstreamResponseStream?.destroy();
        }
        finish();
      });

      if (activeRequests >= requestConfiguration.maxConcurrentRequests) {
        statusCode = 503;
        errorCategory = "concurrency_limit";
        response.setHeader("retry-after", "1");
        sendProxyError(response, requestId, statusCode, "proxy_busy");
        return;
      }
      activeRequests += 1;
      counted = true;

      void (async () => {
        const host = routeHostname(request);
        if ("error" in host) {
          statusCode = 400;
          errorCategory = "invalid_host";
          sendProxyError(response, requestId, statusCode, "invalid_host");
          request.resume();
          return;
        }
        const selectedRoute = requestSnapshot.routes.get(host.hostname);
        route = selectedRoute;
        if (!selectedRoute) {
          statusCode = 421;
          errorCategory = "unknown_hostname";
          sendProxyError(response, requestId, statusCode, "unknown_hostname");
          request.resume();
          return;
        }
        if (!selectedRoute.enabled) {
          statusCode = 503;
          errorCategory = "route_disabled";
          sendProxyError(response, requestId, statusCode, "route_disabled");
          request.resume();
          return;
        }
        if (
          requestSnapshot.routingByHostname.get(host.hostname)
            ?.hostnameEligible === false
        ) {
          statusCode = 503;
          errorCategory = "hostname_ineligible";
          sendProxyError(response, requestId, statusCode, "route_unavailable");
          request.resume();
          return;
        }
        if (!supportedMethods.has(request.method ?? "")) {
          statusCode = 405;
          errorCategory = "unsupported_method";
          response.setHeader("allow", [...supportedMethods].join(", "));
          sendProxyError(response, requestId, statusCode, "method_not_allowed");
          request.resume();
          return;
        }

        const requestTarget = validRequestTarget(request.url);
        if (!requestTarget) {
          statusCode = 400;
          errorCategory = "invalid_request_target";
          sendProxyError(response, requestId, statusCode, "invalid_request");
          request.resume();
          return;
        }

        const contentLength = normalizeContentLength(request.headers);
        if (
          Number.isNaN(contentLength) ||
          (contentLength !== null &&
            contentLength > requestConfiguration.maxRequestBodyBytes)
        ) {
          statusCode = Number.isNaN(contentLength) ? 400 : 413;
          errorCategory = Number.isNaN(contentLength)
            ? "invalid_content_length"
            : "request_body_too_large";
          sendProxyError(
            response,
            requestId,
            statusCode,
            Number.isNaN(contentLength)
              ? "invalid_request"
              : "request_body_too_large",
          );
          request.resume();
          return;
        }

        const settings = getProxyRouteRoutingSettings(selectedRoute);
        const bodyIsEmpty =
          request.headers["transfer-encoding"] === undefined &&
          (contentLength === null || contentLength === 0);
        const methodIsIdempotent = new Set([
          "GET",
          "HEAD",
          "OPTIONS",
          "PUT",
          "DELETE",
        ]).has(request.method ?? "");
        const routeRuntimeState =
          requestSnapshot.routingByHostname.get(host.hostname);
        const healthByOriginKey =
          routeRuntimeState?.healthByOriginKey ?? new Map();
        const now = Date.now();
        const excludedOriginKeys = new Set<string>();
        for (const [key, until] of temporaryOriginExclusions) {
          if (until <= now) temporaryOriginExclusions.delete(key);
          else if (key.startsWith(`${host.hostname}\0`)) {
            excludedOriginKeys.add(key.slice(host.hostname.length + 1));
          }
        }
        const candidates = selectOriginCandidates(
          selectedRoute,
          healthByOriginKey,
          originSelectionState,
          now,
          excludedOriginKeys,
        );
        if (candidates.length === 0) {
          statusCode = 503;
          errorCategory = "no_eligible_origin";
          sendProxyError(response, requestId, statusCode, "origin_unavailable");
          request.resume();
          return;
        }

        const failoverDeadline = settings.failoverEnabled
          ? now + settings.failoverTimeoutMs
          : Number.POSITIVE_INFINITY;
        const maximumAttempts = settings.failoverEnabled
          ? Math.min(settings.maxFailoverAttempts, candidates.length)
          : 1;
        const attemptedOriginKeys = new Set<string>();
        let lastFailure: {
          readonly statusCode: number;
          readonly code: string;
          readonly category: string;
        } | undefined;

        request.once("aborted", () => {
          errorCategory = "client_disconnected";
          upstreamRequest?.destroy();
        });

        for (const origin of candidates) {
          if (
            response.destroyed ||
            attemptedOriginKeys.size >= maximumAttempts
          ) break;
          const originKey = proxyOriginRoutingKey(origin);
          if (attemptedOriginKeys.has(originKey)) continue;
          attemptedOriginKeys.add(originKey);
          originStartedAt = Date.now();

          const remainingBudget = failoverDeadline - Date.now();
          if (settings.failoverEnabled && remainingBudget <= 0) {
            lastFailure = {
              statusCode: 504,
              code: "upstream_timeout",
              category: "failover_budget_exceeded",
            };
            break;
          }

          let pinnedAddresses: readonly ResolvedOriginAddress[];
          try {
            const resolutionTimeoutMs = Math.max(
              1,
              Math.min(
                origin.connectTimeoutMs,
                origin.requestTimeoutMs,
                settings.failoverEnabled ? remainingBudget : origin.requestTimeoutMs,
              ),
            );
            pinnedAddresses = await Promise.race([
              validateResolvedOriginAddresses(
                requestConfiguration,
                selectedRoute,
                resolver,
                origin,
              ),
              new Promise<never>((_resolve, reject) => {
                requestTimeout = setTimeout(
                  () => reject(new ProxyTimeoutError("resolution")),
                  resolutionTimeoutMs,
                );
              }),
            ]);
          } catch (error) {
            if (requestTimeout) clearTimeout(requestTimeout);
            requestTimeout = undefined;
            if (response.destroyed) return;
            const failure = errorStatus(error);
            lastFailure = {
              statusCode: error instanceof ProxyTimeoutError ? 504 : 502,
              code: failure.code,
              category: error instanceof ProxyTimeoutError
                ? "origin_resolution_timeout"
                : "origin_resolution_failed",
            };
            const exclusionKey = `${host.hostname}\0${originKey}`;
            if (settings.failoverEnabled) {
              temporaryOriginExclusions.set(exclusionKey, Date.now() + 1_000);
            }
            logger.error("Proxy origin resolution failed", {
              requestId,
              originId: origin.originId ?? "legacy",
              failureClass: lastFailure.category,
            });
            if (Date.now() >= failoverDeadline) break;
            continue;
          } finally {
            if (requestTimeout) clearTimeout(requestTimeout);
            requestTimeout = undefined;
          }
          if (response.destroyed) return;

          const attemptResult = await new Promise<
            | { readonly kind: "response" }
            | { readonly kind: "client_error" }
            | {
              readonly kind: "failure";
              readonly error: unknown;
              readonly retrySafe: boolean;
              readonly category: string;
            }
          >((resolve) => {
            let settled = false;
            let transportReady = false;
            let responseReceived = false;
            let attemptAgent: http.Agent | undefined;
            let responseTimeout: NodeJS.Timeout | undefined;
            let budgetTimeout: NodeJS.Timeout | undefined;
            let totalTimeout: NodeJS.Timeout | undefined;
            let attemptConnectTimeout: NodeJS.Timeout | undefined;
            let attemptTimeoutPhase: ProxyTimeoutError["phase"] = "request";

            const clearAttemptTimers = (): void => {
              if (responseTimeout) clearTimeout(responseTimeout);
              if (budgetTimeout) clearTimeout(budgetTimeout);
              if (totalTimeout) clearTimeout(totalTimeout);
              if (attemptConnectTimeout) clearTimeout(attemptConnectTimeout);
            };
            const handleUpstreamResponse = (
              upstreamResponse: IncomingMessage,
            ): void => {
              if (settled || response.destroyed) {
                upstreamResponse.destroy();
                return;
              }
              responseReceived = true;
              settled = true;
              if (budgetTimeout) clearTimeout(budgetTimeout);
              if (responseTimeout) clearTimeout(responseTimeout);
              if (attemptConnectTimeout) clearTimeout(attemptConnectTimeout);
              upstreamResponseStream = upstreamResponse;
              originDurationMs = Math.max(0, Date.now() - (originStartedAt ?? Date.now()));
              statusCode = upstreamResponse.statusCode ?? 502;
              const responseHeaders = filterProxyHeaders(
                upstreamResponse.headers,
                connectionTokens(upstreamResponse.headers),
                "response",
              );
              responseHeaders["x-request-id"] = requestId;
              try {
                response.writeHead(statusCode, responseHeaders);
              } catch {
                errorCategory = "invalid_upstream_headers";
                upstreamResponse.destroy();
                response.destroy();
                resolve({ kind: "response" });
                return;
              }
              temporaryOriginExclusions.delete(`${host.hostname}\0${originKey}`);
              upstreamResponse.once("aborted", () => {
                errorCategory = "upstream_response_failed";
                if (!response.destroyed) response.destroy();
              });
              upstreamResponse.once("error", () => {
                errorCategory = "upstream_response_failed";
                if (!response.destroyed) response.destroy();
              });
              upstreamResponse.once("end", () => {
                if (totalTimeout) clearTimeout(totalTimeout);
                if (requestTimeout === totalTimeout) requestTimeout = undefined;
                totalTimeout = undefined;
              });
              upstreamResponse.pipe(response);
              resolve({ kind: "response" });
            };

            const connectionFactory = options.testOnlyCreateConnection;
            if (connectionFactory) {
              attemptAgent = new http.Agent({ keepAlive: false });
              attemptAgent.createConnection = () => connectionFactory();
              upstreamAgent = attemptAgent;
            }
            const requestHeaders = filterProxyHeaders(
              request.headers,
              connectionTokens(request.headers),
            );
            requestHeaders.host = makeOriginHostHeader(origin);
            requestHeaders["x-forwarded-for"] =
              request.socket.remoteAddress ?? "unknown";
            requestHeaders["x-forwarded-host"] = host.hostname;
            requestHeaders["x-forwarded-proto"] = "http";
            requestHeaders["x-request-id"] = requestId;
            requestHeaders.via = "1.1 novaedge-local";
            const requestOptions: http.RequestOptions = {
              hostname: origin.originHostname,
              port: origin.originPort,
              method: request.method,
              path: `${origin.originBasePath}${requestTarget}`,
              headers: requestHeaders,
              agent: attemptAgent ?? false,
              lookup: pinnedLookup(pinnedAddresses),
              maxHeaderSize: requestConfiguration.maxHeaderSizeBytes,
            };
            const attemptRequest = origin.originProtocol === "https"
              ? https.request(
                {
                  ...requestOptions,
                  rejectUnauthorized: origin.tlsVerification,
                  ...(options.testOnlyHttpsCa
                    ? { ca: options.testOnlyHttpsCa }
                    : {}),
                  ...(isIP(origin.originHostname) === 0
                    ? { servername: origin.originHostname }
                    : {}),
                },
                handleUpstreamResponse,
              )
              : http.request(requestOptions, handleUpstreamResponse);
            upstreamRequest = attemptRequest;
            const fail = (
              error: unknown,
              category: string,
              retrySafe: boolean,
            ): void => {
              if (settled || responseReceived) return;
              settled = true;
              clearAttemptTimers();
              attemptRequest.destroy();
              attemptAgent?.destroy();
              if (upstreamRequest === attemptRequest) upstreamRequest = undefined;
              if (upstreamAgent === attemptAgent) upstreamAgent = undefined;
              resolve({ kind: "failure", error, retrySafe, category });
            };

            totalTimeout = setTimeout(() => {
              attemptTimeoutPhase = "request";
              attemptRequest?.destroy(new ProxyTimeoutError("request"));
            }, origin.requestTimeoutMs);
            requestTimeout = totalTimeout;
            if (settings.failoverEnabled) {
              budgetTimeout = setTimeout(() => {
                attemptTimeoutPhase = "request";
                attemptRequest?.destroy(new ProxyTimeoutError("request"));
              }, Math.max(1, failoverDeadline - Date.now()));
            }
            attemptRequest.once("socket", (socket) => {
              attemptConnectTimeout = setTimeout(() => {
                attemptTimeoutPhase = "connect";
                attemptRequest?.destroy(new ProxyTimeoutError("connect"));
              }, Math.min(origin.connectTimeoutMs, origin.requestTimeoutMs));
              const markReady = (): void => {
                transportReady = true;
                if (attemptConnectTimeout) clearTimeout(attemptConnectTimeout);
                attemptConnectTimeout = undefined;
              };
              if (origin.originProtocol === "https") {
                socket.once("secureConnect", markReady);
              } else {
                socket.once("connect", markReady);
                if (!socket.connecting) markReady();
              }
            });
            attemptRequest.once("finish", () => {
              if (responseReceived || settled) return;
              responseTimeout = setTimeout(() => {
                attemptTimeoutPhase = "request";
                attemptRequest?.destroy(new ProxyTimeoutError("request"));
              }, origin.responseTimeoutMs);
            });
            attemptRequest.once("error", (error: Error) => {
              if (responseReceived || response.destroyed || response.writableEnded) return;
              const normalizedError = error instanceof ProxyTimeoutError
                ? new ProxyTimeoutError(attemptTimeoutPhase)
                : error;
              const category = normalizedError instanceof ProxyTimeoutError
                ? normalizedError.phase === "connect"
                  ? "upstream_connect_timeout"
                  : "upstream_timeout"
                : "upstream_connection_failed";
              fail(
                normalizedError,
                category,
                bodyIsEmpty && methodIsIdempotent && !transportReady,
              );
            });
            if (!bodyIsEmpty) {
              const limiter = new RequestBodyLimiter(
                requestConfiguration.maxRequestBodyBytes,
              );
              limiter.once("error", (error: Error) => {
                if (error instanceof RequestBodyLimitError) {
                  request.unpipe(limiter);
                  limiter.unpipe(attemptRequest);
                  attemptRequest?.destroy();
                  if (settled) return;
                  settled = true;
                  clearAttemptTimers();
                  statusCode = 413;
                  errorCategory = "request_body_too_large";
                  sendProxyError(response, requestId, 413, "request_body_too_large");
                  request.resume();
                  resolve({ kind: "client_error" });
                  return;
                }
                attemptRequest?.destroy(error);
              });
              request.pipe(limiter).pipe(attemptRequest);
            } else {
              attemptRequest.end();
            }
          });

          if (attemptResult.kind === "response") {
            return;
          }
          if (attemptResult.kind === "client_error") {
            return;
          }
          const failure = errorStatus(attemptResult.error);
          lastFailure = {
            statusCode: failure.statusCode,
            code: failure.code,
            category: attemptResult.category,
          };
          const exclusionKey = `${host.hostname}\0${originKey}`;
          if (settings.failoverEnabled) {
            temporaryOriginExclusions.set(exclusionKey, Date.now() + 1_000);
          }
          logger.error("Proxy origin request failed", {
            requestId,
            originId: origin.originId ?? "legacy",
            failureClass: attemptResult.category,
          });
          if (
            !attemptResult.retrySafe ||
            attemptedOriginKeys.size >= maximumAttempts ||
            Date.now() >= failoverDeadline
          ) break;
        }

        if (response.destroyed || response.writableEnded) return;
        const failure = lastFailure ?? {
          statusCode: 503,
          code: "origin_unavailable",
          category: "no_eligible_origin",
        };
        statusCode = failure.statusCode;
        errorCategory = failure.category;
        const publicErrorCode = failure.statusCode === 504
          ? failure.code
          : failure.code === "upstream_error"
          ? "upstream_error"
          : "upstream_unavailable";
        sendProxyError(response, requestId, failure.statusCode, publicErrorCode);
        request.resume();
      })().catch((error: unknown) => {
        if (response.destroyed || response.writableEnded) return;
        const failure = errorStatus(error);
        statusCode = failure.statusCode;
        errorCategory = "proxy_internal_error";
        logger.error("Proxy request failed", {
          requestId,
          errorType: error instanceof Error ? error.name : "UnknownError",
        });
        sendProxyError(response, requestId, statusCode, failure.code);
      });
    },
  );

  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 100;
  server.on("clientError", (error, socket) => {
    logger.error("Malformed proxy HTTP request", {
      errorCode:
        "code" in error && typeof error.code === "string"
          ? error.code
          : "unknown",
    });
    if (!socket.writable) return;
    const headerOverflow = "code" in error && error.code === "HPE_HEADER_OVERFLOW";
    const statusCode = headerOverflow ? 431 : 400;
    const statusText = headerOverflow
      ? "Request Header Fields Too Large"
      : "Bad Request";
    socket.end(
      `HTTP/1.1 ${statusCode} ${statusText}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`,
    );
  });
  server.on("connect", (_request, socket) => {
    socket.end(
      "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
    );
  });
  server.on("upgrade", (_request, socket) => {
    socket.end(
      "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
    );
  });

  reloadableProxyServers.set(server, {
    reload: async (nextConfiguration, generation, hash, applications) => {
      if (!Number.isSafeInteger(generation) || generation < 1) {
        throw new ProxyConfigurationError("Runtime generation is invalid");
      }
      if (!/^[a-f0-9]{64}$/.test(hash)) {
        throw new ProxyConfigurationError("Runtime snapshot hash is invalid");
      }
      if (generation < activeSnapshot.generation) {
        throw new ProxyConfigurationError("Runtime snapshot generation is stale");
      }
      if (generation === activeSnapshot.generation) {
        if (hash !== activeSnapshot.hash) {
          throw new ProxyConfigurationError("Runtime generation hash conflicts");
        }
        return;
      }

      const validatedConfiguration =
        parseProxyRuntimeConfiguration(nextConfiguration);
      if (
        validatedConfiguration.listen.host !== initialConfiguration.listen.host ||
        validatedConfiguration.listen.port !== initialConfiguration.listen.port ||
        validatedConfiguration.maxHeaderSizeBytes !==
          initialConfiguration.maxHeaderSizeBytes
      ) {
        throw new ProxyConfigurationError(
          "Runtime listener settings cannot change during synchronization",
        );
      }
      const applicationIds = new Set<string>();
      const applicationRoutes = new Set<string>();
      const allowedRoutingStateKeys = new Set<string>();
      for (const application of applications) {
        if (
          !application.applicationId ||
          !application.organizationId ||
          !application.versionId ||
          !Number.isSafeInteger(application.version) ||
          application.version < 1 ||
          !/^[a-f0-9]{64}$/.test(application.hash) ||
          applicationIds.has(application.applicationId)
        ) {
          throw new ProxyConfigurationError(
            "Runtime application metadata is invalid",
          );
        }
        const appConfiguration = parseProxyConfiguration(application.configuration);
        if (configurationHash(appConfiguration) !== application.hash) {
          throw new ProxyConfigurationError(
            "Runtime application snapshot hash does not match",
          );
        }
        const originKeys = new Set(
          appConfiguration.routes.flatMap((route) =>
            getProxyRouteOrigins(route).map(proxyOriginRoutingKey),
          ),
        );
        for (const origin of application.routingState?.origins ?? []) {
          if (!originKeys.has(origin.originKey)) {
            throw new ProxyConfigurationError(
              "Runtime origin routing state is invalid",
            );
          }
        }
        for (const route of appConfiguration.routes) {
          if (
            !validatedConfiguration.routes.some(
              (configuredRoute) => configuredRoute.hostname === route.hostname,
            ) ||
            applicationRoutes.has(route.hostname)
          ) {
            throw new ProxyConfigurationError(
              "Runtime hostname is assigned to multiple applications",
            );
          }
          applicationRoutes.add(route.hostname);
          for (const origin of getProxyRouteOrigins(route)) {
            allowedRoutingStateKeys.add(
              `${route.hostname}\0${proxyOriginRoutingKey(origin)}`,
            );
          }
        }
        applicationIds.add(application.applicationId);
      }
      if (
        applicationRoutes.size !== validatedConfiguration.routes.length ||
        validatedConfiguration.routes.some(
          (route) => !applicationRoutes.has(route.hostname),
        )
      ) {
        throw new ProxyConfigurationError(
          "Runtime application routes do not match the aggregate configuration",
        );
      }

      const routingByHostname = createRouteRuntimeStates(applications);
      for (const key of temporaryOriginExclusions.keys()) {
        if (!allowedRoutingStateKeys.has(key)) {
          temporaryOriginExclusions.delete(key);
        }
      }
      const activeHostnames = new Set(validatedConfiguration.routes.map((route) => route.hostname));
      for (const state of [
        originSelectionState.roundRobinCursors,
        originSelectionState.priorityCursors,
        originSelectionState.weightedCurrent,
      ]) {
        for (const hostname of state.keys()) {
          if (!activeHostnames.has(hostname)) state.delete(hostname);
        }
      }

      activeSnapshot = {
        configuration: validatedConfiguration,
        routes: new Map(
          validatedConfiguration.routes.map((route) => [route.hostname, route] as const),
        ),
        generation,
        hash,
        applications: applications.map((application) => ({
          applicationId: application.applicationId,
          organizationId: application.organizationId,
          versionId: application.versionId,
          version: application.version,
          hash: application.hash,
        })),
        routingByHostname,
      };
      logger.info("Proxy runtime configuration synchronized", {
        generation,
        hash,
        routeCount: validatedConfiguration.routes.length,
      });
    },
    status: () => ({
      generation: activeSnapshot.generation,
      hash: activeSnapshot.hash,
      routeCount: activeSnapshot.routes.size,
      applications: activeSnapshot.applications,
    }),
    configuration: () => activeSnapshot.configuration,
  });

  return server;
}

export async function startProxyRuntime(
  configuration: ProxyConfiguration,
  options: ProxyRuntimeOptions = {},
): Promise<StartedProxyRuntime> {
  const server = await createProxyHttpServer(configuration, options);
  await new Promise<void>((resolve, reject) => {
    const onError = (error: Error): void => {
      server.off("listening", onListening);
      reject(error);
    };
    const onListening = (): void => {
      server.off("error", onError);
      resolve();
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(configuration.listen.port, configuration.listen.host);
  });
  const address = server.address();
  if (!address || typeof address === "string") {
    await closeProxyServer(server, configuration.gracefulShutdownTimeoutMs);
    throw new Error("Proxy listener did not provide a TCP address");
  }
  const logger = options.logger ?? defaultLogger();
  logger.info("Local reverse proxy listening", {
    host: address.address,
    port: address.port,
    mode: configuration.mode,
    routeCount: configuration.routes.length,
  });
  return {
    server,
    address,
    close: () => {
      const controller = reloadableProxyServers.get(server);
      return closeProxyServer(
        server,
        controller?.configuration().gracefulShutdownTimeoutMs ??
          configuration.gracefulShutdownTimeoutMs,
      );
    },
    reload: (nextConfiguration, generation, hash, applications) => {
      const controller = reloadableProxyServers.get(server);
      if (!controller) {
        throw new Error("Proxy runtime reload controller is unavailable");
      }
      return controller.reload(
        nextConfiguration,
        generation,
        hash,
        applications,
      );
    },
    status: () => {
      const controller = reloadableProxyServers.get(server);
      if (!controller) {
        throw new Error("Proxy runtime status controller is unavailable");
      }
      return controller.status();
    },
  };
}

export function closeProxyServer(
  server: Server,
  gracefulTimeoutMs: number,
): Promise<void> {
  if (!server.listening) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      server.closeAllConnections();
    }, gracefulTimeoutMs);
    timer.unref();
    server.close((error) => {
      clearTimeout(timer);
      if (error) reject(error);
      else resolve();
    });
    server.closeIdleConnections();
  });
}
