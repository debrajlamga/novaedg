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
  type OriginAddressResolver,
  type ProxyConfiguration,
  type ProxyRouteConfiguration,
  type ResolvedOriginAddress,
} from "./proxy-config.js";
import { log } from "./logger.js";
import type { ProxyRuntimeApplication } from "./proxy-sync-protocol.js";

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
    applications: readonly ProxyRuntimeApplication[],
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
      applications: readonly ProxyRuntimeApplication[],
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

function makeOriginHostHeader(route: ProxyRouteConfiguration): string {
  const hostname = isIP(route.originHostname) === 6
    ? `[${route.originHostname}]`
    : route.originHostname;
  return `${hostname}:${route.originPort}`;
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

async function validateConfigurationOrigins(
  configuration: ProxyConfiguration,
  resolver: OriginAddressResolver,
): Promise<void> {
  for (const route of configuration.routes) {
    let timer: NodeJS.Timeout | undefined;
    try {
      await Promise.race([
        validateResolvedOriginAddresses(configuration, route, resolver),
        new Promise<never>((_resolve, reject) => {
          timer = setTimeout(
            () => reject(new ProxyTimeoutError("resolution")),
            route.requestTimeoutMs,
          );
          timer.unref();
        }),
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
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
  await validateConfigurationOrigins(initialConfiguration, resolver);

  let activeSnapshot = {
    configuration: initialConfiguration,
    routes: new Map(
      initialConfiguration.routes.map((route) => [route.hostname, route] as const),
    ),
    generation: 0,
    hash: null as string | null,
    applications: [] as readonly ProxyRuntimeApplication[],
  };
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
      let connectTimeout: NodeJS.Timeout | undefined;
      let timedOut = false;
      let timeoutPhase: ProxyTimeoutError["phase"] | undefined;

      const finish = (): void => {
        if (finished) return;
        finished = true;
        if (requestTimeout) clearTimeout(requestTimeout);
        if (connectTimeout) clearTimeout(connectTimeout);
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

        originStartedAt = Date.now();
        let pinnedAddresses: readonly ResolvedOriginAddress[];
        try {
          pinnedAddresses = await Promise.race([
            validateResolvedOriginAddresses(requestConfiguration, selectedRoute, resolver),
            new Promise<never>((_resolve, reject) => {
              requestTimeout = setTimeout(() => {
                timedOut = true;
                reject(new ProxyTimeoutError("resolution"));
              }, selectedRoute.requestTimeoutMs);
              requestTimeout.unref();
            }),
          ]);
        } catch (error) {
          if (response.destroyed) return;
          if (requestTimeout) {
            clearTimeout(requestTimeout);
            requestTimeout = undefined;
          }
          const failure = errorStatus(
            timedOut ? new ProxyTimeoutError("resolution") : error,
          );
          statusCode = failure.statusCode;
          errorCategory = timedOut
            ? "origin_resolution_timeout"
            : "origin_resolution_failed";
          sendProxyError(response, requestId, statusCode, failure.code);
          request.resume();
          return;
        }
        if (requestTimeout) {
          clearTimeout(requestTimeout);
          requestTimeout = undefined;
        }
        if (response.destroyed) return;

        const connectionTokensFromRequest = connectionTokens(request.headers);
        const requestHeaders = filterProxyHeaders(
          request.headers,
          connectionTokensFromRequest,
        );
        requestHeaders.host = makeOriginHostHeader(selectedRoute);
        requestHeaders["x-forwarded-for"] =
          request.socket.remoteAddress ?? "unknown";
        requestHeaders["x-forwarded-host"] = host.hostname;
        requestHeaders["x-forwarded-proto"] = "http";
        requestHeaders["x-request-id"] = requestId;
        requestHeaders.via = "1.1 novaedge-local";

        const basePath = selectedRoute.originBasePath;
        const originPath = `${basePath}${requestTarget}`;
        const testOnlyCreateConnection = options.testOnlyCreateConnection;
        if (testOnlyCreateConnection) {
          upstreamAgent = new http.Agent({ keepAlive: false });
          upstreamAgent.createConnection = () => testOnlyCreateConnection();
        }
        const requestOptions: http.RequestOptions = {
          hostname: selectedRoute.originHostname,
          port: selectedRoute.originPort,
          method: request.method,
          path: originPath,
          headers: requestHeaders,
          agent: upstreamAgent ?? false,
          lookup: pinnedLookup(pinnedAddresses),
          maxHeaderSize: requestConfiguration.maxHeaderSizeBytes,
        };
        const handleUpstreamResponse = (upstreamResponse: IncomingMessage): void => {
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
            return;
          }
          upstreamResponse.once("aborted", () => {
            errorCategory = "upstream_response_failed";
            if (!response.destroyed) response.destroy();
          });
          upstreamResponse.once("error", () => {
            errorCategory = "upstream_response_failed";
            if (!response.destroyed) response.destroy();
          });
          upstreamResponse.pipe(response);
        };
        upstreamRequest = selectedRoute.originProtocol === "https"
          ? https.request(
            {
              ...requestOptions,
              rejectUnauthorized: true,
              ...(options.testOnlyHttpsCa
                ? { ca: options.testOnlyHttpsCa }
                : {}),
              ...(isIP(selectedRoute.originHostname) === 0
                ? { servername: selectedRoute.originHostname }
                : {}),
            },
            handleUpstreamResponse,
          )
          : http.request(requestOptions, handleUpstreamResponse);

        requestTimeout = setTimeout(() => {
          timedOut = true;
          timeoutPhase = "request";
          upstreamRequest?.destroy(new ProxyTimeoutError("request"));
        }, selectedRoute.requestTimeoutMs);
        requestTimeout.unref();
        upstreamRequest.once("socket", (socket) => {
          if (!socket.connecting) return;
          connectTimeout = setTimeout(() => {
            timedOut = true;
            timeoutPhase = "connect";
            upstreamRequest?.destroy(new ProxyTimeoutError("connect"));
          }, Math.min(selectedRoute.requestTimeoutMs, 5_000));
          connectTimeout.unref();
          socket.once("connect", () => {
            if (connectTimeout) clearTimeout(connectTimeout);
            connectTimeout = undefined;
          });
        });
        upstreamRequest.once("response", (upstreamResponse) => {
          upstreamResponse.once("end", () => {
            if (requestTimeout) clearTimeout(requestTimeout);
            requestTimeout = undefined;
          });
        });
        upstreamRequest.once("error", (error: Error) => {
          if (response.destroyed || response.writableEnded) return;
          if (response.headersSent) {
            errorCategory = timedOut
              ? timeoutPhase === "connect"
                ? "upstream_connect_timeout"
                : "upstream_timeout"
              : "upstream_error";
            response.destroy();
            return;
          }
          const failure = errorStatus(
            timedOut
              ? new ProxyTimeoutError(timeoutPhase ?? "request")
              : error,
          );
          statusCode = failure.statusCode;
          errorCategory = failure.code;
          sendProxyError(response, requestId, statusCode, failure.code);
          request.resume();
        });

        const bodyLimiter = new RequestBodyLimiter(
          requestConfiguration.maxRequestBodyBytes,
        );
        bodyLimiter.once("error", (error: Error) => {
          if (response.destroyed || response.writableEnded) return;
          if (error instanceof RequestBodyLimitError) {
            request.unpipe(bodyLimiter);
            bodyLimiter.unpipe(upstreamRequest);
            upstreamRequest?.destroy();
            statusCode = 413;
            errorCategory = "request_body_too_large";
            sendProxyError(response, requestId, statusCode, "request_body_too_large");
            request.resume();
            return;
          }
          upstreamRequest?.destroy(error);
        });
        request.once("aborted", () => {
          errorCategory = "client_disconnected";
          upstreamRequest?.destroy();
        });
        request.pipe(bodyLimiter).pipe(upstreamRequest);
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
        applicationIds.add(application.applicationId);
      }
      await validateConfigurationOrigins(validatedConfiguration, resolver);

      activeSnapshot = {
        configuration: validatedConfiguration,
        routes: new Map(
          validatedConfiguration.routes.map((route) => [route.hostname, route] as const),
        ),
        generation,
        hash,
        applications: applications.map((application) => ({ ...application })),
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
