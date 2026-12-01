import { isIP } from "node:net";
import { Resolver } from "node:dns/promises";
import http, { type ClientRequest, type IncomingMessage } from "node:http";
import https from "node:https";
import {
  parseProxyConfiguration,
  ProxyConfigurationError,
  validateResolvedOriginAddresses,
  type OriginAddressResolver,
  type ResolvedOriginAddress,
} from "./proxy-config.js";

export type OriginHealthStatus =
  | "UNKNOWN"
  | "HEALTHY"
  | "DEGRADED"
  | "UNHEALTHY"
  | "DISABLED";

export type OriginHealthOutcome = "SUCCEEDED" | "FAILED" | "TIMEOUT";

export type OriginHealthFailureCategory =
  | "DNS_REJECTED"
  | "DNS_FAILED"
  | "UNSAFE_PORT"
  | "TIMEOUT"
  | "TLS_ERROR"
  | "HTTP_STATUS"
  | "RESPONSE_TOO_LARGE"
  | "CONNECTION_ERROR";

export interface OriginHealthResult {
  readonly outcome: OriginHealthOutcome;
  readonly httpStatusCode: number | null;
  readonly responseTimeMs: number;
  readonly failureCategory: OriginHealthFailureCategory | null;
  readonly safeErrorSummary: string | null;
}

export interface OriginHealthState {
  readonly healthStatus: OriginHealthStatus;
  readonly consecutiveFailures: number;
  readonly consecutiveSuccesses: number;
  readonly lastCheckAt: Date | null;
  readonly lastSuccessAt: Date | null;
  readonly lastFailureAt: Date | null;
  readonly failureReason: string | null;
  readonly responseTimeMs: number | null;
}

export interface OriginHealthPolicy {
  readonly failureThreshold: number;
  readonly recoveryThreshold: number;
}

export interface OriginHealthCheckTarget {
  readonly originHostname: string;
  readonly originPort: number;
  readonly protocol: "HTTP" | "HTTPS";
  readonly originBasePath: string;
  readonly healthCheckPath: string;
  readonly monitorTimeoutMs: number;
  readonly expectedStatusCodes: readonly number[];
}

export interface OriginHealthCheckOptions {
  readonly resolver?: OriginAddressResolver;
  readonly testOnlyLocalAddresses?: readonly string[];
  readonly testOnlyAllowedPorts?: readonly number[];
  readonly testOnlyHttpsCa?: Buffer;
}

const maximumResponseBytes = 16 * 1024;
const allowedPorts: Readonly<Record<"HTTP" | "HTTPS", ReadonlySet<number>>> = {
  HTTP: new Set([80, 8080]),
  HTTPS: new Set([443, 8443]),
};

const safeFailureSummaries: Readonly<Record<OriginHealthFailureCategory, string>> = {
  DNS_REJECTED: "The resolved destination is not allowed by the monitoring network policy.",
  DNS_FAILED: "The origin hostname could not be resolved.",
  UNSAFE_PORT: "The configured origin port is not allowed for monitoring.",
  TIMEOUT: "The health check exceeded its configured timeout.",
  TLS_ERROR: "The HTTPS connection could not be securely verified.",
  HTTP_STATUS: "The response status did not match the configured policy.",
  RESPONSE_TOO_LARGE: "The origin response exceeded the monitoring size limit.",
  CONNECTION_ERROR: "The origin could not be reached.",
};

class HealthCheckTimeoutError extends Error {}

class HealthCheckResponseTooLargeError extends Error {}

export function isAllowedOriginHealthCheckPath(path: string): boolean {
  return path.length <= 512 &&
    path.startsWith("/") &&
    !path.startsWith("//") &&
    !/[?#\\%\u0000-\u0020\u007f]/.test(path) &&
    /^\/[A-Za-z0-9._~/-]*$/.test(path) &&
    !path.split("/").some((segment) => segment === "." || segment === "..");
}

function pinnedLookup(
  addresses: readonly ResolvedOriginAddress[],
): NonNullable<http.RequestOptions["lookup"]> {
  const address = addresses[0];
  if (!address) throw new ProxyConfigurationError("No validated address");
  return ((_hostname, options, callback) => {
    if (typeof options === "object" && options !== null && options.all) {
      callback(null, [{ address: address.address, family: address.family }]);
      return;
    }
    callback(null, address.address, address.family);
  }) as NonNullable<http.RequestOptions["lookup"]>;
}

function failureResult(
  category: OriginHealthFailureCategory,
  startedAt: number,
  httpStatusCode: number | null = null,
): OriginHealthResult {
  return {
    outcome: category === "TIMEOUT" ? "TIMEOUT" : "FAILED",
    httpStatusCode,
    responseTimeMs: Math.max(0, Date.now() - startedAt),
    failureCategory: category,
    safeErrorSummary: safeFailureSummaries[category],
  };
}

function categorizeNetworkError(error: unknown): OriginHealthFailureCategory {
  if (error instanceof HealthCheckTimeoutError) return "TIMEOUT";
  if (error instanceof HealthCheckResponseTooLargeError) return "RESPONSE_TOO_LARGE";
  if (
    error instanceof Error &&
    ("code" in error && typeof error.code === "string" &&
      (
        error.code.startsWith("CERT_") ||
        error.code.startsWith("ERR_TLS") ||
        error.code.startsWith("ERR_SSL") ||
        ["DEPTH_ZERO_SELF_SIGNED_CERT", "UNABLE_TO_VERIFY_LEAF_SIGNATURE"].includes(error.code)
      ))
  ) {
    return "TLS_ERROR";
  }
  return "CONNECTION_ERROR";
}

function validateTarget(
  target: OriginHealthCheckTarget,
  testOnlyAllowedPorts: readonly number[],
): void {
  if (
    !allowedPorts[target.protocol].has(target.originPort) &&
    !testOnlyAllowedPorts.includes(target.originPort)
  ) {
    throw new Error("unsafe_monitor_port");
  }
  if (
    !Number.isInteger(target.monitorTimeoutMs) ||
    target.monitorTimeoutMs < 250 ||
    target.monitorTimeoutMs > 10_000 ||
    !isAllowedOriginHealthCheckPath(target.healthCheckPath) ||
    target.expectedStatusCodes.length < 1 ||
    target.expectedStatusCodes.length > 10 ||
    target.expectedStatusCodes.some((code) => !Number.isInteger(code) || code < 200 || code > 599)
  ) {
    throw new Error("invalid_monitor_configuration");
  }
}

async function resolveValidatedAddresses(
  target: OriginHealthCheckTarget,
  resolver: OriginAddressResolver,
  testOnlyLocalAddresses: readonly string[],
): Promise<readonly ResolvedOriginAddress[]> {
  const hostnameIsIp = isIP(target.originHostname) !== 0;
  const configuration = parseProxyConfiguration({
    mode: testOnlyLocalAddresses.length > 0 ? "local-development" : "production",
    listen: { host: "127.0.0.1", port: 3080 },
    allowNonLoopbackBind: testOnlyLocalAddresses.length > 0,
    allowedLocalOriginAddresses: testOnlyLocalAddresses,
    maxRequestBodyBytes: 1024 * 1024,
    maxHeaderSizeBytes: 16 * 1024,
    maxConcurrentRequests: 1,
    gracefulShutdownTimeoutMs: 1000,
    routes: [{
      hostname: "health-check.invalid",
      originProtocol: target.protocol.toLowerCase(),
      originHostname: target.originHostname,
      originPort: target.originPort,
      enabled: true,
      requestTimeoutMs: target.monitorTimeoutMs,
      originBasePath: target.originBasePath,
    }],
  });
  if (!hostnameIsIp && /^(metadata|metadata\.google\.internal|metadata\.google|metadata\.azure\.internal|instance-data)$/i.test(target.originHostname)) {
    throw new ProxyConfigurationError("Metadata destination is not allowed");
  }
  return validateResolvedOriginAddresses(
    configuration,
    configuration.routes[0]!,
    resolver,
  );
}

function performPinnedRequest(
  target: OriginHealthCheckTarget,
  addresses: readonly ResolvedOriginAddress[],
  startedAt: number,
  deadline: number,
  testOnlyHttpsCa?: Buffer,
): Promise<OriginHealthResult> {
  return new Promise((resolve) => {
    const remaining = Math.max(1, deadline - Date.now());
    const fullPath = `${target.originBasePath}${target.healthCheckPath}`;
    const hostname = target.originHostname;
    let settled = false;
    const finish = (result: OriginHealthResult): void => {
      if (settled) return;
      settled = true;
      clearTimeout(deadlineTimer);
      resolve(result);
    };
    const onResponse = (response: IncomingMessage): void => {
      const status = response.statusCode ?? null;
      if (status === null || !target.expectedStatusCodes.includes(status)) {
        response.destroy();
        finish(failureResult("HTTP_STATUS", startedAt, status));
        return;
      }

      const contentLength = Number(response.headers["content-length"]);
      if (Number.isFinite(contentLength) && contentLength > maximumResponseBytes) {
        response.destroy(new HealthCheckResponseTooLargeError());
        finish(failureResult("RESPONSE_TOO_LARGE", startedAt, status));
        return;
      }
      let receivedBytes = 0;
      response.on("data", (chunk: Buffer | string) => {
        receivedBytes += Buffer.byteLength(chunk);
        if (receivedBytes > maximumResponseBytes) {
          response.destroy(new HealthCheckResponseTooLargeError());
          finish(failureResult("RESPONSE_TOO_LARGE", startedAt, status));
        }
      });
      response.once("end", () => {
        finish({
          outcome: "SUCCEEDED",
          httpStatusCode: status,
          responseTimeMs: Math.max(0, Date.now() - startedAt),
          failureCategory: null,
          safeErrorSummary: null,
        });
      });
      response.once("error", (error: Error) => {
        if (settled) return;
        finish(failureResult(categorizeNetworkError(error), startedAt, status));
      });
    };

    const options: http.RequestOptions = {
      hostname,
      port: target.originPort,
      method: "GET",
      path: fullPath,
      agent: false,
      lookup: pinnedLookup(addresses),
      maxHeaderSize: 16 * 1024,
      headers: {
        accept: "*/*",
        "accept-encoding": "identity",
        "user-agent": "NOVAEDGE-Origin-Monitor/1.0",
        range: `bytes=0-${maximumResponseBytes - 1}`,
      },
    };
    const request: ClientRequest = target.protocol === "HTTPS"
      ? https.request({
        ...options,
        rejectUnauthorized: true,
        ...(isIP(hostname) === 0 ? { servername: hostname } : {}),
        ...(testOnlyHttpsCa ? { ca: testOnlyHttpsCa } : {}),
      }, onResponse)
      : http.request(options, onResponse);
    const deadlineTimer = setTimeout(() => {
      request.destroy(new HealthCheckTimeoutError());
      finish(failureResult("TIMEOUT", startedAt));
    }, remaining);
    deadlineTimer.unref();
    request.once("error", (error: Error) => {
      finish(failureResult(categorizeNetworkError(error), startedAt));
    });
    request.end();
  });
}

export async function runOriginHealthCheck(
  target: OriginHealthCheckTarget,
  options: OriginHealthCheckOptions = {},
): Promise<OriginHealthResult> {
  const startedAt = Date.now();
  try {
    validateTarget(target, options.testOnlyAllowedPorts ?? []);
  } catch (error) {
    return failureResult(
      error instanceof Error && error.message === "unsafe_monitor_port"
        ? "UNSAFE_PORT"
        : "DNS_REJECTED",
      startedAt,
    );
  }

  const deadline = startedAt + target.monitorTimeoutMs;
  let addresses: readonly ResolvedOriginAddress[];
  let resolutionTimer: NodeJS.Timeout | undefined;
  let activeResolver: Resolver | undefined;
  try {
    const resolver: OriginAddressResolver = options.resolver ?? (async (hostname) => {
      const dnsResolver = new Resolver();
      activeResolver = dnsResolver;
      const [ipv4, ipv6] = await Promise.allSettled([
        dnsResolver.resolve4(hostname),
        dnsResolver.resolve6(hostname),
      ]);
      activeResolver = undefined;
      const records = [
        ...(ipv4.status === "fulfilled"
          ? ipv4.value.map((address) => ({ address, family: 4 as const }))
          : []),
        ...(ipv6.status === "fulfilled"
          ? ipv6.value.map((address) => ({ address, family: 6 as const }))
          : []),
      ];
      if (records.length === 0) {
        throw ipv4.status === "rejected" ? ipv4.reason :
          ipv6.status === "rejected" ? ipv6.reason :
            new Error("dns_no_records");
      }
      return records;
    });
    addresses = await Promise.race([
      resolveValidatedAddresses(
        target,
        resolver,
        options.testOnlyLocalAddresses ?? [],
      ),
      new Promise<never>((_resolve, reject) => {
        resolutionTimer = setTimeout(() => {
          activeResolver?.cancel();
          reject(new HealthCheckTimeoutError());
        }, target.monitorTimeoutMs);
      }),
    ]);
  } catch (error) {
    if (resolutionTimer) clearTimeout(resolutionTimer);
    activeResolver?.cancel();
    return failureResult(
      error instanceof HealthCheckTimeoutError
        ? "TIMEOUT"
        : error instanceof ProxyConfigurationError
          ? "DNS_REJECTED"
          : "DNS_FAILED",
      startedAt,
    );
  }
  if (resolutionTimer) clearTimeout(resolutionTimer);
  if (Date.now() >= deadline) return failureResult("TIMEOUT", startedAt);
  return performPinnedRequest(
    target,
    addresses,
    startedAt,
    deadline,
    options.testOnlyHttpsCa,
  );
}

export function applyOriginHealthResult(
  previous: OriginHealthState,
  result: OriginHealthResult,
  checkedAt: Date,
  policy: OriginHealthPolicy,
): OriginHealthState {
  if (result.outcome === "SUCCEEDED") {
    const consecutiveSuccesses = Math.min(
      2_147_483_647,
      previous.consecutiveSuccesses + 1,
    );
    const healthStatus = previous.healthStatus === "UNHEALTHY"
      ? consecutiveSuccesses >= policy.recoveryThreshold
        ? "HEALTHY"
        : "UNHEALTHY"
      : "HEALTHY";
    return {
      healthStatus,
      consecutiveFailures: 0,
      consecutiveSuccesses,
      lastCheckAt: checkedAt,
      lastSuccessAt: checkedAt,
      lastFailureAt: previous.lastFailureAt,
      failureReason: healthStatus === "UNHEALTHY" ? previous.failureReason : null,
      responseTimeMs: result.responseTimeMs,
    };
  }

  const consecutiveFailures = Math.min(
    2_147_483_647,
    previous.consecutiveFailures + 1,
  );
  return {
    healthStatus: previous.healthStatus === "UNHEALTHY" ||
        consecutiveFailures >= policy.failureThreshold
      ? "UNHEALTHY"
      : "DEGRADED",
    consecutiveFailures,
    consecutiveSuccesses: 0,
    lastCheckAt: checkedAt,
    lastSuccessAt: previous.lastSuccessAt,
    lastFailureAt: checkedAt,
    failureReason: result.safeErrorSummary,
    responseTimeMs: result.responseTimeMs,
  };
}

export function allowedOriginHealthPorts(
  protocol: "HTTP" | "HTTPS",
): readonly number[] {
  return [...allowedPorts[protocol]];
}

export function isOriginHealthPortSupported(
  protocol: "HTTP" | "HTTPS",
  port: number,
): boolean {
  return allowedPorts[protocol].has(port);
}
