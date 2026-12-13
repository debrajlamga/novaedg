import { createHash, createHmac, randomUUID } from "node:crypto";
import { isIP } from "node:net";
import http, {
  type IncomingHttpHeaders,
  type IncomingMessage,
  type OutgoingHttpHeaders,
  type Server,
  type ServerResponse,
} from "node:http";
import https from "node:https";
import tls from "node:tls";
import { Transform } from "node:stream";
import type { AddressInfo, Socket } from "node:net";
import {
  normalizeProxyHostname,
  parseProxyConfiguration,
  parseProxyRuntimeConfiguration,
  ProxyConfigurationError,
  systemOriginAddressResolver,
  validateResolvedOriginAddresses,
  validateResolvedShieldAddresses,
  getProxyRouteOrigins,
  getProxyRouteCacheSettings,
  getProxyRouteRoutingSettings,
  type ProxyOriginRouteConfiguration,
  type OriginAddressResolver,
  type ProxyConfiguration,
  type ProxyRouteConfiguration,
  type ProxyRouteCacheSettings,
  type ProxyTlsCertificateMetadata,
  type ResolvedOriginAddress,
} from "./proxy-config.js";
import { validateTlsCertificateBundle } from "./tls-crypto.js";
import {
  ProxyCacheIntegrityError,
  type ProxyCacheFillLease,
  type ProxyCacheMetrics,
  type ProxyCachePurgeTarget,
  type ProxyCacheScope,
  type ProxyCacheStorageBackend,
} from "./proxy-cache-store.js";
import { log } from "./logger.js";
import { configurationHash } from "./canonical-json.js";
import type {
  ProxyRuntimeApplication,
  ProxyRuntimeApplicationSnapshot,
  ProxyRuntimeTlsCertificate,
} from "./proxy-sync-protocol.js";
import {
  createOriginSelectionState,
  proxyOriginRoutingKey,
  selectOriginCandidates,
  type RuntimeOriginHealth,
} from "./proxy-routing.js";
import type {
  ProxyAnalyticsCacheStatus,
  ProxyAnalyticsSink,
} from "./proxy-analytics.js";
import {
  inspectWafRequest,
  safeWafCorrelationId,
  type WafDecision,
} from "./waf-engine.js";
import {
  getProxyRouteDdosProtection,
  getProxyRouteWafSettings,
  getProxyRouteRateLimits,
  getProxyRouteBotManagement,
  getProxyRouteFirewall,
  getProxyRouteApiSecurity,
} from "./proxy-config.js";
import {
  evaluateRateLimit,
  normalizeRateLimitEventPath,
  type RateLimitScope,
  type RateLimitStorage,
} from "./rate-limit-engine.js";
import type { DdosProtectionStorage } from "./ddos-protection.js";
import type { BotManagementEngine } from "./bot-management.js";
import { evaluateFirewall } from "./firewall-engine.js";
import { normalizeFirewallNetwork } from "./firewall-ip.js";
import {
  apiSourceIdentityHash,
  findApiOperation,
  matchApiPath,
  normalizeObservedRoute,
  validateApiRequest,
} from "./api-security.js";
import {
  buildShieldAuthHeaders,
  emptyBodySha256,
  shieldErrorHeader,
  shieldHeaderNames,
  shieldHmacKeyFromTokenHash,
} from "./shield-auth.js";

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
const proxyHeadersTimeoutMs = 10_000;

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
  "x-novaedge-shield",
  "x-novaedge-shield-cache",
  shieldErrorHeader,
  ...shieldHeaderNames,
]);

export type ProxyLogFields = Readonly<Record<
  string,
  string | number | boolean
>>;

export interface ProxyRuntimeLogger {
  readonly info: (message: string, fields: ProxyLogFields) => void;
  readonly error: (message: string, fields: ProxyLogFields) => void;
}

export interface TlsCertificateMaterial {
  readonly certificatePem: string | Buffer;
  readonly privateKeyPem: string | Buffer;
}

export type TlsCertificateLoader = (
  metadata: ProxyTlsCertificateMetadata,
) => Promise<TlsCertificateMaterial | null>;

export interface ProxyWafEventSink {
  readonly record: (event: {
    readonly organizationId: string;
    readonly applicationId: string;
    readonly hostname: string;
    readonly decision: WafDecision;
    readonly method: string;
    readonly normalizedPath: string;
    readonly sourceIpHash: string | null;
  }) => void;
}

export interface ProxyRateLimitEventSink {
  readonly record: (event: {
    readonly organizationId: string;
    readonly applicationId: string;
    readonly policyId: string;
    readonly policyVersion: number;
    readonly hostname: string;
    readonly scopeType: RateLimitScope;
    readonly action: "BLOCK" | "LOG";
    readonly enforcementSource: "RATE_LIMIT_POLICY" | "BOT_MANAGEMENT";
    readonly endpoint: string;
    readonly method: string;
    readonly correlationId: string;
    readonly limit: number;
    readonly remaining: number;
  }) => Promise<void>;
}

export interface ProxyFirewallEventSink {
  readonly record: (event: {
    readonly organizationId: string;
    readonly applicationId: string;
    readonly policyId: string;
    readonly hostname: string;
    readonly ruleId: string | null;
    readonly policyVersion: number;
    readonly action: "ALLOW" | "BLOCK" | "LOG";
    readonly sourceIdentityHash: string;
    readonly ipFamily: 4 | 6;
    readonly matchedNetwork: string | null;
    readonly method: string;
    readonly normalizedPath: string;
    readonly correlationId: string;
  }) => void;
}

export interface ProxyApiSecurityEventSink {
  readonly record: (event: {
    readonly organizationId: string;
    readonly applicationId: string;
    readonly policyId: string;
    readonly hostname: string;
    readonly endpointPattern: string;
    readonly category: string;
    readonly action: "MONITOR" | "ENFORCE";
    readonly method: string;
    readonly sourceIdentityHash: string;
    readonly windowMs: number;
  }) => Promise<number>;
  readonly count: (event: {
    readonly policyId: string;
    readonly hostname: string;
    readonly endpointPattern: string;
    readonly category: string;
    readonly sourceIdentityHash: string;
    readonly windowMs: number;
  }) => Promise<number>;
}

export interface ProxyApiDiscoverySink {
  readonly record: (event: {
    readonly organizationId: string;
    readonly applicationId: string;
    readonly hostname: string;
    readonly method: string;
    readonly routePattern: string;
    readonly requestContentType: string | null;
    readonly responseContentType: string | null;
    readonly statusCode: number;
    readonly verifiedSchema: boolean;
  }) => void;
}

export interface ProxyOriginShieldEndpoint {
  readonly regionId: string;
  readonly nodeId: string;
  readonly hostname: string;
  readonly port: number;
  readonly protocol: "http" | "https";
  /** Defaults to true for HTTPS endpoints. */
  readonly tlsVerification?: boolean;
}

export interface ProxyRuntimeOptions {
  readonly resolver?: OriginAddressResolver;
  readonly logger?: ProxyRuntimeLogger;
  readonly testOnlyHttpsCa?: Buffer;
  readonly testOnlyCreateConnection?: () => Socket;
  readonly cacheStorage?: ProxyCacheStorageBackend;
  readonly analytics?: ProxyAnalyticsSink;
  readonly tlsListen?: { readonly host: string; readonly port: number };
  readonly tlsCertificateLoader?: TlsCertificateLoader;
  readonly testOnlyTlsTrustRoots?: readonly string[];
  readonly wafEvents?: ProxyWafEventSink;
  readonly rateLimitStorage?: RateLimitStorage;
  readonly rateLimitSecret?: string;
  readonly rateLimitEvents?: ProxyRateLimitEventSink;
  readonly ddosProtectionStorage?: DdosProtectionStorage;
  readonly botManagement?: BotManagementEngine;
  readonly firewallSecret?: string;
  readonly firewallEvents?: ProxyFirewallEventSink;
  readonly apiSecurityEvents?: ProxyApiSecurityEventSink;
  readonly apiDiscovery?: ProxyApiDiscoverySink;
  readonly apiSecuritySecret?: string;
  /** Operator-configured origin shield endpoints keyed by policy region. */
  readonly originShieldEndpoints?: readonly ProxyOriginShieldEndpoint[];
  /** This node's EdgeNode UUID used as the shield-hop HMAC source identity. */
  readonly originShieldSenderNodeId?: string;
  /** sha256 hex of this node's EdgeNode credential token (never the token). */
  readonly originShieldSenderTokenHash?: string;
  readonly testOnlyOriginShieldCa?: Buffer;
}

export interface StartedProxyRuntime {
  readonly server: Server;
  readonly address: AddressInfo;
  readonly tlsServer?: https.Server;
  readonly tlsAddress?: AddressInfo;
  readonly close: () => Promise<void>;
  readonly reload: (
    configuration: ProxyConfiguration,
    generation: number,
    hash: string,
    applications: readonly ProxyRuntimeApplicationSnapshot[],
  ) => Promise<void>;
  readonly status: () => ProxyRuntimeStatus;
  readonly purgeCache: (
    organizationId: string,
    applicationId: string,
    target: ProxyCachePurgeTarget,
  ) => Promise<{ readonly entriesRemoved: number; readonly bytesRemoved: number }>;
}

export interface ProxyRuntimeStatus {
  readonly generation: number;
  readonly hash: string | null;
  readonly routeCount: number;
  readonly applications: readonly ProxyRuntimeApplication[];
  readonly tlsCertificates: readonly ProxyRuntimeTlsCertificate[];
  readonly cacheMetrics: readonly {
    readonly organizationId: string;
    readonly applicationId: string;
    readonly settings: ProxyRouteCacheSettings;
    readonly metrics: ProxyCacheMetrics | null;
  }[];
}

const reloadableProxyServers = new WeakMap<
  Server,
  {
    readonly tlsServer?: https.Server;
    readonly reload: (
      configuration: ProxyConfiguration,
      generation: number,
      hash: string,
      applications: readonly ProxyRuntimeApplicationSnapshot[],
    ) => Promise<void>;
    readonly status: () => ProxyRuntimeStatus;
    readonly purgeCache: StartedProxyRuntime["purgeCache"];
    readonly configuration: () => ProxyConfiguration;
  }
>();

async function buildTlsSecureContexts(
  certificates: readonly ProxyTlsCertificateMetadata[],
  loader: TlsCertificateLoader | undefined,
  trustedRootCertificates?: readonly string[],
): Promise<{
  readonly contextsByHostname: ReadonlyMap<string, tls.SecureContext>;
  readonly activeCertificates: readonly ProxyRuntimeTlsCertificate[];
}> {
  const contextsByHostname = new Map<string, tls.SecureContext>();
  const activeCertificates: ProxyRuntimeTlsCertificate[] = [];
  if (certificates.length === 0) {
    return { contextsByHostname, activeCertificates };
  }
  if (!loader) {
    throw new ProxyConfigurationError("TLS certificate loader is unavailable");
  }

  for (const certificate of certificates) {
    const material = await loader(certificate);
    if (!material) {
      throw new ProxyConfigurationError("TLS certificate material is unavailable");
    }
    try {
      let parsed: ReturnType<typeof validateTlsCertificateBundle>;
      try {
        parsed = validateTlsCertificateBundle({
          certificatePem: material.certificatePem,
          privateKeyPem: material.privateKeyPem,
          expectedHostnames: certificate.hostnames,
          expectedFingerprintSha256: certificate.fingerprintSha256,
          ...(trustedRootCertificates
            ? { trustedRootCertificates }
            : {}),
        });
      } catch {
        throw new ProxyConfigurationError("TLS certificate validation failed");
      }
      const context = tls.createSecureContext({
        cert: material.certificatePem,
        key: material.privateKeyPem,
        minVersion: "TLSv1.2",
      });
      for (const hostname of certificate.hostnames) {
        contextsByHostname.set(hostname.toLowerCase(), context);
      }
      activeCertificates.push({
        certificateId: certificate.certificateId,
        organizationId: certificate.organizationId,
        primaryHostname: certificate.primaryHostname,
        fingerprintSha256: parsed.fingerprintSha256,
        status: "ACTIVE",
      });
    } finally {
      if (Buffer.isBuffer(material.privateKeyPem)) material.privateKeyPem.fill(0);
      if (Buffer.isBuffer(material.certificatePem)) material.certificatePem.fill(0);
    }
  }
  return { contextsByHostname, activeCertificates };
}

function selectTlsContextForHostname(
  contextsByHostname: ReadonlyMap<string, tls.SecureContext>,
  serverName: string,
): tls.SecureContext | undefined {
  const normalized = serverName.trim().toLowerCase().replace(/\.$/, "");
  if (!normalized) return undefined;
  const exact = contextsByHostname.get(normalized);
  if (exact) return exact;
  const dotIndex = normalized.indexOf(".");
  if (dotIndex > 0) {
    const wildcard = `*.${normalized.slice(dotIndex + 1)}`;
    return contextsByHostname.get(wildcard);
  }
  return undefined;
}

function requestHeaderValue(headers: IncomingHttpHeaders, name: string): string {
  const value = headers[name];
  return Array.isArray(value) ? value.join(", ") : value ?? "";
}

function requestMustBypassCache(headers: IncomingHttpHeaders): boolean {
  if (
    headers.authorization !== undefined ||
    headers.cookie !== undefined ||
    headers["proxy-authorization"] !== undefined ||
    headers.range !== undefined ||
    headers["if-range"] !== undefined ||
    headers["if-match"] !== undefined ||
    headers["if-none-match"] !== undefined ||
    headers["if-modified-since"] !== undefined ||
    headers["if-unmodified-since"] !== undefined
  ) return true;
  const cacheControl = requestHeaderValue(headers, "cache-control")
    .toLowerCase()
    .split(",");
  if (cacheControl.some((directive) =>
    /^\s*(?:no-cache|no-store)(?:\s|=|$)/.test(directive) ||
    /^\s*max-age\s*=\s*"?0"?\s*$/.test(directive),
  )) return true;
  return requestHeaderValue(headers, "pragma")
    .toLowerCase()
    .split(",")
    .some((directive) => directive.trim() === "no-cache");
}

function requestMatchesCacheBypassRule(
  requestTarget: string,
  settings: ReturnType<typeof getProxyRouteCacheSettings>,
): boolean {
  const queryIndex = requestTarget.indexOf("?");
  const pathname = queryIndex < 0
    ? requestTarget
    : requestTarget.slice(0, queryIndex);
  if (settings.bypassPathPrefixes.some((prefix) => pathname.startsWith(prefix))) {
    return true;
  }
  if (settings.bypassQueryKeys.length === 0 || queryIndex < 0) return false;
  const query = new URLSearchParams(requestTarget.slice(queryIndex + 1));
  return settings.bypassQueryKeys.some((key) => query.has(key));
}

function parseCacheControl(
  headers: IncomingHttpHeaders,
): ReadonlyMap<string, string | null> | null {
  const raw = headers["cache-control"];
  if (raw === undefined) return new Map();
  const values = Array.isArray(raw) ? raw : [raw];
  const directives = new Map<string, string | null>();
  for (const value of values) {
    for (const part of value.split(",")) {
      const match = /^\s*([!#$%&'*+.^_`|~0-9A-Za-z-]+)\s*(?:=\s*(?:"([^"]*)"|([^,\s]*)))?\s*$/.exec(part);
      if (!match) return null;
      const name = match[1]!.toLowerCase();
      const value = match[2] ?? match[3] ?? null;
      if (directives.has(name) && directives.get(name) !== value) return null;
      directives.set(name, value);
    }
  }
  return directives;
}

function parseCacheVary(headers: IncomingHttpHeaders): readonly string[] | null {
  const raw = headers.vary;
  if (raw === undefined) return [];
  const values = Array.isArray(raw) ? raw : [raw];
  const names = new Set<string>();
  for (const value of values) {
    for (const name of value.split(",")) {
      const normalized = name.trim().toLowerCase();
      if (!/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(normalized)) return null;
      names.add(normalized);
    }
  }
  if (names.has("*") || names.size > 4) return null;
  return [...names].sort();
}

function cacheFreshness(
  headers: IncomingHttpHeaders,
  settings: ReturnType<typeof getProxyRouteCacheSettings>,
  now: number,
): { readonly expiresAt: number; readonly varyNames: readonly string[] } | null {
  if (
    headers["set-cookie"] !== undefined ||
    headers["www-authenticate"] !== undefined ||
    headers["proxy-authenticate"] !== undefined
  ) return null;
  const directives = parseCacheControl(headers);
  if (
    directives === null ||
    directives.has("no-store") ||
    directives.has("private") ||
    directives.has("no-cache")
  ) return null;

  let responseDate = now;
  if (headers.date !== undefined) {
    if (Array.isArray(headers.date)) return null;
    responseDate = Date.parse(headers.date);
    if (!Number.isFinite(responseDate)) return null;
  }
  let ttlSeconds = settings.defaultTtlSeconds;
  const hasSharedMaxAge = directives.has("s-maxage");
  const hasMaxAge = directives.has("max-age");
  if (hasSharedMaxAge || hasMaxAge) {
    const explicitTtl = directives.get(hasSharedMaxAge ? "s-maxage" : "max-age");
    if (explicitTtl === undefined || explicitTtl === null) return null;
    if (!/^(?:0|[1-9][0-9]*)$/.test(explicitTtl)) return null;
    ttlSeconds = Number(explicitTtl);
    if (!Number.isSafeInteger(ttlSeconds) || ttlSeconds <= 0) return null;
  } else if (headers.expires !== undefined) {
    if (Array.isArray(headers.expires)) return null;
    const expiresAt = Date.parse(headers.expires);
    if (!Number.isFinite(expiresAt)) return null;
    ttlSeconds = Math.floor((expiresAt - responseDate) / 1_000);
    if (ttlSeconds <= 0) return null;
  }

  let currentAgeSeconds = Math.max(0, Math.floor((now - responseDate) / 1_000));
  if (headers.age !== undefined) {
    if (Array.isArray(headers.age) || !/^(?:0|[1-9][0-9]*)$/.test(headers.age)) {
      return null;
    }
    currentAgeSeconds = Number(headers.age);
    if (!Number.isSafeInteger(currentAgeSeconds)) return null;
  }
  const remainingTtl = Math.min(ttlSeconds, settings.maxTtlSeconds) -
    currentAgeSeconds;
  if (remainingTtl <= 0) return null;

  const varyNames = parseCacheVary(headers);
  if (
    varyNames === null ||
    varyNames.some((name) =>
      !["accept", "accept-encoding", "accept-language", "origin"].includes(name),
    )
  ) return null;
  return {
    expiresAt: now + remainingTtl * 1_000,
    varyNames,
  };
}

function cacheResponseHeaders(
  headers: OutgoingHttpHeaders,
): Readonly<Record<string, string | readonly string[]>> {
  const result: Record<string, string | readonly string[]> = {};
  for (const [name, value] of Object.entries(headers)) {
    const normalized = name.toLowerCase();
    if (
      value === undefined ||
      normalized === "x-request-id" ||
      normalized === "x-cache" ||
      normalized === "age" ||
      normalized === "set-cookie"
    ) continue;
    if (typeof value === "string") result[normalized] = value;
    else if (typeof value === "number") result[normalized] = String(value);
    else if (Array.isArray(value) && value.every((item) => typeof item === "string")) {
      result[normalized] = value;
    }
  }
  return result;
}

function cacheMetricsForConfiguration(
  configuration: ProxyConfiguration,
  activeApplications: readonly ProxyRuntimeApplication[],
  storage: ProxyCacheStorageBackend | undefined,
): ProxyRuntimeStatus["cacheMetrics"] {
  return activeApplications.flatMap((application) => {
    const route = configuration.routes.find(
      (candidate) =>
        candidate.applicationId === application.applicationId &&
        candidate.organizationId === application.organizationId,
    );
    if (!route) return [];
    return [{
      organizationId: application.organizationId,
      applicationId: application.applicationId,
      settings: getProxyRouteCacheSettings(route),
      metrics: storage?.metrics(application) ?? null,
    }];
  });
}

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

interface ResolvedShieldTarget {
  readonly endpoint: ProxyOriginShieldEndpoint;
  readonly regionId: string;
}

/**
 * Returns the deployment-configured shield endpoint for a route's ACTIVE
 * shield policy, or undefined when the route has no shield policy. Throws
 * when a policy exists but this node has no usable endpoint/identity —
 * callers must fail closed rather than silently bypassing the shield.
 */
function resolveShieldTarget(
  route: ProxyRouteConfiguration,
  options: ProxyRuntimeOptions,
): ResolvedShieldTarget | undefined {
  if (!route.shield) return undefined;
  const key = options.originShieldSenderTokenHash;
  if (
    !options.originShieldSenderNodeId ||
    !key ||
    !/^[a-f0-9]{64}$/.test(key)
  ) {
    throw new Error("origin shield sender identity is not configured");
  }
  const endpoints = options.originShieldEndpoints ?? [];
  const policies = [...route.shield.policies].sort((a, b) =>
    a.regionId.localeCompare(b.regionId)
  );
  for (const policy of policies) {
    const endpoint = endpoints.find(
      (candidate) => candidate.regionId.toLowerCase() === policy.regionId.toLowerCase(),
    );
    if (endpoint) return { endpoint, regionId: policy.regionId };
  }
  throw new Error("no origin shield endpoint is configured for the route policy");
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
  onBodyBytes?: (bytes: number) => void,
): void {
  if (response.destroyed || response.headersSent) {
    response.destroy();
    return;
  }
  const body = JSON.stringify({ error: { code, requestId } });
  onBodyBytes?.(Buffer.byteLength(body));
  response.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body),
    "cache-control": "no-store",
    "x-request-id": requestId,
    "connection": "close",
  });
  response.end(body);
}

function createByteCounter(onBytes: (bytes: number) => void): Transform {
  return new Transform({
    transform(
      chunk: Buffer | string,
      encoding: BufferEncoding,
      callback: (error?: Error | null, data?: Buffer | string) => void,
    ) {
      onBytes(typeof chunk === "string"
        ? Buffer.byteLength(chunk, encoding)
        : chunk.length);
      callback(null, chunk);
    },
  });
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

function validateRequestFraming(request: IncomingMessage): "valid" | "invalid" {
  const counts = new Map<string, string[]>();
  for (let index = 0; index < request.rawHeaders.length; index += 2) {
    const name = request.rawHeaders[index]?.toLowerCase();
    if (!name) continue;
    const value = request.rawHeaders[index + 1];
    if (value !== undefined) {
      counts.set(name, [...(counts.get(name) ?? []), value]);
    }
  }

  const contentLengths = counts.get("content-length") ?? [];
  const transferEncodings = counts.get("transfer-encoding") ?? [];
  if (transferEncodings.length > 0) {
    if (contentLengths.length > 0 || transferEncodings.length !== 1) {
      return "invalid";
    }
    if (transferEncodings[0]?.split(",").map((value) => value.trim().toLowerCase()).join(",") !== "chunked") {
      return "invalid";
    }
  }
  if (contentLengths.length > 1) {
    const normalized = contentLengths.map((value) => value.trim());
    if (normalized.some((value) => !/^(?:0|[1-9][0-9]*)$/.test(value)) ||
      new Set(normalized).size !== 1) {
      return "invalid";
    }
  }
  if (transferEncodings.length === 0 && contentLengths.length === 1 &&
    !/^(?:0|[1-9][0-9]*)$/.test(contentLengths[0]?.trim() ?? "")) {
    return "invalid";
  }
  if (counts.has("expect")) return "invalid";
  return "valid";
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
      options.testOnlyCreateConnection !== undefined ||
      options.testOnlyTlsTrustRoots !== undefined) &&
    configuration.mode !== "local-development"
  ) {
    throw new Error("Proxy test-only options require local-development mode");
  }
  const resolver = options.resolver ?? systemOriginAddressResolver;
  const logger = options.logger ?? defaultLogger();
  const initialConfiguration = parseProxyConfiguration(configuration);
  await options.cacheStorage?.initialize();
  if (
    initialConfiguration.routes.some((route) =>
      getProxyRouteCacheSettings(route).enabled,
    ) &&
    !options.cacheStorage
  ) {
    throw new ProxyConfigurationError(
      "Enabled proxy caching requires configured cache storage",
    );
  }

  const initialTls = await buildTlsSecureContexts(
    initialConfiguration.tlsCertificates,
    options.tlsCertificateLoader,
    options.testOnlyTlsTrustRoots,
  );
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
    tlsContextsByHostname: initialTls.contextsByHostname,
    tlsCertificates: initialTls.activeCertificates,
  };
  const originSelectionState = createOriginSelectionState();
  const temporaryOriginExclusions = new Map<string, number>();
  const inFlightByOrigin = new Map<string, number>();
  let activeRequests = 0;

  const requestHandler: http.RequestListener = (request, response) => {
      const requestSnapshot = activeSnapshot;
      const requestConfiguration = requestSnapshot.configuration;
      const requestId = randomUUID();
      const startedAt = Date.now();
      let route: ProxyRouteConfiguration | undefined;
      let originStartedAt: number | undefined;
      let originDurationMs: number | undefined;
      let statusCode = 0;
      let errorCategory = "none";
      let cacheStatus: ProxyAnalyticsCacheStatus = "BYPASS";
      let incomingBytes = 0;
      let outgoingBytes = 0;
      let finished = false;
      let analyticsRecorded = false;
      let analyticsResponseFinished = false;
      let analyticsResponseTimestampMs = 0;
      let analyticsCompletedStatusCode = 0;
      let analyticsProcessingLatencyMs = 0;
      let capturedRequestBody: Buffer | undefined;
      let counted = false;
      let releaseOriginSlot: (() => void) | undefined;
      let upstreamRequest: http.ClientRequest | undefined;
      let upstreamResponseStream: IncomingMessage | undefined;
      // Set once the upstream body has been fully received. Client aborts
      // after this point must not destroy the cache writer: the body is
      // already captured and only the publication commit remains.
      let upstreamBodyEnded = false;
      let cacheWriterSettled = false;
      let upstreamAgent: http.Agent | undefined;
      let requestTimeout: NodeJS.Timeout | undefined;
      let slowRequestTimeout: NodeJS.Timeout | undefined;
      let activeDdosPolicy: ReturnType<typeof getProxyRouteDdosProtection>;
      let ddosBytesRecorded = false;
      let activeBotPolicyId: string | undefined;
      let activeBotSourceKey: string | undefined;
      let activeBotBucketAt: Date | undefined;
      let botRateLimitPolicyId: string | undefined;
      let cacheFillLease: ProxyCacheFillLease | undefined;
      let cacheFillLeaseTimer: NodeJS.Timeout | undefined;
      let cacheFillLeaseReleased = false;
      let cacheFillLeaseRenewalActive = false;
      const releaseCacheFillLease = async (): Promise<void> => {
        if (!cacheFillLease || cacheFillLeaseReleased) return;
        cacheFillLeaseReleased = true;
        if (cacheFillLeaseTimer) {
          clearInterval(cacheFillLeaseTimer);
          cacheFillLeaseTimer = undefined;
        }
        try {
          await options.cacheStorage?.releaseFillLease?.(cacheFillLease);
        } catch (error) {
          logger.error("Distributed cache-fill lease release failed", {
            requestId,
            errorType: error instanceof Error ? error.name : "UnknownError",
          });
        }
      };
      const startCacheFillLeaseRenewal = (lease: ProxyCacheFillLease): void => {
        cacheFillLease = lease;
        cacheFillLeaseReleased = false;
        cacheFillLeaseTimer = setInterval(() => {
          if (cacheFillLeaseRenewalActive) return;
          cacheFillLeaseRenewalActive = true;
          void options.cacheStorage?.renewFillLease?.(lease)
            .then((renewed) => {
              if (!renewed && cacheFillLeaseTimer) {
                clearInterval(cacheFillLeaseTimer);
                cacheFillLeaseTimer = undefined;
              }
            })
            .catch((error: unknown) => {
              logger.error("Distributed cache-fill lease renewal failed", {
                requestId,
                errorType: error instanceof Error ? error.name : "UnknownError",
              });
            })
            .finally(() => {
              cacheFillLeaseRenewalActive = false;
            });
        }, 5_000);
        cacheFillLeaseTimer.unref();
      };
      const addOutgoingBytes = (bytes: number): void => {
        outgoingBytes += bytes;
      };
      let incomingBodyTracked = false;
      const countIncomingBytes = (chunk: Buffer): void => {
        incomingBytes += chunk.length;
      };
      const trackIncomingBody = (): void => {
        if (incomingBodyTracked) return;
        incomingBodyTracked = true;
        request.on("data", countIncomingBytes);
        const completeBody = (): void => {
          request.off("data", countIncomingBytes);
          if (slowRequestTimeout) {
            clearTimeout(slowRequestTimeout);
            slowRequestTimeout = undefined;
          }
          if (
            ddosBytesRecorded ||
            !activeDdosPolicy ||
            !options.ddosProtectionStorage?.recordRequestBytes
          ) return;
          ddosBytesRecorded = true;
          const bucketAt = new Date(
            Math.floor(startedAt / 10_000) * 10_000,
          );
          void options.ddosProtectionStorage.recordRequestBytes(
            activeDdosPolicy,
            bucketAt,
            incomingBytes,
          ).catch((error: unknown) => {
            logger.error("Proxy DDoS byte accounting failed safely", {
              requestId,
              errorType: error instanceof Error ? error.name : "UnknownError",
            });
          });
        };
        request.once("end", completeBody);
        request.once("aborted", completeBody);
      };
      const drainRequestBody = (): void => {
        trackIncomingBody();
        request.resume();
      };
      const responseCounter = createByteCounter(addOutgoingBytes);
      response.once("close", () => {
        if (response.writableEnded) return;
        // While a cache writer is still committing a fully received body,
        // the writer's finish/error handlers own lease release; releasing
        // here would let a peer node start a duplicate fill.
        if (upstreamBodyEnded && !cacheWriterSettled) return;
        void releaseCacheFillLease();
      });

      const recordAnalytics = (): void => {
        if (
          !analyticsResponseFinished ||
          analyticsRecorded ||
          !route?.applicationId ||
          !route.organizationId
        ) return;
        analyticsRecorded = true;
        try {
          options.analytics?.record({
            organizationId: route.organizationId,
            applicationId: route.applicationId,
            hostname: route.hostname,
            method: supportedMethods.has(request.method ?? "")
              ? request.method ?? "OTHER"
              : "OTHER",
            statusCode: analyticsCompletedStatusCode,
            cacheStatus,
            timestampMs: analyticsResponseTimestampMs,
            incomingBytes,
            outgoingBytes,
            originLatencyMs: originDurationMs ?? null,
            processingLatencyMs: analyticsProcessingLatencyMs,
          });
        } catch (error) {
          logger.error("Proxy analytics enqueue failed safely", {
            requestId,
            errorType: error instanceof Error ? error.name : "UnknownError",
          });
        }
      };

      const finish = (): void => {
        if (finished) return;
        finished = true;
        if (requestTimeout) clearTimeout(requestTimeout);
        if (slowRequestTimeout) clearTimeout(slowRequestTimeout);
        releaseOriginSlot?.();
        upstreamAgent?.destroy();
        if (counted) activeRequests -= 1;
        const completedStatusCode = statusCode || response.statusCode;
        const durationMs = Math.max(0, Date.now() - startedAt);
        if (route?.applicationId && route.organizationId && options.apiDiscovery) {
          try {
            const pathname = new URL(request.url ?? "/", "http://proxy.invalid").pathname;
            const requestContentType = request.headers["content-type"];
            const responseContentType = response.getHeader("content-type");
            const requestType = typeof requestContentType === "string" ? requestContentType : null;
            const responseType = typeof responseContentType === "string" ? responseContentType : null;
            const isApiTraffic =
              /^\/(?:api|v[0-9]+)(?:\/|$)/i.test(pathname) ||
              /(?:^|\/|\+)json(?:;|$)/i.test(requestType ?? "") ||
              /(?:^|\/|\+)json(?:;|$)/i.test(responseType ?? "");
            if (isApiTraffic) {
              const operations = route.apiSchemaOperations ?? [];
              const operation = operations.find((candidate) =>
                candidate.method === request.method && matchApiPath(candidate.path, pathname),
              ) ?? null;
              options.apiDiscovery.record({
                organizationId: route.organizationId,
                applicationId: route.applicationId,
                hostname: route.hostname,
                method: (request.method ?? "OTHER").slice(0, 10),
                routePattern: operation?.path ?? normalizeObservedRoute(pathname),
                requestContentType: requestType?.split(";", 1)[0]?.slice(0, 128) ?? null,
                responseContentType: responseType?.split(";", 1)[0]?.slice(0, 128) ?? null,
                statusCode: completedStatusCode,
                verifiedSchema: operation !== null,
              });
            }
          } catch (error) {
            logger.error("API discovery event could not be recorded", {
              requestId,
              errorType: error instanceof Error ? error.name : "UnknownError",
            });
          }
        }
        const apiSecurity = route ? getProxyRouteApiSecurity(route) : undefined;
        if (
          apiSecurity?.enabled &&
          (completedStatusCode === 401 || completedStatusCode === 403) &&
          options.apiSecurityEvents &&
          options.apiSecuritySecret &&
          request.socket.remoteAddress
        ) {
          try {
            const pathname = new URL(request.url ?? "/", "http://proxy.invalid").pathname;
            const operation = findApiOperation(apiSecurity, request.method ?? "", pathname);
            void options.apiSecurityEvents.record({
              organizationId: apiSecurity.organizationId,
              applicationId: apiSecurity.proxyApplicationId,
              policyId: apiSecurity.policyId,
              hostname: apiSecurity.hostname,
              endpointPattern: operation?.path ?? normalizeObservedRoute(pathname),
              category: "auth_failure",
              action: apiSecurity.mode,
              method: (request.method ?? "OTHER").slice(0, 10),
              sourceIdentityHash: apiSourceIdentityHash(
                request.socket.remoteAddress,
                options.apiSecuritySecret,
              ),
              windowMs: apiSecurity.authFailureWindowMs,
            }).catch((error: unknown) => {
              logger.error("API authentication failure event persistence failed safely", {
                requestId,
                errorType: error instanceof Error ? error.name : "UnknownError",
              });
            });
          } catch (error) {
            logger.error("API authentication failure could not be recorded", {
              requestId,
              errorType: error instanceof Error ? error.name : "UnknownError",
            });
          }
        }
        if (
          activeBotPolicyId &&
          activeBotSourceKey &&
          activeBotBucketAt &&
          options.botManagement
        ) {
          void options.botManagement.recordResponse(
            activeBotPolicyId,
            activeBotSourceKey,
            activeBotBucketAt,
            completedStatusCode,
          ).catch((error: unknown) => {
            logger.error("Proxy bot response signal persistence failed", {
              requestId,
              errorType: error instanceof Error ? error.name : "UnknownError",
            });
          });
        }
        const fields: Record<string, string | number | boolean> = {
          requestId,
          method: request.method ?? "UNKNOWN",
          statusCode: completedStatusCode,
          durationMs,
          errorCategory,
        };
        if (route) fields.hostname = route.hostname;
        if (originDurationMs !== undefined) {
          fields.originDurationMs = originDurationMs;
        }
        logger.info("Proxy request completed", fields);
        analyticsResponseFinished = true;
        analyticsResponseTimestampMs = Date.now();
        analyticsCompletedStatusCode = completedStatusCode;
        analyticsProcessingLatencyMs = durationMs;
        if (request.readableEnded || request.destroyed || !incomingBodyTracked) {
          recordAnalytics();
        } else {
          request.once("end", recordAnalytics);
          request.once("aborted", recordAnalytics);
          request.once("close", recordAnalytics);
        }
      };

      response.setHeader("x-request-id", requestId);
      response.setHeader("x-cache", "BYPASS");
      response.once("finish", finish);
      response.once("close", () => {
        // A client that received the complete body (content-length
        // satisfied) may close its socket before this response finishes
        // flushing through the cache writer. That is not a disconnect
        // failure: the upstream body is already captured and the writer
        // must be allowed to commit.
        if (!response.writableEnded && !upstreamBodyEnded) {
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
        sendProxyError(response, requestId, statusCode, "proxy_busy", addOutgoingBytes);
        return;
      }
      activeRequests += 1;
      counted = true;

      void (async () => {
        if (validateRequestFraming(request) !== "valid") {
          statusCode = 400;
          errorCategory = "invalid_request_framing";
          sendProxyError(response, requestId, statusCode, "invalid_request", addOutgoingBytes);
          drainRequestBody();
          return;
        }
        const host = routeHostname(request);
        if ("error" in host) {
          statusCode = 400;
          errorCategory = "invalid_host";
          sendProxyError(response, requestId, statusCode, "invalid_host", addOutgoingBytes);
          drainRequestBody();
          return;
        }
        const selectedRoute = requestSnapshot.routes.get(host.hostname);
        route = selectedRoute;
        if (!selectedRoute) {
          statusCode = 421;
          errorCategory = "unknown_hostname";
          sendProxyError(response, requestId, statusCode, "unknown_hostname", addOutgoingBytes);
          drainRequestBody();
          return;
        }
        if (!selectedRoute.enabled) {
          statusCode = 503;
          errorCategory = "route_disabled";
          sendProxyError(response, requestId, statusCode, "route_disabled", addOutgoingBytes);
          drainRequestBody();
          return;
        }
        if (
          requestSnapshot.routingByHostname.get(host.hostname)
            ?.hostnameEligible === false
        ) {
          statusCode = 503;
          errorCategory = "hostname_ineligible";
          sendProxyError(response, requestId, statusCode, "route_unavailable", addOutgoingBytes);
          drainRequestBody();
          return;
        }
        const requestTarget = validRequestTarget(request.url);
        if (!requestTarget) {
          statusCode = 400;
          errorCategory = "invalid_request_target";
          sendProxyError(response, requestId, statusCode, "invalid_request", addOutgoingBytes);
          drainRequestBody();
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
            addOutgoingBytes,
          );
          drainRequestBody();
          return;
        }

        const normalizedRequestPath = (requestTarget.split("?", 1)[0] || "/").slice(0, 512);
        const ddosPolicy = getProxyRouteDdosProtection(selectedRoute);
        if (ddosPolicy?.enabled) {
          activeDdosPolicy = ddosPolicy;
          trackIncomingBody();
          if (!options.ddosProtectionStorage) {
            statusCode = 503;
            errorCategory = "ddos_protection_unavailable";
            sendProxyError(response, requestId, statusCode, "protection_unavailable", addOutgoingBytes);
            drainRequestBody();
            return;
          }
          const sourceIp = request.socket.remoteAddress;
          if (!sourceIp) {
            statusCode = 503;
            errorCategory = "ddos_identity_unavailable";
            sendProxyError(response, requestId, statusCode, "protection_unavailable", addOutgoingBytes);
            drainRequestBody();
            return;
          }
          try {
            const decision = await options.ddosProtectionStorage.inspect(
              ddosPolicy,
              {
                sourceIp,
                normalizedPath: normalizedRequestPath,
                incomingBytes: 0,
                correlationId: requestId,
                method: request.method ?? "OTHER",
                userAgent: typeof request.headers["user-agent"] === "string"
                  ? request.headers["user-agent"].slice(0, 512)
                  : "",
                headerNames: request.rawHeaders
                  .filter((_value, index) => index % 2 === 0)
                  .slice(0, 100)
                  .map((name) => name.toLowerCase()),
                now: new Date(startedAt),
              },
            );
            await options.ddosProtectionStorage.maybeCleanup?.(new Date());
            if (decision.action === "THROTTLE" || decision.action === "BLOCK") {
              const blockedStatus = decision.action === "THROTTLE" ? 429 : 403;
              statusCode = blockedStatus;
              errorCategory = `ddos_${decision.category?.toLowerCase() ?? "mitigated"}`;
              if (decision.action === "THROTTLE") {
                response.setHeader(
                  "Retry-After",
                  String(Math.max(1, decision.retryAfterSeconds ?? 1)),
                );
              }
              sendProxyError(
                response,
                requestId,
                blockedStatus,
                decision.action === "THROTTLE" ? "temporarily_throttled" : "request_blocked",
                addOutgoingBytes,
              );
              drainRequestBody();
              return;
            }
          } catch (error) {
            logger.error("Proxy DDoS protection failed closed", {
              requestId,
              errorType: error instanceof Error ? error.name : "UnknownError",
            });
            statusCode = 503;
            errorCategory = "ddos_protection_unavailable";
            sendProxyError(response, requestId, statusCode, "protection_unavailable", addOutgoingBytes);
            if (!request.readableEnded) drainRequestBody();
            return;
          }

          const transferEncoding = request.headers["transfer-encoding"];
          const hasRequestBody = (contentLength ?? 0) > 0 ||
            (typeof transferEncoding === "string" &&
              transferEncoding.toLowerCase().includes("chunked"));
          if (hasRequestBody && !request.readableEnded) {
            const slowTimeoutMs = ddosPolicy.slowRequestTimeoutMs ?? 30_000;
            slowRequestTimeout = setTimeout(() => {
              slowRequestTimeout = undefined;
              if (finished || request.readableEnded || response.writableEnded) return;
              const slowAction = ddosPolicy.emergencyMode
                ? "BLOCK"
                : ddosPolicy.mitigationAction;
              if (slowAction !== "LOG") {
                request.pause();
                upstreamRequest?.destroy();
                upstreamResponseStream?.destroy();
                statusCode = slowAction === "THROTTLE" ? 429 : 403;
                errorCategory = "ddos_slow_request";
                response.setHeader("Connection", "close");
                response.shouldKeepAlive = false;
                if (slowAction === "THROTTLE") {
                  response.setHeader(
                    "Retry-After",
                    String(ddosPolicy.mitigationDurationSeconds),
                  );
                }
                sendProxyError(
                  response,
                  requestId,
                  statusCode,
                  slowAction === "THROTTLE"
                    ? "temporarily_throttled"
                    : "request_blocked",
                  addOutgoingBytes,
                );
              }
              const recordSlowRequest =
                options.ddosProtectionStorage?.recordSlowRequest;
              if (!recordSlowRequest) {
                logger.error("Proxy DDoS slow-request recorder unavailable", {
                  requestId,
                  errorType: "StorageCapabilityUnavailable",
                });
                if (!response.writableEnded) {
                  response.setHeader("Connection", "close");
                  response.shouldKeepAlive = false;
                  statusCode = 503;
                  errorCategory = "ddos_protection_unavailable";
                  sendProxyError(
                    response,
                    requestId,
                    statusCode,
                    "protection_unavailable",
                    addOutgoingBytes,
                  );
                }
                return;
              }
              void recordSlowRequest.call(options.ddosProtectionStorage, ddosPolicy, {
                sourceIp,
                correlationId: requestId,
                durationMs: Math.max(0, Date.now() - startedAt),
                now: new Date(),
              }).catch((error: unknown) => {
                logger.error("Proxy slow-request event persistence failed safely", {
                  requestId,
                  errorType: error instanceof Error ? error.name : "UnknownError",
                });
              });
            }, slowTimeoutMs);
            slowRequestTimeout.unref();
          }
        }

        const botPolicy = getProxyRouteBotManagement(selectedRoute);
        if (botPolicy?.enabled) {
          if (!options.botManagement) {
            statusCode = 503;
            errorCategory = "bot_management_unavailable";
            sendProxyError(response, requestId, statusCode, "protection_unavailable", addOutgoingBytes);
            drainRequestBody();
            return;
          }
          const sourceIp = request.socket.remoteAddress;
          if (!sourceIp) {
            statusCode = 503;
            errorCategory = "bot_identity_unavailable";
            sendProxyError(response, requestId, statusCode, "protection_unavailable", addOutgoingBytes);
            drainRequestBody();
            return;
          }
          try {
            const decision = await options.botManagement.inspect(botPolicy, {
              sourceIp,
              hostname: selectedRoute.hostname,
              method: request.method ?? "OTHER",
              normalizedPath: normalizedRequestPath.slice(0, 512),
              userAgent: requestHeaderValue(request.headers, "user-agent").slice(0, 512),
              accept: requestHeaderValue(request.headers, "accept").slice(0, 256),
              acceptLanguage: requestHeaderValue(request.headers, "accept-language").slice(0, 128),
              secFetchDest: requestHeaderValue(request.headers, "sec-fetch-dest").slice(0, 64),
              secFetchMode: requestHeaderValue(request.headers, "sec-fetch-mode").slice(0, 64),
              secFetchSite: requestHeaderValue(request.headers, "sec-fetch-site").slice(0, 64),
              secChUa: requestHeaderValue(request.headers, "sec-ch-ua").slice(0, 256),
              hasCookie: request.headers.cookie !== undefined,
              hasReferer: request.headers.referer !== undefined,
              correlationId: requestId,
              now: new Date(startedAt),
            });
            activeBotPolicyId = botPolicy.id;
            activeBotSourceKey = decision.sourceKey;
            activeBotBucketAt = decision.bucketAt;
            if (decision.action === "BLOCK") {
              statusCode = 403;
              errorCategory = "bot_blocked";
              sendProxyError(response, requestId, statusCode, "request_blocked", addOutgoingBytes);
              drainRequestBody();
              return;
            }
            if (decision.action === "RATE_LIMIT") {
              const rateLimitPolicy = getProxyRouteRateLimits(selectedRoute).find(
                (policy) => policy.id === decision.rateLimitPolicyId,
              );
              if (
                !options.rateLimitStorage ||
                !options.rateLimitSecret ||
                !rateLimitPolicy ||
                rateLimitPolicy.action !== "BLOCK" ||
                rateLimitPolicy.scopeTypes.length !== 1 ||
                rateLimitPolicy.scopeTypes[0] !== "SOURCE_IP" ||
                rateLimitPolicy.hostname !== null &&
                  rateLimitPolicy.hostname !== selectedRoute.hostname ||
                rateLimitPolicy.endpointPattern !== null ||
                rateLimitPolicy.methods.length !== 0
              ) {
                statusCode = 503;
                errorCategory = "bot_rate_limit_unavailable";
                sendProxyError(response, requestId, statusCode, "protection_unavailable", addOutgoingBytes);
                drainRequestBody();
                return;
              }
              const rateLimitDecision = await evaluateRateLimit(
                rateLimitPolicy,
                {
                  sourceIp,
                  organizationId: botPolicy.organizationId,
                  applicationId: botPolicy.proxyApplicationId,
                  hostname: selectedRoute.hostname,
                  endpoint: normalizeRateLimitEventPath(
                    rateLimitPolicy.endpointPattern ?? normalizedRequestPath,
                  ),
                },
                options.rateLimitSecret,
                options.rateLimitStorage,
              );
              if (!rateLimitDecision) {
                throw new Error("Bot rate-limit policy could not derive an identity");
              }
              botRateLimitPolicyId = rateLimitPolicy.id;
              await options.rateLimitStorage.maybeCleanup?.(new Date(), 86_400_000);
              const resetSeconds = Math.max(
                0,
                Math.ceil((rateLimitDecision.resetAt.getTime() - Date.now()) / 1000),
              );
              response.setHeader("RateLimit-Limit", String(rateLimitDecision.limit));
              response.setHeader("RateLimit-Remaining", String(rateLimitDecision.remaining));
              response.setHeader("RateLimit-Reset", String(resetSeconds));
              if (!rateLimitDecision.allowed) {
                try {
                  await options.rateLimitEvents?.record({
                    organizationId: rateLimitPolicy.organizationId,
                    applicationId: botPolicy.proxyApplicationId,
                    policyId: rateLimitPolicy.id,
                    policyVersion: rateLimitPolicy.version,
                    hostname: selectedRoute.hostname,
                    scopeType: rateLimitDecision.scopeType,
                    action: rateLimitPolicy.action,
                    enforcementSource: "BOT_MANAGEMENT",
                    endpoint: normalizedRequestPath,
                    method: request.method ?? "OTHER",
                    correlationId: requestId,
                    limit: rateLimitDecision.limit,
                    remaining: rateLimitDecision.remaining,
                  });
                } catch (error) {
                  logger.error("Bot rate-limit event persistence failed safely", {
                    requestId,
                    errorType: error instanceof Error ? error.name : "UnknownError",
                  });
                }
                statusCode = 429;
                errorCategory = "bot_rate_limited";
                response.setHeader(
                  "Retry-After",
                  String(Math.max(
                    1,
                    Math.ceil((rateLimitDecision.retryAfterAt.getTime() - Date.now()) / 1000),
                  )),
                );
                sendProxyError(response, requestId, statusCode, "rate_limited", addOutgoingBytes);
                drainRequestBody();
                return;
              }
            }
          } catch (error) {
            logger.error("Proxy bot management failed closed", {
              requestId,
              errorType: error instanceof Error ? error.name : "UnknownError",
            });
            statusCode = 503;
            errorCategory = "bot_management_unavailable";
            sendProxyError(response, requestId, statusCode, "protection_unavailable", addOutgoingBytes);
            drainRequestBody();
            return;
          }
        }

        if (!supportedMethods.has(request.method ?? "")) {
          statusCode = 405;
          errorCategory = "unsupported_method";
          response.setHeader("allow", [...supportedMethods].join(", "));
          sendProxyError(response, requestId, statusCode, "method_not_allowed", addOutgoingBytes);
          drainRequestBody();
          return;
        }

        const normalizedRateLimitPath = normalizedRequestPath;
        for (const policy of getProxyRouteRateLimits(selectedRoute)) {
          if (policy.id === botRateLimitPolicyId) continue;
          if (policy.methods.length > 0 && !policy.methods.includes(request.method ?? "")) continue;
          if (policy.endpointPattern && policy.endpointPattern !== normalizedRateLimitPath) continue;
          if (!options.rateLimitStorage || !options.rateLimitSecret) {
            statusCode = 503;
            errorCategory = "rate_limit_unavailable";
            sendProxyError(response, requestId, statusCode, "rate_limit_unavailable", addOutgoingBytes);
            drainRequestBody();
            return;
          }
          try {
            const decision = await evaluateRateLimit(
              policy,
              {
                ...(typeof request.socket.remoteAddress === "string"
                  ? { sourceIp: request.socket.remoteAddress }
                  : {}),
                organizationId: selectedRoute.organizationId ?? policy.organizationId,
                ...(selectedRoute.applicationId ? { applicationId: selectedRoute.applicationId } : {}),
                hostname: selectedRoute.hostname,
                endpoint: normalizeRateLimitEventPath(policy.endpointPattern ?? normalizedRateLimitPath),
              },
              options.rateLimitSecret,
              options.rateLimitStorage,
            );
            if (!decision) continue;
            await options.rateLimitStorage.maybeCleanup?.(new Date(), 86_400_000);
            const resetSeconds = Math.max(0, Math.ceil((decision.resetAt.getTime() - Date.now()) / 1000));
            response.setHeader("RateLimit-Limit", String(decision.limit));
            response.setHeader("RateLimit-Remaining", String(decision.remaining));
            response.setHeader("RateLimit-Reset", String(resetSeconds));
            if (!decision.allowed) {
              try {
                await options.rateLimitEvents?.record({
                  organizationId: policy.organizationId,
                  applicationId: selectedRoute.applicationId ?? policy.proxyApplicationId,
                  policyId: policy.id,
                  policyVersion: policy.version,
                  hostname: selectedRoute.hostname,
                  scopeType: decision.scopeType,
                  action: policy.action,
                  enforcementSource: "RATE_LIMIT_POLICY",
                  endpoint: normalizedRateLimitPath,
                  method: request.method ?? "OTHER",
                  correlationId: requestId,
                  limit: decision.limit,
                  remaining: decision.remaining,
                });
              } catch (error) {
                logger.error("Proxy rate-limit event persistence failed safely", {
                  requestId,
                  errorType: error instanceof Error ? error.name : "UnknownError",
                });
              }
              if (policy.action === "BLOCK") {
                statusCode = 429;
                errorCategory = "rate_limited";
                const retryAfterSeconds = Math.max(1, Math.ceil((decision.retryAfterAt.getTime() - Date.now()) / 1000));
                response.setHeader("Retry-After", String(retryAfterSeconds));
                sendProxyError(response, requestId, statusCode, "rate_limited", addOutgoingBytes);
                if (!request.readableEnded) drainRequestBody();
                return;
              }
            }
          } catch (error) {
            logger.error("Proxy rate-limit enforcement failed closed", {
              requestId,
              errorType: error instanceof Error ? error.name : "UnknownError",
            });
            statusCode = 503;
            errorCategory = "rate_limit_unavailable";
            sendProxyError(response, requestId, statusCode, "rate_limit_unavailable", addOutgoingBytes);
            if (!request.readableEnded) drainRequestBody();
            return;
          }
        }

        const wafSettings = getProxyRouteWafSettings(selectedRoute);
        if (wafSettings.enabled) {
          const canInspectBody =
            ["POST", "PUT", "PATCH"].includes(request.method ?? "") &&
            (contentLength === null || contentLength > 0);
          if (canInspectBody) {
            const chunks: Buffer[] = [];
            let receivedBytes = 0;
            const bodyCollected = await new Promise<"collected" | "too_large" | "aborted">(
              (resolveBody) => {
                let settled = false;
                const finish = (value: "collected" | "too_large" | "aborted"): void => {
                  if (settled) return;
                  settled = true;
                  resolveBody(value);
                };
                request.on("data", (chunk: Buffer) => {
                  receivedBytes += chunk.length;
                  if (receivedBytes > wafSettings.maxInspectionBodyBytes) {
                    chunks.length = 0;
                    finish("too_large");
                    return;
                  }
                  chunks.push(Buffer.from(chunk));
                });
                request.once("end", () => finish("collected"));
                request.once("aborted", () => finish("aborted"));
              },
            );
            if (bodyCollected === "too_large") {
              statusCode = 413;
              errorCategory = "waf_body_too_large";
              sendProxyError(response, requestId, statusCode, "request_body_too_large", addOutgoingBytes);
              drainRequestBody();
              return;
            }
            if (bodyCollected === "aborted") {
              statusCode = 400;
              errorCategory = "client_disconnected";
              drainRequestBody();
              return;
            }
            capturedRequestBody = Buffer.concat(chunks, Math.min(receivedBytes, wafSettings.maxInspectionBodyBytes));
          }

          const correlationId = safeWafCorrelationId(
            typeof request.headers["x-correlation-id"] === "string"
              ? request.headers["x-correlation-id"]
              : undefined,
          );
          const normalizedPath = normalizeRateLimitEventPath(
            (requestTarget.split("?", 1)[0] || "/").slice(0, 2_048),
          );
          const decision = inspectWafRequest(
            {
              enabled: wafSettings.enabled,
              maxInspectionBodyBytes: wafSettings.maxInspectionBodyBytes,
              rules: wafSettings.rules,
            },
            {
              method: request.method ?? "UNKNOWN",
              requestTarget,
              headers: request.headers,
              body: capturedRequestBody?.toString("utf8").slice(0, wafSettings.maxInspectionBodyBytes),
              sourceIp: typeof request.socket.remoteAddress === "string"
                ? request.socket.remoteAddress
                : undefined,
              correlationId,
            },
          );
          if (decision.action !== "ALLOW") {
            try {
              const sourceIpHash = request.socket.remoteAddress
                ? createHash("sha256").update(request.socket.remoteAddress).digest("hex")
                : null;
              options.wafEvents?.record({
                organizationId: selectedRoute.organizationId!,
                applicationId: selectedRoute.applicationId!,
                hostname: selectedRoute.hostname,
                decision,
                method: supportedMethods.has(request.method ?? "")
                  ? request.method!
                  : "OTHER",
                normalizedPath,
                sourceIpHash,
              });
            } catch (error) {
              logger.error("Proxy WAF event persistence failed safely", {
                requestId,
                errorType: error instanceof Error ? error.name : "UnknownError",
              });
            }
          }
          if (decision.action === "BLOCK") {
            statusCode = 403;
            errorCategory = "waf_blocked";
            sendProxyError(response, requestId, statusCode, "waf_blocked", addOutgoingBytes);
            if (!request.readableEnded) drainRequestBody();
            return;
          }
        }

        const firewallSettings = getProxyRouteFirewall(selectedRoute);
        if (firewallSettings?.enabled) {
          const sourceIp = request.socket.remoteAddress;
          if (!sourceIp) {
            statusCode = 503;
            errorCategory = "firewall_identity_unavailable";
            sendProxyError(response, requestId, statusCode, "protection_unavailable", addOutgoingBytes);
            drainRequestBody();
            return;
          }
          try {
            const decision = evaluateFirewall(firewallSettings, sourceIp, new Date());
            if (
              options.firewallEvents &&
              (decision.ruleId !== null || decision.action !== "ALLOW")
            ) {
              if (!options.firewallSecret) {
                throw new Error("firewall_event_identity_secret_unavailable");
              }
              const normalizedSource = normalizeFirewallNetwork(sourceIp).value;
              const sourceIdentityHash = createHmac(
                "sha256",
                options.firewallSecret,
              )
                .update("novaedge:firewall:source:v1\0")
                .update(normalizedSource)
                .digest("hex");
              options.firewallEvents.record({
                organizationId: firewallSettings.organizationId,
                applicationId: firewallSettings.proxyApplicationId,
                policyId: decision.policyId,
                hostname: selectedRoute.hostname,
                ruleId: decision.ruleId,
                policyVersion: decision.policyVersion,
                action: decision.action,
                sourceIdentityHash,
                ipFamily: decision.sourceFamily,
                matchedNetwork: decision.matchedNetwork,
                method: (request.method ?? "OTHER").slice(0, 10),
                normalizedPath: normalizedRequestPath.slice(0, 512),
                correlationId: requestId.slice(0, 100),
              });
            }
            if (decision.action === "BLOCK") {
              statusCode = 403;
              errorCategory = "firewall_blocked";
              sendProxyError(response, requestId, statusCode, "firewall_blocked", addOutgoingBytes);
              drainRequestBody();
              return;
            }
          } catch (error) {
            logger.error("Proxy firewall enforcement failed closed", {
              requestId,
              errorType: error instanceof Error ? error.name : "UnknownError",
            });
            statusCode = 503;
            errorCategory = "firewall_unavailable";
            sendProxyError(response, requestId, statusCode, "protection_unavailable", addOutgoingBytes);
            drainRequestBody();
            return;
          }
        }

        const apiSecurity = getProxyRouteApiSecurity(selectedRoute);
        if (apiSecurity?.enabled) {
          const method = request.method ?? "UNKNOWN";
          const pathname = new URL(requestTarget, "http://proxy.invalid").pathname;
          const parsedTarget = new URL(requestTarget, "http://proxy.invalid");
          const operation = findApiOperation(apiSecurity, method, pathname);
          const sourceIp = request.socket.remoteAddress;
          const sourceIdentityHash = sourceIp && options.apiSecuritySecret
            ? apiSourceIdentityHash(sourceIp, options.apiSecuritySecret)
            : null;
          const hasRequestBody = (contentLength ?? 0) > 0 ||
            request.headers["transfer-encoding"] !== undefined;
          const canInspectBody = operation !== null &&
            (operation.requestBodyRequired || operation.requestBodySchema !== null ||
              operation.requestContentTypes.length > 0) &&
            !capturedRequestBody &&
            hasRequestBody;
          const mustCaptureForLimit = operation !== null &&
            apiSecurity.mode === "ENFORCE" &&
            !capturedRequestBody &&
            hasRequestBody;
          let apiBodyTooLarge = contentLength !== null &&
            contentLength > apiSecurity.maxRequestBodyBytes;
          const shouldCaptureBody = (canInspectBody || mustCaptureForLimit) &&
            ((contentLength !== null && contentLength <= apiSecurity.maxRequestBodyBytes) ||
              (contentLength === null && apiSecurity.mode === "ENFORCE"));
          if (shouldCaptureBody) {
            const chunks: Buffer[] = [];
            let receivedBytes = 0;
            const bodyCollected = await new Promise<"collected" | "too_large" | "aborted">(
              (resolveBody) => {
                let settled = false;
                const finish = (value: "collected" | "too_large" | "aborted"): void => {
                  if (settled) return;
                  settled = true;
                  resolveBody(value);
                };
                request.on("data", (chunk: Buffer) => {
                  receivedBytes += chunk.length;
                  if (receivedBytes > apiSecurity.maxRequestBodyBytes) {
                    chunks.length = 0;
                    finish("too_large");
                    return;
                  }
                  chunks.push(Buffer.from(chunk));
                });
                request.once("end", () => finish("collected"));
                request.once("aborted", () => finish("aborted"));
              },
            );
            if (bodyCollected === "aborted") {
              statusCode = 400;
              errorCategory = "client_disconnected";
              drainRequestBody();
              return;
            }
            if (bodyCollected === "collected") {
              capturedRequestBody = Buffer.concat(chunks, receivedBytes);
            } else {
              apiBodyTooLarge = true;
              if (apiSecurity.mode === "ENFORCE") {
                statusCode = 413;
                errorCategory = "api_request_body_too_large";
                sendProxyError(response, requestId, statusCode, "request_body_too_large", addOutgoingBytes);
                if (!request.readableEnded) drainRequestBody();
                return;
              }
            }
          }

          const validation = validateApiRequest(
            apiSecurity,
            method,
            pathname,
            parsedTarget.searchParams,
            request.headers,
            capturedRequestBody,
          );
          const eventBase = {
            organizationId: apiSecurity.organizationId,
            applicationId: apiSecurity.proxyApplicationId,
            policyId: apiSecurity.policyId,
            hostname: apiSecurity.hostname,
            endpointPattern: operation?.path ?? normalizeObservedRoute(pathname),
            action: apiSecurity.mode,
            method: method.slice(0, 10),
            sourceIdentityHash: sourceIdentityHash ?? "",
          } as const;
          if (
            apiSecurity.mode === "ENFORCE" &&
            (!options.apiSecurityEvents || !sourceIdentityHash)
          ) {
            statusCode = 503;
            errorCategory = "api_security_storage_unavailable";
            sendProxyError(response, requestId, statusCode, "protection_unavailable", addOutgoingBytes);
            drainRequestBody();
            return;
          }
          if (options.apiSecurityEvents && sourceIdentityHash) {
            try {
              await options.apiSecurityEvents.record({
                ...eventBase,
                category: "endpoint_access",
                windowMs: apiSecurity.endpointWindowMs,
              });
              const endpointCount = apiSecurity.mode === "ENFORCE"
                ? await options.apiSecurityEvents.count({
                  policyId: apiSecurity.policyId,
                  hostname: apiSecurity.hostname,
                  endpointPattern: eventBase.endpointPattern,
                  category: "endpoint_access",
                  sourceIdentityHash,
                  windowMs: apiSecurity.endpointWindowMs,
                })
                : 0;
              if (
                apiSecurity.mode === "ENFORCE" &&
                endpointCount > apiSecurity.endpointRequestThreshold
              ) {
                statusCode = 429;
                errorCategory = "api_endpoint_threshold";
                response.setHeader("Retry-After", String(Math.max(1, Math.ceil(apiSecurity.endpointWindowMs / 1000))));
                sendProxyError(response, requestId, statusCode, "api_request_limited", addOutgoingBytes);
                if (!request.readableEnded) drainRequestBody();
                return;
              }
              const authFailures = await options.apiSecurityEvents.count({
                policyId: apiSecurity.policyId,
                hostname: apiSecurity.hostname,
                endpointPattern: eventBase.endpointPattern,
                category: "auth_failure",
                sourceIdentityHash,
                windowMs: apiSecurity.authFailureWindowMs,
              });
              if (
                apiSecurity.mode === "ENFORCE" &&
                authFailures >= apiSecurity.authFailureThreshold
              ) {
                statusCode = 429;
                errorCategory = "api_auth_failure_threshold";
                response.setHeader("Retry-After", String(Math.max(1, Math.ceil(apiSecurity.authFailureWindowMs / 1000))));
                sendProxyError(response, requestId, statusCode, "api_request_limited", addOutgoingBytes);
                if (!request.readableEnded) drainRequestBody();
                return;
              }
            } catch (error) {
              logger.error("API abuse state lookup failed", {
                requestId,
                errorType: error instanceof Error ? error.name : "UnknownError",
              });
              if (apiSecurity.mode === "ENFORCE") {
                statusCode = 503;
                errorCategory = "api_security_storage_unavailable";
                sendProxyError(response, requestId, statusCode, "protection_unavailable", addOutgoingBytes);
                if (!request.readableEnded) drainRequestBody();
                return;
              }
            }
          }
          if (!validation.valid || apiBodyTooLarge) {
            let invalidRequestCount = 0;
            if (options.apiSecurityEvents && sourceIdentityHash) {
              try {
                await options.apiSecurityEvents.record({
                  ...eventBase,
                  category: apiBodyTooLarge ? "request_body_too_large" : "invalid_schema_request",
                  windowMs: apiSecurity.invalidRequestWindowMs,
                });
                invalidRequestCount = await options.apiSecurityEvents.count({
                  policyId: apiSecurity.policyId,
                  hostname: apiSecurity.hostname,
                  endpointPattern: eventBase.endpointPattern,
                  category: apiBodyTooLarge ? "request_body_too_large" : "invalid_schema_request",
                  sourceIdentityHash,
                  windowMs: apiSecurity.invalidRequestWindowMs,
                });
                if (apiBodyTooLarge) {
                  invalidRequestCount += await options.apiSecurityEvents.count({
                    policyId: apiSecurity.policyId,
                    hostname: apiSecurity.hostname,
                    endpointPattern: eventBase.endpointPattern,
                    category: "invalid_schema_request",
                    sourceIdentityHash,
                    windowMs: apiSecurity.invalidRequestWindowMs,
                  });
                } else {
                  invalidRequestCount += await options.apiSecurityEvents.count({
                    policyId: apiSecurity.policyId,
                    hostname: apiSecurity.hostname,
                    endpointPattern: eventBase.endpointPattern,
                    category: "request_body_too_large",
                    sourceIdentityHash,
                    windowMs: apiSecurity.invalidRequestWindowMs,
                  });
                }
              } catch (error) {
                logger.error("API schema violation event persistence failed safely", {
                  requestId,
                  errorType: error instanceof Error ? error.name : "UnknownError",
                });
                if (apiSecurity.mode === "ENFORCE") {
                  statusCode = 503;
                  errorCategory = "api_security_storage_unavailable";
                  sendProxyError(response, requestId, statusCode, "protection_unavailable", addOutgoingBytes);
                  if (!request.readableEnded) drainRequestBody();
                  return;
                }
              }
            }
            if (apiSecurity.mode === "ENFORCE") {
              if (invalidRequestCount >= apiSecurity.invalidRequestThreshold) {
                statusCode = 429;
                errorCategory = "api_invalid_request_threshold";
                response.setHeader("Retry-After", String(Math.max(1, Math.ceil(apiSecurity.invalidRequestWindowMs / 1000))));
                sendProxyError(response, requestId, statusCode, "api_request_limited", addOutgoingBytes);
                if (!request.readableEnded) drainRequestBody();
                return;
              }
              statusCode = apiBodyTooLarge || validation.reason === "request_body_too_large" ? 413 : 400;
              errorCategory = "api_schema_violation";
              sendProxyError(response, requestId, statusCode, "api_schema_violation", addOutgoingBytes);
              if (!request.readableEnded) drainRequestBody();
              return;
            }
          }
          if (apiSecurity.expensivePathPrefixes.some((prefix) => pathname.startsWith(prefix))) {
            if (options.apiSecurityEvents && sourceIdentityHash) {
              void options.apiSecurityEvents.record({
                ...eventBase,
                category: "expensive_endpoint",
                windowMs: apiSecurity.endpointWindowMs,
              }).catch((error: unknown) => {
                logger.error("API expensive endpoint event persistence failed safely", {
                  requestId,
                  errorType: error instanceof Error ? error.name : "UnknownError",
                });
              });
            }
          }
        }

        const bodyIsEmpty =
          request.headers["transfer-encoding"] === undefined &&
          (contentLength === null || contentLength === 0);
        const cacheSettings = getProxyRouteCacheSettings(selectedRoute);
        const cacheScope: ProxyCacheScope | null =
          selectedRoute.applicationId && selectedRoute.organizationId
            ? {
              applicationId: selectedRoute.applicationId,
              organizationId: selectedRoute.organizationId,
              hostname: selectedRoute.hostname,
            }
            : null;
        const cacheKeyTarget = cacheSettings.queryStringMode === "IGNORE_ALL"
          ? (requestTarget.includes("?")
            ? requestTarget.slice(0, requestTarget.indexOf("?")) || "/"
            : requestTarget)
          : requestTarget;
        const cacheMethod = request.method === "GET" || request.method === "HEAD";
        const cacheRequestEligible =
          cacheSettings.enabled &&
          cacheScope !== null &&
          options.cacheStorage !== undefined &&
          cacheMethod &&
          bodyIsEmpty &&
          !requestMustBypassCache(request.headers) &&
          !requestMatchesCacheBypassRule(requestTarget, cacheSettings);
        let cacheResponseStatus: "MISS" | "EXPIRED" | "BYPASS" | "REVALIDATED" = "BYPASS";
        let canStoreCacheResponse = false;
        let cacheWriteGeneration: string | undefined;
        let revalidationCandidate:
          | {
            readonly entry: NonNullable<Awaited<ReturnType<ProxyCacheStorageBackend["lookup"]>>["entry"]>;
            readonly bodyPath: string;
          }
          | undefined;
        if (cacheRequestEligible && cacheScope && options.cacheStorage) {
          try {
            let lookup = await options.cacheStorage.lookup(
              cacheScope,
              cacheKeyTarget,
              request.headers,
              cacheSettings.maxTtlSeconds,
            );
            if (lookup.kind !== "hit") {
              cacheResponseStatus = lookup.kind === "expired" ? "EXPIRED" : "MISS";
              cacheStatus = cacheResponseStatus;
              canStoreCacheResponse = true;
              cacheWriteGeneration = lookup.generation;
              if (
                lookup.kind === "expired" &&
                request.method === "GET" &&
                lookup.entry &&
                lookup.bodyPath &&
                (lookup.entry.headers.etag !== undefined ||
                  lookup.entry.headers["last-modified"] !== undefined)
              ) {
                revalidationCandidate = {
                  entry: lookup.entry,
                  bodyPath: lookup.bodyPath,
                };
              }
            }
            if (
              lookup.kind !== "hit" &&
              options.cacheStorage.coordinateFill
            ) {
              const coordination = await options.cacheStorage.coordinateFill(
                cacheScope,
                cacheKeyTarget,
                request.headers,
                cacheSettings.maxTtlSeconds,
              );
              if (coordination.kind === "hit") {
                lookup = coordination.lookup;
                revalidationCandidate = undefined;
              } else if (coordination.kind === "owner") {
                startCacheFillLeaseRenewal(coordination.lease);
                cacheWriteGeneration = coordination.lease.generation;
                cacheResponseStatus = lookup.kind === "expired" ? "EXPIRED" : "MISS";
                cacheStatus = cacheResponseStatus;
              } else {
                canStoreCacheResponse = false;
                revalidationCandidate = undefined;
                cacheResponseStatus = "BYPASS";
                cacheStatus = "BYPASS";
              }
            }
            if (lookup.kind === "hit" && lookup.entry && lookup.bodyPath) {
              let cachedBody: Awaited<ReturnType<ProxyCacheStorageBackend["openBody"]>> | null =
                null;
              if (request.method !== "HEAD") {
                try {
                  cachedBody = await options.cacheStorage.openBody(lookup);
                } catch (error) {
                  if (error instanceof ProxyCacheIntegrityError) {
                    await options.cacheStorage.invalidate(lookup.bodyPath);
                  }
                  options.cacheStorage.recordBypass(cacheScope);
                  logger.error("Proxy cache entry failed integrity validation", {
                    requestId,
                    errorType: error instanceof Error ? error.name : "UnknownError",
                  });
                }
              }
              if (request.method === "HEAD" || cachedBody) {
                cacheStatus = "HIT";
                const ageSeconds = Math.max(
                  0,
                  Math.floor((Date.now() - lookup.entry.storedAt) / 1_000),
                );
                const cachedHeaders: OutgoingHttpHeaders = {
                  ...lookup.entry.headers,
                  "x-request-id": requestId,
                  "x-cache": "HIT",
                  age: String(ageSeconds),
                  ...(cacheSettings.browserTtlSeconds !== undefined &&
                      cacheSettings.browserTtlSeconds !== null
                    ? { "cache-control": `public, max-age=${cacheSettings.browserTtlSeconds}` }
                    : {}),
                };
                response.writeHead(lookup.entry.statusCode, cachedHeaders);
                if (request.method === "HEAD") {
                  options.cacheStorage.recordHit(cacheScope);
                  response.end();
                } else if (cachedBody) {
                  options.cacheStorage.recordHit(cacheScope);
                  cachedBody.body.once("error", () => {
                    if (!response.destroyed) response.destroy();
                  });
                  cachedBody.body.pipe(responseCounter).pipe(response);
                }
                return;
              }
              cacheResponseStatus = "BYPASS";
            } else {
              if (cacheResponseStatus === "BYPASS") cacheStatus = "BYPASS";
            }
          } catch (error) {
            cacheStatus = "BYPASS";
            options.cacheStorage.recordBypass(cacheScope);
            logger.error("Proxy cache lookup failed safely", {
              requestId,
              errorType: error instanceof Error ? error.name : "UnknownError",
            });
          }
        } else if (cacheScope) {
          options.cacheStorage?.recordBypass(cacheScope);
        }
        response.setHeader("x-cache", cacheResponseStatus);

        // Origin Shield: only cache-fill traffic traverses the shield.
        // A configured shield that cannot be reached fails closed (502);
        // direct-origin routing resumes only when no ACTIVE policy exists.
        const shieldApplicable = cacheRequestEligible && canStoreCacheResponse;
        let shieldTarget: ResolvedShieldTarget | undefined;
        if (shieldApplicable && selectedRoute.shield) {
          try {
            shieldTarget = resolveShieldTarget(selectedRoute, options);
          } catch (error) {
            await releaseCacheFillLease();
            statusCode = 502;
            errorCategory = "shield_unavailable";
            logger.error("Proxy origin shield is not configured for this node", {
              requestId,
              organizationId: selectedRoute.organizationId ?? "legacy",
              applicationId: selectedRoute.applicationId ?? "legacy",
              hostname: host.hostname,
              errorType: error instanceof Error ? error.name : "UnknownError",
            });
            sendProxyError(
              response,
              requestId,
              statusCode,
              "shield_unavailable",
              addOutgoingBytes,
            );
            drainRequestBody();
            return;
          }
          if (shieldTarget) {
            logger.info("Proxy cache fill routed through origin shield", {
              requestId,
              organizationId: selectedRoute.organizationId ?? "legacy",
              applicationId: selectedRoute.applicationId ?? "legacy",
              hostname: host.hostname,
              shieldNodeId: shieldTarget.endpoint.nodeId,
              shieldRegionId: shieldTarget.regionId,
            });
          }
        }

        const settings = getProxyRouteRoutingSettings(selectedRoute);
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
          await releaseCacheFillLease();
          statusCode = 503;
          errorCategory = "no_eligible_origin";
          sendProxyError(
            response,
            requestId,
            statusCode,
            "origin_unavailable",
            addOutgoingBytes,
          );
          drainRequestBody();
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
          if (upstreamBodyEnded) return;
          errorCategory = "client_disconnected";
          upstreamRequest?.destroy();
          void releaseCacheFillLease();
        });

        for (const origin of candidates) {
          if (
            response.destroyed ||
            attemptedOriginKeys.size >= maximumAttempts
          ) break;
          const originKey = proxyOriginRoutingKey(origin);
          if (attemptedOriginKeys.has(originKey)) continue;
          const ddosPolicy = getProxyRouteDdosProtection(selectedRoute);
          const originScopeKey =
            `${selectedRoute.applicationId ?? selectedRoute.hostname}\0${host.hostname}\0${originKey}`;
          if (ddosPolicy?.enabled) {
            const inFlight = inFlightByOrigin.get(originScopeKey) ?? 0;
            if (inFlight >= ddosPolicy.maxInflightOriginRequests) {
              try {
                await options.ddosProtectionStorage?.recordOriginOverload?.(
                  ddosPolicy,
                  {
                    originId: origin.originId ?? null,
                    correlationId: requestId,
                  },
                );
              } catch (error) {
                logger.error("Proxy origin-overload event persistence failed safely", {
                  requestId,
                  errorType: error instanceof Error ? error.name : "UnknownError",
                });
              }
              lastFailure = {
                statusCode: 503,
                code: "origin_overloaded",
                category: "origin_concurrency_limit",
              };
              continue;
            }
            inFlightByOrigin.set(originScopeKey, inFlight + 1);
            let released = false;
            releaseOriginSlot = () => {
              if (released) return;
              released = true;
              const current = inFlightByOrigin.get(originScopeKey) ?? 0;
              if (current <= 1) inFlightByOrigin.delete(originScopeKey);
              else inFlightByOrigin.set(originScopeKey, current - 1);
            };
          }
          attemptedOriginKeys.add(originKey);
          originStartedAt = Date.now();

          const remainingBudget = failoverDeadline - Date.now();
          if (settings.failoverEnabled && remainingBudget <= 0) {
            releaseOriginSlot?.();
            releaseOriginSlot = undefined;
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
              shieldTarget
                ? validateResolvedShieldAddresses(
                  requestConfiguration,
                  resolver,
                  shieldTarget.endpoint.hostname,
                )
                : validateResolvedOriginAddresses(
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
            releaseOriginSlot?.();
            releaseOriginSlot = undefined;
            if (requestTimeout) clearTimeout(requestTimeout);
            requestTimeout = undefined;
            if (response.destroyed) return;
            const failure = errorStatus(error);
            lastFailure = {
              statusCode: error instanceof ProxyTimeoutError ? 504 : 502,
              code: failure.code,
              category: shieldTarget
                ? "shield_resolution_failed"
                : error instanceof ProxyTimeoutError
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
              if (
                shieldTarget &&
                upstreamResponse.headers[shieldErrorHeader] !== undefined
              ) {
                // Shield-side rejection (auth/forbidden/origin failure) is
                // terminal for this attempt: never pass it to the client
                // and never cache it.
                settled = true;
                clearAttemptTimers();
                const shieldStatus = upstreamResponse.statusCode ?? 502;
                upstreamResponse.destroy();
                resolve({
                  kind: "failure",
                  error: shieldStatus === 504
                    ? new ProxyTimeoutError("request")
                    : new Error("origin_shield_rejected"),
                  // Shield-side origin failures remain failover-retryable
                  // across origin candidates; only shield auth/policy
                  // rejections (401/403) are terminal for the request.
                  retrySafe: !(
                    shieldStatus === 401 || shieldStatus === 403
                  ) && bodyIsEmpty && methodIsIdempotent,
                  category: shieldStatus === 401 || shieldStatus === 403
                    ? "shield_authentication_failed"
                    : shieldStatus === 504
                      ? "shield_timeout"
                      : "shield_rejected",
                });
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
              if (shieldTarget) {
                const shieldHeader = upstreamResponse.headers["x-novaedge-shield"];
                if (typeof shieldHeader === "string") {
                  responseHeaders["x-novaedge-shield"] = shieldHeader;
                }
                const shieldCacheHeader = upstreamResponse.headers["x-novaedge-shield-cache"];
                if (typeof shieldCacheHeader === "string") {
                  responseHeaders["x-novaedge-shield-cache"] = shieldCacheHeader;
                }
              }

              void (async () => {
                if (
                  statusCode === 304 &&
                  revalidationCandidate &&
                  cacheScope &&
                  options.cacheStorage
                ) {
                  try {
                    const cachedBody = await options.cacheStorage.openBody({
                      kind: "expired",
                      entry: revalidationCandidate.entry,
                      bodyPath: revalidationCandidate.bodyPath,
                    });
                    const mergedHeaders: Record<string, string | readonly string[]> = {
                      ...revalidationCandidate.entry.headers,
                      ...cacheResponseHeaders(responseHeaders),
                    };
                    const freshness = cacheFreshness(
                      mergedHeaders as IncomingHttpHeaders,
                      cacheSettings,
                      Date.now(),
                    );
                    if (freshness && options.cacheStorage.revalidateEntry) {
                      await options.cacheStorage.revalidateEntry(
                        revalidationCandidate.bodyPath,
                        mergedHeaders,
                        freshness.expiresAt,
                      );
                    }
                    upstreamResponse.resume();
                    statusCode = revalidationCandidate.entry.statusCode;
                    cacheStatus = "HIT";
                    const clientHeaders: OutgoingHttpHeaders = {
                      ...mergedHeaders,
                      "x-request-id": requestId,
                      "x-cache": "REVALIDATED",
                      age: "0",
                      ...(shieldTarget && responseHeaders["x-novaedge-shield"]
                        ? { "x-novaedge-shield": responseHeaders["x-novaedge-shield"] }
                        : {}),
                      ...(shieldTarget && responseHeaders["x-novaedge-shield-cache"]
                        ? { "x-novaedge-shield-cache": responseHeaders["x-novaedge-shield-cache"] }
                        : {}),
                      ...(freshness &&
                          cacheSettings.browserTtlSeconds !== undefined &&
                          cacheSettings.browserTtlSeconds !== null
                        ? { "cache-control": `public, max-age=${cacheSettings.browserTtlSeconds}` }
                        : {}),
                    };
                    response.writeHead(statusCode, clientHeaders);
                    temporaryOriginExclusions.delete(`${host.hostname}\0${originKey}`);
                    if (totalTimeout) clearTimeout(totalTimeout);
                    if (requestTimeout === totalTimeout) requestTimeout = undefined;
                    totalTimeout = undefined;
                    void releaseCacheFillLease();
                    cachedBody.body.once("error", () => {
                      if (!response.destroyed) response.destroy();
                    });
                    cachedBody.body.pipe(responseCounter).pipe(response);
                    resolve({ kind: "response" });
                    return;
                  } catch {
                    await options.cacheStorage.invalidate(revalidationCandidate.bodyPath).catch(() => undefined);
                  }
                } else if (revalidationCandidate && options.cacheStorage) {
                  await options.cacheStorage.invalidate(revalidationCandidate.bodyPath).catch(() => undefined);
                }
                let cacheWriter: Transform | null = null;
                let finalCacheStatus = cacheResponseStatus;
                if (
                  canStoreCacheResponse &&
                  request.method === "GET" &&
                  cacheScope &&
                  options.cacheStorage
                ) {
                  const now = Date.now();
                  const freshness = statusCode === 200
                    ? cacheFreshness(
                      upstreamResponse.headers,
                      cacheSettings,
                      now,
                    )
                    : null;
                  const responseLength = normalizeContentLength(
                    upstreamResponse.headers,
                  );
                  if (
                    freshness &&
                    responseLength !== null &&
                    Number.isSafeInteger(responseLength) &&
                    responseLength >= 0 &&
                    responseLength <= options.cacheStorage.maximumObjectBytes
                  ) {
                    try {
                      cacheWriter = await options.cacheStorage.createWriter({
                        scope: cacheScope,
                        requestTarget: cacheKeyTarget,
                        requestHeaders: request.headers,
                        responseHeaders: cacheResponseHeaders(responseHeaders),
                        varyNames: freshness.varyNames,
                        expiresAt: freshness.expiresAt,
                        expectedBytes: responseLength,
                        ...(cacheWriteGeneration === undefined
                          ? {}
                          : { generation: cacheWriteGeneration }),
                        ...(cacheFillLease === undefined
                          ? {}
                          : { fillLease: cacheFillLease }),
                        onStorageError: (error) => {
                          logger.error("Proxy cache write failed safely", {
                            requestId,
                            errorType: error instanceof Error ? error.name : "UnknownError",
                          });
                        },
                      });
                    } catch (error) {
                      logger.error("Proxy cache storage could not accept an origin response", {
                        requestId,
                        errorType: error instanceof Error ? error.name : "UnknownError",
                      });
                    }
                  }
                  if (
                    !cacheWriter &&
                    finalCacheStatus === "MISS" &&
                    request.method === "GET"
                  ) {
                    finalCacheStatus = "BYPASS";
                  }
                }
                response.setHeader("x-cache", finalCacheStatus);
                cacheStatus = finalCacheStatus;
                responseHeaders["x-cache"] = finalCacheStatus;
                if (
                  cacheWriter &&
                  cacheSettings.browserTtlSeconds !== undefined &&
                  cacheSettings.browserTtlSeconds !== null
                ) {
                  responseHeaders["cache-control"] = `public, max-age=${cacheSettings.browserTtlSeconds}`;
                }
                try {
                  response.writeHead(statusCode, responseHeaders);
                } catch {
                  errorCategory = "invalid_upstream_headers";
                  cacheWriter?.destroy();
                  upstreamResponse.destroy();
                  response.destroy();
                  resolve({ kind: "response" });
                  return;
                }
                temporaryOriginExclusions.delete(`${host.hostname}\0${originKey}`);
                upstreamResponse.once("aborted", () => {
                  if (upstreamBodyEnded) return;
                  errorCategory = "upstream_response_failed";
                  cacheWriter?.destroy();
                  if (!response.destroyed) response.destroy();
                });
                upstreamResponse.once("error", () => {
                  if (upstreamBodyEnded) return;
                  errorCategory = "upstream_response_failed";
                  cacheWriter?.destroy();
                  if (!response.destroyed) response.destroy();
                });
                cacheWriter?.once("error", (error: Error) => {
                  cacheWriterSettled = true;
                  if (cacheScope) options.cacheStorage?.recordStorageError(cacheScope);
                  logger.error("Proxy cache write failed safely", {
                    requestId,
                    errorType: error.name,
                  });
                });
                upstreamResponse.once("end", () => {
                  upstreamBodyEnded = true;
                  if (totalTimeout) clearTimeout(totalTimeout);
                  if (requestTimeout === totalTimeout) requestTimeout = undefined;
                  totalTimeout = undefined;
                  if (!cacheWriter) void releaseCacheFillLease();
                });
                if (cacheWriter) {
                  cacheWriter.once("finish", () => {
                    cacheWriterSettled = true;
                    void releaseCacheFillLease();
                  });
                  cacheWriter.once("error", () => {
                    void releaseCacheFillLease();
                  });
                  upstreamResponse
                    .pipe(cacheWriter)
                    .pipe(responseCounter)
                    .pipe(response);
                } else {
                  upstreamResponse.pipe(responseCounter).pipe(response);
                }
                upstreamResponse.once("aborted", () => {
                  void releaseCacheFillLease();
                });
                upstreamResponse.once("error", () => {
                  void releaseCacheFillLease();
                });
                resolve({ kind: "response" });
              })().catch((error: unknown) => {
                void releaseCacheFillLease();
                if (response.destroyed || response.writableEnded) return;
                logger.error("Proxy response preparation failed", {
                  requestId,
                  errorType: error instanceof Error ? error.name : "UnknownError",
                });
                upstreamResponse.destroy();
                response.destroy();
                resolve({ kind: "response" });
              });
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
            requestHeaders["x-forwarded-proto"] =
              (request.socket as tls.TLSSocket).encrypted ? "https" : "http";
            requestHeaders["x-request-id"] = requestId;
            requestHeaders.via = "1.1 novaedge-local";
            if (revalidationCandidate) {
              const etag = revalidationCandidate.entry.headers.etag;
              const lastModified = revalidationCandidate.entry.headers["last-modified"];
              if (typeof etag === "string") requestHeaders["if-none-match"] = etag;
              if (typeof lastModified === "string") {
                requestHeaders["if-modified-since"] = lastModified;
              }
            }
            const effectiveProtocol = shieldTarget
              ? shieldTarget.endpoint.protocol
              : origin.originProtocol;
            const effectiveHostname = shieldTarget
              ? shieldTarget.endpoint.hostname
              : origin.originHostname;
            const effectivePort = shieldTarget
              ? shieldTarget.endpoint.port
              : origin.originPort;
            const attemptPath = `${origin.originBasePath}${requestTarget}`;
            if (shieldTarget) {
              Object.assign(
                requestHeaders,
                buildShieldAuthHeaders(
                  {
                    method: request.method ?? "GET",
                    path: attemptPath,
                    sourceNodeId: options.originShieldSenderNodeId!,
                    targetNodeId: shieldTarget.endpoint.nodeId,
                    timestampMs: Date.now(),
                    organizationId: selectedRoute.organizationId!,
                    applicationId: selectedRoute.applicationId!,
                    hostname: selectedRoute.hostname,
                    originScope: origin.originId ?? proxyOriginRoutingKey(origin),
                    regionId: shieldTarget.regionId,
                    contentLength: 0,
                    bodySha256: emptyBodySha256,
                  },
                  shieldHmacKeyFromTokenHash(options.originShieldSenderTokenHash!),
                ),
              );
            }
            const requestOptions: http.RequestOptions = {
              hostname: effectiveHostname,
              port: effectivePort,
              method: request.method,
              path: attemptPath,
              headers: requestHeaders,
              agent: attemptAgent ?? false,
              lookup: pinnedLookup(pinnedAddresses),
              maxHeaderSize: requestConfiguration.maxHeaderSizeBytes,
            };
            const attemptRequest = effectiveProtocol === "https"
              ? https.request(
                {
                  ...requestOptions,
                  rejectUnauthorized: shieldTarget
                    ? (shieldTarget.endpoint.tlsVerification ?? true)
                    : origin.tlsVerification,
                  ...(shieldTarget && options.testOnlyOriginShieldCa
                    ? { ca: options.testOnlyOriginShieldCa }
                    : !shieldTarget && options.testOnlyHttpsCa
                      ? { ca: options.testOnlyHttpsCa }
                      : {}),
                  ...(isIP(effectiveHostname) === 0
                    ? { servername: effectiveHostname }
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
              if (effectiveProtocol === "https") {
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
                ? shieldTarget
                  ? "shield_timeout"
                  : normalizedError.phase === "connect"
                    ? "upstream_connect_timeout"
                    : "upstream_timeout"
                : shieldTarget
                  ? "shield_connection_failed"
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
                  sendProxyError(
                    response,
                    requestId,
                    413,
                    "request_body_too_large",
                    addOutgoingBytes,
                  );
                  drainRequestBody();
                  resolve({ kind: "client_error" });
                  return;
                }
                attemptRequest?.destroy(error);
              });
              trackIncomingBody();
              if (capturedRequestBody) {
                limiter.pipe(attemptRequest);
                limiter.end(capturedRequestBody);
              } else {
                request.pipe(limiter).pipe(attemptRequest);
              }
            } else {
              attemptRequest.end();
            }
          });

          if (attemptResult.kind === "response") {
            return;
          }
          if (attemptResult.kind === "client_error") {
            releaseOriginSlot?.();
            releaseOriginSlot = undefined;
            return;
          }
          releaseOriginSlot?.();
          releaseOriginSlot = undefined;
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

        await releaseCacheFillLease();
        if (response.destroyed || response.writableEnded) return;
        const failure = lastFailure ?? {
          statusCode: 503,
          code: "origin_unavailable",
          category: "no_eligible_origin",
        };
        if (failure.category === "origin_concurrency_limit") {
          response.setHeader("Retry-After", "1");
        }
        statusCode = failure.statusCode;
        errorCategory = failure.category;
        const publicErrorCode = failure.category.startsWith("shield_")
          ? "shield_unavailable"
          : failure.statusCode === 504
            ? failure.code
            : failure.code === "upstream_error"
              ? "upstream_error"
              : "upstream_unavailable";
        sendProxyError(
          response,
          requestId,
          failure.statusCode,
          publicErrorCode,
          addOutgoingBytes,
        );
        drainRequestBody();
      })().catch((error: unknown) => {
        void releaseCacheFillLease();
        if (response.destroyed || response.writableEnded) return;
        const failure = errorStatus(error);
        statusCode = failure.statusCode;
        errorCategory = "proxy_internal_error";
        logger.error("Proxy request failed", {
          requestId,
          errorType: error instanceof Error ? error.name : "UnknownError",
        });
        sendProxyError(
          response,
          requestId,
          statusCode,
          failure.code,
          addOutgoingBytes,
        );
      });
  };

  const server: Server = http.createServer(
    { maxHeaderSize: initialConfiguration.maxHeaderSizeBytes },
    requestHandler,
  );
  const tlsServer: https.Server | undefined = options.tlsListen
    ? https.createServer({
      minVersion: "TLSv1.2",
      handshakeTimeout: 10_000,
      ALPNProtocols: ["http/1.1"],
      SNICallback: (serverName, callback) => {
        const context = selectTlsContextForHostname(
          activeSnapshot.tlsContextsByHostname,
          serverName,
        );
        if (!context) {
          callback(new Error("Unknown TLS hostname"));
          return;
        }
        callback(null, context);
      },
    }, requestHandler)
    : undefined;

  const updateListenerTimeouts = (
    configuration: ProxyConfiguration,
  ): void => {
    const requestTimeout = Math.max(
      30_000,
      ...configuration.routes.map((route) => {
        // The listener timeout spans the whole request including origin
        // streaming, so it must cover the longest legitimate origin
        // attempt (and failover budget) any route can produce — not just
        // the DDoS slow-policy allowance.
        const originMaxMs = Math.max(
          0,
          ...getProxyRouteOrigins(route).map((origin) => origin.requestTimeoutMs),
        );
        const routing = getProxyRouteRoutingSettings(route);
        const failoverMs = routing.failoverEnabled ? routing.failoverTimeoutMs : 0;
        const ddosMs = route.ddosProtection?.enabled
          ? (route.ddosProtection.slowRequestTimeoutMs ?? 30_000)
          : 0;
        return Math.max(originMaxMs, failoverMs, ddosMs) + proxyHeadersTimeoutMs;
      }),
    );
    for (const listener of [server, ...(tlsServer ? [tlsServer] : [])]) {
      listener.headersTimeout = proxyHeadersTimeoutMs;
      listener.requestTimeout = requestTimeout;
    }
  };

  updateListenerTimeouts(initialConfiguration);
  for (const listener of [server, ...(tlsServer ? [tlsServer] : [])]) {
    listener.keepAliveTimeout = 5_000;
    listener.maxHeadersCount = 100;
    listener.on("clientError", (error, socket) => {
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
    listener.on("connect", (_request, socket) => {
      socket.end(
        "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
      );
    });
    listener.on("upgrade", (_request, socket) => {
      socket.end(
        "HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
      );
    });
  }

  reloadableProxyServers.set(server, {
    ...(tlsServer ? { tlsServer } : {}),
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
        validatedConfiguration.routes.some((route) =>
          getProxyRouteCacheSettings(route).enabled,
        ) &&
        !options.cacheStorage
      ) {
        throw new ProxyConfigurationError(
          "Enabled proxy caching requires configured cache storage",
        );
      }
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
            (route.applicationId !== undefined &&
              route.applicationId !== application.applicationId) ||
            (route.organizationId !== undefined &&
              route.organizationId !== application.organizationId)
          ) {
            throw new ProxyConfigurationError(
              "Runtime route tenant metadata does not match its application",
            );
          }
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
      const nextTls = await buildTlsSecureContexts(
        validatedConfiguration.tlsCertificates,
        options.tlsCertificateLoader,
        options.testOnlyTlsTrustRoots,
      );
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
        tlsContextsByHostname: nextTls.contextsByHostname,
        tlsCertificates: nextTls.activeCertificates,
      };
      updateListenerTimeouts(validatedConfiguration);
      logger.info("Proxy runtime configuration synchronized", {
        generation,
        hash,
        routeCount: validatedConfiguration.routes.length,
        tlsCertificateCount: nextTls.activeCertificates.length,
      });
    },
    status: () => ({
      generation: activeSnapshot.generation,
      hash: activeSnapshot.hash,
      routeCount: activeSnapshot.routes.size,
      applications: activeSnapshot.applications,
      tlsCertificates: activeSnapshot.tlsCertificates,
      cacheMetrics: cacheMetricsForConfiguration(
        activeSnapshot.configuration,
        activeSnapshot.applications,
        options.cacheStorage,
      ),
    }),
    purgeCache: async (organizationId, applicationId, target) => {
      if (!options.cacheStorage) {
        throw new ProxyConfigurationError("Proxy cache storage is unavailable");
      }
      return options.cacheStorage.purge(
        { organizationId, applicationId },
        target,
      );
    },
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
  const controller = reloadableProxyServers.get(server);
  const tlsServer = controller?.tlsServer;
  let tlsAddress: AddressInfo | undefined;
  if (tlsServer && options.tlsListen) {
    try {
      await new Promise<void>((resolve, reject) => {
        const onError = (error: Error): void => {
          tlsServer.off("listening", onListening);
          reject(error);
        };
        const onListening = (): void => {
          tlsServer.off("error", onError);
          resolve();
        };
        tlsServer.once("error", onError);
        tlsServer.once("listening", onListening);
        tlsServer.listen(options.tlsListen!.port, options.tlsListen!.host);
      });
      const boundTls = tlsServer.address();
      if (!boundTls || typeof boundTls === "string") {
        throw new Error("Proxy TLS listener did not provide a TCP address");
      }
      tlsAddress = boundTls;
    } catch (error) {
      await closeProxyServer(tlsServer, configuration.gracefulShutdownTimeoutMs);
      await closeProxyServer(server, configuration.gracefulShutdownTimeoutMs);
      throw error;
    }
  }
  const logger = options.logger ?? defaultLogger();
  const cacheCleanupTimer = options.cacheStorage
    ? setInterval(() => {
      void options.cacheStorage!.cleanupExpired().catch((error: unknown) => {
        logger.error("Proxy cache expiration cleanup failed", {
          errorType: error instanceof Error ? error.name : "UnknownError",
        });
      });
    }, 60_000)
    : null;
  cacheCleanupTimer?.unref();
  logger.info("Local reverse proxy listening", {
    host: address.address,
    port: address.port,
    ...(tlsAddress ? { tlsHost: tlsAddress.address, tlsPort: tlsAddress.port } : {}),
    mode: configuration.mode,
    routeCount: configuration.routes.length,
  });
  return {
    server,
    address,
    ...(tlsServer ? { tlsServer } : {}),
    ...(tlsAddress ? { tlsAddress } : {}),
    close: async () => {
      if (cacheCleanupTimer) clearInterval(cacheCleanupTimer);
      const timeoutMs = controller?.configuration().gracefulShutdownTimeoutMs ??
        configuration.gracefulShutdownTimeoutMs;
      await Promise.all([
        closeProxyServer(server, timeoutMs),
        ...(tlsServer ? [closeProxyServer(tlsServer, timeoutMs)] : []),
      ]);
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
    purgeCache: (organizationId, applicationId, target) => {
      const controller = reloadableProxyServers.get(server);
      if (!controller) {
        throw new Error("Proxy runtime purge controller is unavailable");
      }
      return controller.purgeCache(organizationId, applicationId, target);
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
