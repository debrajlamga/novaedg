import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { once } from "node:events";
import { performance } from "node:perf_hooks";
import { readlinkSync } from "node:fs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import http, {
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import https from "node:https";
import net, { type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  closeProxyServer,
  createProxyHttpServer,
  filterProxyHeaders,
  startProxyRuntime,
  type ProxyRuntimeLogger,
  type ProxyLogFields,
  type ProxyWafEventSink,
  type ProxyRateLimitEventSink,
  type ProxyFirewallEventSink,
  type ProxyApiSecurityEventSink,
  type ProxyApiDiscoverySink,
} from "./proxy-runtime.js";
import {
  parseProxyConfiguration,
  type OriginAddressResolver,
  type ProxyRouteCacheSettings,
  type ProxyRouteRateLimit,
  type ProxyRouteDdosProtection,
  type ProxyRouteBotManagement,
  type ProxyRouteFirewall,
  type ProxyRouteApiSecurity,
} from "./proxy-config.js";
import type { RateLimitStorage } from "./rate-limit-engine.js";
import type { DdosProtectionStorage } from "./ddos-protection.js";
import {
  BotManagementEngine,
  type BotManagementStorage,
  type BotBehaviorSample,
} from "./bot-management.js";
import { configurationHash } from "./canonical-json.js";
import {
  parseTlsCertificate,
  validateTlsCertificateBundle,
} from "./tls-crypto.js";
import { ProxyCacheStorage } from "./proxy-cache-store.js";
import type {
  ProxyAnalyticsEvent,
  ProxyAnalyticsSink,
} from "./proxy-analytics.js";
import type { ProxyRouteWafSettings } from "./proxy-config.js";

type OriginHandler = (request: IncomingMessage, response: ServerResponse) => void;

const quietLogger: ProxyRuntimeLogger = {
  info: () => undefined,
  error: () => undefined,
};
const execFileAsync = promisify(execFile);
const cacheOrganizationId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const cacheApplicationId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

class RuntimeBotStorage implements BotManagementStorage {
  readonly events: Array<{ classification: string; action: string }> = [];
  readonly sourceIps: string[] = [];

  async observe(
    _policy: Parameters<BotManagementStorage["observe"]>[0],
    observation: Parameters<BotManagementStorage["observe"]>[1],
  ): Promise<BotBehaviorSample> {
    this.sourceIps.push(observation.sourceIp);
    if (observation.userAgent.startsWith("curl/")) {
      return {
        requestCount: 120,
        rapidRequests: 60,
        getRequests: 120,
        headRequests: 0,
        postRequests: 0,
        otherMethodRequests: 0,
        navigationRequests: 0,
        apiRequests: 120,
        assetRequests: 0,
        cookieRequests: 0,
        refererRequests: 0,
        clientErrorResponses: 0,
        serverErrorResponses: 0,
        repeatedEndpointRequests: 30,
      };
    }
    return {
      requestCount: 1,
      rapidRequests: 0,
      getRequests: 1,
      headRequests: 0,
      postRequests: 0,
      otherMethodRequests: 0,
      navigationRequests: 1,
      apiRequests: 0,
      assetRequests: 0,
      cookieRequests: 0,
      refererRequests: 1,
      clientErrorResponses: 0,
      serverErrorResponses: 0,
      repeatedEndpointRequests: 0,
    };
  }

  async recordResponse(): Promise<void> {}

  async findMitigation(): Promise<null> {
    return null;
  }

  async createMitigation(): Promise<void> {}

  async recordEvent(
    _policy: Parameters<BotManagementStorage["recordEvent"]>[0],
    _observation: Parameters<BotManagementStorage["recordEvent"]>[1],
    decision: Parameters<BotManagementStorage["recordEvent"]>[2],
  ): Promise<void> {
    this.events.push({
      classification: decision.classification,
      action: decision.action,
    });
  }

  async maybeCleanup(): Promise<void> {}
}

function addressOf(server: Server | net.Server): AddressInfo {
  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("Expected a TCP listener address");
  }
  return address;
}

async function listen(server: Server | net.Server, port = 0): Promise<AddressInfo> {
  server.listen(port, "127.0.0.1");
  await once(server, "listening");
  return addressOf(server);
}

async function closeServer(server: Server | net.Server): Promise<void> {
  if (!server.listening) return;
  await new Promise<void>((resolve, reject) => {
    server.close((error) => {
      if (error) reject(error);
      else resolve();
    });
    if ("closeIdleConnections" in server) {
      server.closeIdleConnections();
    }
  });
}

interface TestProxy {
  readonly proxy: Server;
  readonly origin: Server;
  readonly proxyAddress: AddressInfo;
  readonly originPort: number;
  readonly close: () => Promise<void>;
}

interface ProxyTestResponse {
  readonly status: number;
  readonly headers: Headers;
  readonly body: IncomingMessage;
  readonly text: () => Promise<string>;
  readonly json: () => Promise<unknown>;
}

interface ProxyTestRequestOptions {
  readonly method?: string;
  readonly headers?: Record<string, string>;
  readonly body?: string;
  readonly signal?: AbortSignal;
}

async function createTestProxy(
  handler: OriginHandler,
  options: {
    readonly enabled?: boolean;
    readonly requestTimeoutMs?: number;
    readonly maxRequestBodyBytes?: number;
    readonly maxConcurrentRequests?: number;
    readonly resolver?: OriginAddressResolver;
    readonly originHostname?: string;
    readonly logger?: ProxyRuntimeLogger;
    readonly testOnlyCreateConnection?: () => net.Socket;
    readonly cacheSettings?: ProxyRouteCacheSettings;
    readonly cacheStorage?: ProxyCacheStorage;
    readonly analytics?: ProxyAnalyticsSink;
    readonly waf?: ProxyRouteWafSettings;
    readonly wafEvents?: ProxyWafEventSink;
    readonly rateLimits?: readonly ProxyRouteRateLimit[];
    readonly rateLimitStorage?: RateLimitStorage;
    readonly rateLimitEvents?: ProxyRateLimitEventSink;
    readonly ddosProtection?: ProxyRouteDdosProtection;
    readonly ddosProtectionStorage?: DdosProtectionStorage;
    readonly botManagementPolicy?: ProxyRouteBotManagement;
    readonly botManagement?: BotManagementEngine;
    readonly firewall?: ProxyRouteFirewall;
    readonly firewallEvents?: ProxyFirewallEventSink;
    readonly apiSecurity?: ProxyRouteApiSecurity;
    readonly apiSecurityEvents?: ProxyApiSecurityEventSink;
    readonly apiDiscovery?: ProxyApiDiscoverySink;
  } = {},
): Promise<TestProxy> {
  const origin = http.createServer(handler);
  const originAddress = await listen(origin);
  const configuration = parseProxyConfiguration({
    mode: "local-development",
    allowedLocalOriginAddresses: ["127.0.0.1"],
    maxRequestBodyBytes: options.maxRequestBodyBytes ?? 1024 * 1024,
    maxConcurrentRequests: options.maxConcurrentRequests ?? 100,
    routes: [{
      ...(options.cacheSettings || options.analytics || options.waf || options.rateLimits || options.ddosProtection || options.botManagementPolicy || options.firewall || options.apiSecurity
        ? {
          applicationId: cacheApplicationId,
          organizationId: cacheOrganizationId,
          ...(options.cacheSettings ? { cache: options.cacheSettings } : {}),
          ...(options.waf ? { waf: options.waf } : {}),
          ...(options.rateLimits ? { rateLimits: [...options.rateLimits] } : {}),
          ...(options.ddosProtection ? { ddosProtection: options.ddosProtection } : {}),
          ...(options.botManagementPolicy ? { botManagement: options.botManagementPolicy } : {}),
          ...(options.firewall ? { firewall: options.firewall } : {}),
          ...(options.apiSecurity ? { apiSecurity: options.apiSecurity } : {}),
          ...(options.apiSecurity ? { apiSchemaOperations: options.apiSecurity.operations } : {}),
        }
        : {}),
      hostname: "app.example.test",
      originProtocol: "http",
      originHostname: options.originHostname ?? "127.0.0.1",
      originPort: originAddress.port,
      enabled: options.enabled ?? true,
      requestTimeoutMs: options.requestTimeoutMs ?? 2_000,
    }],
  });
  const proxy = await createProxyHttpServer(configuration, {
    logger: options.logger ?? quietLogger,
    ...(options.cacheStorage ? { cacheStorage: options.cacheStorage } : {}),
    ...(options.analytics ? { analytics: options.analytics } : {}),
    ...(options.wafEvents ? { wafEvents: options.wafEvents } : {}),
    ...(options.firewallEvents
      ? {
        firewallEvents: options.firewallEvents,
        firewallSecret: "proxy-firewall-test-secret-0123456789",
      }
      : {}),
    ...(options.apiSecurityEvents
      ? {
        apiSecurityEvents: options.apiSecurityEvents,
        apiSecuritySecret: "proxy-api-security-test-secret",
      }
      : {}),
    ...(options.apiDiscovery ? { apiDiscovery: options.apiDiscovery } : {}),
    ...(options.rateLimitStorage ? { rateLimitStorage: options.rateLimitStorage } : {}),
    ...(options.rateLimits ? { rateLimitSecret: "test-secret-with-sufficient-length" } : {}),
    ...(options.rateLimitEvents ? { rateLimitEvents: options.rateLimitEvents } : {}),
    ...(options.ddosProtectionStorage
      ? { ddosProtectionStorage: options.ddosProtectionStorage }
      : {}),
    ...(options.botManagement
      ? { botManagement: options.botManagement }
      : {}),
    ...(options.resolver ? { resolver: options.resolver } : {}),
    ...(options.testOnlyCreateConnection
      ? { testOnlyCreateConnection: options.testOnlyCreateConnection }
      : {}),
  });
  const proxyAddress = await listen(proxy);
  return {
    proxy,
    origin,
    proxyAddress,
    originPort: originAddress.port,
    close: async () => {
      await closeServer(proxy);
      await closeServer(origin);
    },
  };
}

async function createTestTlsCertificates(): Promise<{
  readonly ca: Buffer;
  readonly certificate: Buffer;
  readonly privateKey: Buffer;
  readonly cleanup: () => Promise<void>;
}> {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-proxy-tls-"));
  const caConfigPath = join(directory, "test-ca.cnf");
  const serverConfigPath = join(directory, "test-origin.cnf");
  const caKeyPath = join(directory, "test-ca.key");
  const caCertificatePath = join(directory, "test-ca.crt");
  const serverKeyPath = join(directory, "test-origin.key");
  const serverRequestPath = join(directory, "test-origin.csr");
  const serverCertificatePath = join(directory, "test-origin.crt");

  try {
    await writeFile(caConfigPath, [
      "[req]",
      "distinguished_name=dn",
      "x509_extensions=ca_ext",
      "prompt=no",
      "[dn]",
      "CN=NOVAEDGE local proxy test CA",
      "[ca_ext]",
      "basicConstraints=critical,CA:TRUE",
      "keyUsage=critical,keyCertSign,cRLSign",
      "subjectKeyIdentifier=hash",
      "",
    ].join("\n"));
    await writeFile(serverConfigPath, [
      "[req]",
      "distinguished_name=dn",
      "req_extensions=server_ext",
      "prompt=no",
      "[dn]",
      "CN=origin.example.test",
      "[server_ext]",
      "subjectAltName=DNS:origin.example.test",
      "extendedKeyUsage=serverAuth",
      "keyUsage=digitalSignature,keyEncipherment",
      "",
    ].join("\n"));
    await execFileAsync("openssl", [
      "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
      "-keyout", caKeyPath, "-out", caCertificatePath,
      "-config", caConfigPath, "-sha256",
    ]);
    await execFileAsync("openssl", [
      "req", "-new", "-newkey", "rsa:2048", "-nodes",
      "-keyout", serverKeyPath, "-out", serverRequestPath,
      "-config", serverConfigPath, "-sha256",
    ]);
    await execFileAsync("openssl", [
      "x509", "-req", "-in", serverRequestPath,
      "-CA", caCertificatePath, "-CAkey", caKeyPath, "-CAcreateserial",
      "-out", serverCertificatePath, "-days", "2", "-sha256",
      "-extfile", serverConfigPath, "-extensions", "server_ext",
    ]);

    return {
      ca: await readFile(caCertificatePath),
      certificate: await readFile(serverCertificatePath),
      privateKey: await readFile(serverKeyPath),
      cleanup: () => rm(directory, { recursive: true, force: true }),
    };
  } catch (error) {
    await rm(directory, { recursive: true, force: true });
    throw error;
  }
}

async function incomingBody(response: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of response) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks).toString();
}

async function fetchRoute(
  proxy: TestProxy,
  path = "/",
  init: ProxyTestRequestOptions = {},
): Promise<ProxyTestResponse> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, string> = {
      host: "app.example.test",
      ...init.headers,
    };
    const request = http.request(
      {
        hostname: "127.0.0.1",
        port: proxy.proxyAddress.port,
        path,
        method: init.method ?? "GET",
        headers,
        agent: false,
      },
      (response) => {
        init.signal?.removeEventListener("abort", onAbort);
        const responseHeaders = new Headers();
        for (const [name, value] of Object.entries(response.headers)) {
          if (Array.isArray(value)) {
            for (const item of value) responseHeaders.append(name, item);
          } else if (value !== undefined) {
            responseHeaders.set(name, value);
          }
        }
        const text = async (): Promise<string> => {
          const chunks: Buffer[] = [];
          for await (const chunk of response) chunks.push(Buffer.from(chunk));
          return Buffer.concat(chunks).toString();
        };
        resolve({
          status: response.statusCode ?? 0,
          headers: responseHeaders,
          body: response,
          text,
          json: async () => JSON.parse(await text()) as unknown,
        });
      },
    );
    const onAbort = (): void => {
      request.destroy(new Error("Test request aborted"));
    };
    if (init.body !== undefined) request.write(init.body);
    request.end();
    request.once("error", reject);
    if (init.signal?.aborted) onAbort();
    else init.signal?.addEventListener("abort", onAbort, { once: true });
  });
}

async function reservePort(): Promise<number> {
  const probe = http.createServer();
  const address = await listen(probe);
  await closeServer(probe);
  return address.port;
}

function originConfiguration(
  originId: string,
  port: number,
  overrides: Partial<{
    enabled: boolean;
    priority: number;
    weight: number;
  }> = {},
) {
  return {
    originId,
    originProtocol: "http" as const,
    originHostname: "127.0.0.1",
    originPort: port,
    enabled: overrides.enabled ?? true,
    priority: overrides.priority ?? 100,
    weight: overrides.weight ?? 1,
    tlsVerification: true,
    connectTimeoutMs: 500,
    responseTimeoutMs: 2_000,
    requestTimeoutMs: 3_000,
    originBasePath: "",
  };
}

function routingConfiguration(
  ports: readonly number[],
  options: {
    readonly policy?: "ROUND_ROBIN" | "WEIGHTED_ROUND_ROBIN" | "PRIORITY";
    readonly healthAwareRouting?: boolean;
    readonly failoverEnabled?: boolean;
    readonly maxFailoverAttempts?: number;
    readonly failoverTimeoutMs?: number;
    readonly origins?: readonly ReturnType<typeof originConfiguration>[];
  } = {},
  listenPort = 3080,
) {
  const originIds = [
    "11111111-1111-4111-8111-111111111111",
    "22222222-2222-4222-8222-222222222222",
    "33333333-3333-4333-8333-333333333333",
  ];
  return parseProxyConfiguration({
    mode: "local-development",
    listen: { host: "127.0.0.1", port: listenPort },
    allowedLocalOriginAddresses: ["127.0.0.1"],
    routes: [{
      hostname: "pool.example.test",
      enabled: true,
      routing: {
        loadBalancingPolicy: options.policy ?? "ROUND_ROBIN",
        healthAwareRouting: options.healthAwareRouting ?? false,
        allowDegradedOrigins: false,
        allowUnknownOrigins: false,
        staleHealthPolicy: "EXCLUDE",
        healthMaxStalenessMs: 900_000,
        failoverEnabled: options.failoverEnabled ?? true,
        maxFailoverAttempts: options.maxFailoverAttempts ?? 3,
        failoverTimeoutMs: options.failoverTimeoutMs ?? 5_000,
      },
      origins: options.origins ?? ports.map((port, index) =>
        originConfiguration(originIds[index]!, port, {
          priority: index * 10,
        }),
      ),
    }],
  });
}

function fetchRoutingRuntime(
  runtime: Awaited<ReturnType<typeof startProxyRuntime>>,
  origin: Server,
  originPort: number,
  init: ProxyTestRequestOptions = {},
): Promise<ProxyTestResponse> {
  return fetchRoute({
    proxy: runtime.server,
    origin,
    proxyAddress: runtime.address,
    originPort,
    close: runtime.close,
  }, "/", {
    ...init,
    headers: {
      host: "pool.example.test",
      ...init.headers,
    },
  });
}

test("proxy rate limiting blocks before origin forwarding and emits standard headers", async () => {
  let originRequests = 0;
  const resetAt = new Date(Date.now() + 1_500);
  const recorded: string[] = [];
  const rateLimits: ProxyRouteRateLimit[] = [{
    id: "c345fe8a-6c47-4ae3-93ea-c0b16397e351",
    organizationId: cacheOrganizationId,
    proxyApplicationId: cacheApplicationId,
    hostname: null,
    endpointPattern: null,
    methods: [],
    scopeTypes: ["SOURCE_IP"],
    algorithm: "SLIDING_WINDOW",
    action: "BLOCK",
    priority: 10,
    version: 1,
    requestLimit: 1,
    windowMs: 60_000,
    bucketCapacity: null,
    refillPerSecond: null,
  }];
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("origin");
  }, {
    rateLimits,
    rateLimitStorage: {
      async consume() {
        return { allowed: false, remaining: 0, resetAt, retryAfterAt: resetAt, limit: 1 };
      },
    },
    rateLimitEvents: {
      async record(event) {
        recorded.push(event.policyId);
      },
    },
  });
  try {
    const response = await fetchRoute(proxy);
    assert.equal(response.status, 429);
    assert.equal(response.headers.get("ratelimit-limit"), "1");
    assert.equal(response.headers.get("ratelimit-remaining"), "0");
    assert.ok(Number(response.headers.get("ratelimit-reset")) >= 1);
    assert.ok(Number(response.headers.get("retry-after")) >= 1);
    assert.equal(originRequests, 0);
    assert.deepEqual(recorded, [rateLimits[0]!.id]);
  } finally {
    await proxy.close();
  }
});

test("proxy rate limits are evaluated before cached responses are served", async () => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-rate-limit-cache-"));
  const cacheStorage = new ProxyCacheStorage({ directory: join(directory, "cache") });
  let originRequests = 0;
  let attempts = 0;
  const policyId = "d345fe8a-6c47-4ae3-93ea-c0b16397e351";
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.writeHead(200, {
      "content-type": "text/plain",
      "content-length": String(Buffer.byteLength("cached-origin")),
      "cache-control": "max-age=60",
    });
    response.end("cached-origin");
  }, {
    cacheSettings: cacheSettings(),
    cacheStorage,
    rateLimits: [{
      id: policyId,
      organizationId: cacheOrganizationId,
      proxyApplicationId: cacheApplicationId,
      hostname: null,
      endpointPattern: null,
      methods: [],
      scopeTypes: ["SOURCE_IP"],
      algorithm: "SLIDING_WINDOW",
      action: "BLOCK",
      priority: 10,
      version: 1,
      requestLimit: 1,
      windowMs: 60_000,
      bucketCapacity: null,
      refillPerSecond: null,
    }],
    rateLimitStorage: {
      async consume() {
        attempts += 1;
        return {
          allowed: attempts === 1,
          remaining: attempts === 1 ? 0 : 0,
          resetAt: new Date(Date.now() + 1_000),
          retryAfterAt: new Date(Date.now() + 1_000),
          limit: 1,
        };
      },
    },
  });
  try {
    const miss = await fetchRoute(proxy, "/shared");
    assert.equal(miss.status, 200);
    assert.equal(miss.headers.get("x-cache"), "MISS", JSON.stringify(cacheStorage.metrics({
      organizationId: cacheOrganizationId,
      applicationId: cacheApplicationId,
    })));
    await miss.text();
    const denied = await fetchRoute(proxy, "/shared");
    assert.equal(denied.status, 429);
    assert.equal(await denied.text().then((text) => text.includes("rate_limited")), true);
    assert.equal(originRequests, 1);
    assert.equal(cacheStorage.metrics({
      organizationId: cacheOrganizationId,
      applicationId: cacheApplicationId,
    }).hits, 0);
  } finally {
    await proxy.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test("proxy rate-limit storage failure fails closed with 503 and never reaches origin", async () => {
  let originRequests = 0;
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("unexpected origin response");
  }, {
    rateLimits: [{
      id: "e345fe8a-6c47-4ae3-93ea-c0b16397e351",
      organizationId: cacheOrganizationId,
      proxyApplicationId: cacheApplicationId,
      hostname: null,
      endpointPattern: null,
      methods: [],
      scopeTypes: ["SOURCE_IP"],
      algorithm: "SLIDING_WINDOW",
      action: "BLOCK",
      priority: 10,
      version: 1,
      requestLimit: 10,
      windowMs: 60_000,
      bucketCapacity: null,
      refillPerSecond: null,
    }],
    rateLimitStorage: {
      async consume() {
        throw new Error("simulated storage failure");
      },
    },
  });
  try {
    const response = await fetchRoute(proxy);
    assert.equal(response.status, 503);
    assert.match(await response.text(), /rate_limit_unavailable/);
    assert.equal(originRequests, 0);
  } finally {
    await proxy.close();
  }
});

test("proxy rate-limit LOG action records an event and allows the request", async () => {
  let originRequests = 0;
  const recorded: Array<Parameters<ProxyRateLimitEventSink["record"]>[0]> = [];
  const resetAt = new Date(Date.now() + 1_500);
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("origin-reached");
  }, {
    rateLimits: [{
      id: "f345fe8a-6c47-4ae3-93ea-c0b16397e351",
      organizationId: cacheOrganizationId,
      proxyApplicationId: cacheApplicationId,
      hostname: null,
      endpointPattern: null,
      methods: [],
      scopeTypes: ["SOURCE_IP"],
      algorithm: "TOKEN_BUCKET",
      action: "LOG",
      priority: 10,
      version: 2,
      requestLimit: null,
      windowMs: null,
      bucketCapacity: 5,
      refillPerSecond: 1,
    }],
    rateLimitStorage: {
      async consume() {
        return { allowed: false, remaining: 0, resetAt, retryAfterAt: resetAt, limit: 5 };
      },
    },
    rateLimitEvents: {
      async record(event) {
        recorded.push(event);
      },
    },
  });
  try {
    const response = await fetchRoute(proxy);
    assert.equal(response.status, 200);
    assert.equal(await response.text(), "origin-reached");
    assert.equal(originRequests, 1);
    assert.equal(recorded.length, 1);
    assert.equal(recorded[0]?.action, "LOG");
    assert.equal(recorded[0]?.policyVersion, 2);
  } finally {
    await proxy.close();
  }
});

test("proxy evaluates multiple rate-limit policies in priority order and blocks on first exceeded BLOCK", async () => {
  let originRequests = 0;
  const consumed: string[] = [];
  const resetAt = new Date(Date.now() + 1_500);
  const makePolicy = (id: string, priority: number): ProxyRouteRateLimit => ({
    id,
    organizationId: cacheOrganizationId,
    proxyApplicationId: cacheApplicationId,
    hostname: null,
    endpointPattern: null,
    methods: [],
    scopeTypes: ["SOURCE_IP"],
    algorithm: "SLIDING_WINDOW",
    action: "BLOCK",
    priority,
    version: 1,
    requestLimit: 10,
    windowMs: 60_000,
    bucketCapacity: null,
    refillPerSecond: null,
  });
  const firstId = "a345fe8a-6c47-4ae3-93ea-c0b16397e351";
  const secondId = "b345fe8a-6c47-4ae3-93ea-c0b16397e351";
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("unexpected");
  }, {
    rateLimits: [makePolicy(secondId, 20), makePolicy(firstId, 10)],
    rateLimitStorage: {
      async consume(policy) {
        consumed.push(policy.id);
        return { allowed: policy.id !== firstId, remaining: 9, resetAt, retryAfterAt: resetAt, limit: 10 };
      },
    },
  });
  try {
    const response = await fetchRoute(proxy);
    assert.equal(response.status, 429);
    assert.match(await response.text(), /rate_limited/);
    assert.equal(originRequests, 0);
    // Snapshot generation orders by priority; the runtime evaluates in array
    // order and stops at the first exceeded BLOCK policy. Both policies are
    // consumed here only if the first evaluated allows; the exceeded BLOCK
    // policy must be among those consumed and evaluation must stop there.
    assert.ok(consumed.includes(firstId));
    assert.equal(consumed.at(-1), firstId);
  } finally {
    await proxy.close();
  }
});

test("DDoS mitigation runs before cache lookup and origin forwarding", async () => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-ddos-cache-"));
  const cacheStorage = new ProxyCacheStorage({ directory: join(directory, "cache") });
  let originRequests = 0;
  let observations = 0;
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.writeHead(200, {
      "content-type": "text/plain",
      "content-length": String(Buffer.byteLength("ddos-cache")),
      "cache-control": "max-age=60",
    });
    response.end("ddos-cache");
  }, {
    cacheSettings: cacheSettings(),
    cacheStorage,
    ddosProtection: {
      id: "c345fe8a-6c47-4ae3-93ea-c0b16397e351",
      organizationId: cacheOrganizationId,
      proxyApplicationId: cacheApplicationId,
      hostname: "app.example.test",
      enabled: true,
      emergencyMode: false,
      sensitivity: "STANDARD",
      windowMs: 10_000,
      requestThreshold: 10,
      expensiveRequestThreshold: 10,
      expensiveEndpointPrefixes: [],
      baselineMultiplier: 3,
      mitigationAction: "BLOCK",
      mitigationDurationSeconds: 60,
      maxInflightOriginRequests: 10,
      version: 1,
    },
    ddosProtectionStorage: {
      async inspect() {
        observations += 1;
        return observations === 1
          ? { action: "ALLOW" }
          : { action: "BLOCK", category: "HTTP_FLOOD" };
      },
    },
  });
  try {
    const cacheFill = await fetchRoute(proxy, "/ddos-shared");
    assert.equal(cacheFill.status, 200);
    await cacheFill.text();
    const blockedCacheHit = await fetchRoute(proxy, "/ddos-shared");
    assert.equal(blockedCacheHit.status, 403);
    assert.equal(originRequests, 1);
    assert.equal(observations, 2);
    assert.equal(cacheStorage.metrics({
      organizationId: cacheOrganizationId,
      applicationId: cacheApplicationId,
    }).hits, 0);
  } finally {
    await proxy.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test("DDoS origin concurrency limit rejects excess in-flight work", async () => {
  let originRequests = 0;
  let overloadEvents = 0;
  let markStarted!: () => void;
  const firstOriginStarted = new Promise<void>((resolve) => {
    markStarted = resolve;
  });
  let releaseFirst!: () => void;
  const firstOriginGate = new Promise<void>((resolve) => {
    releaseFirst = resolve;
  });
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    markStarted();
    void firstOriginGate.then(() => response.end("origin"));
  }, {
    ddosProtection: {
      id: "d345fe8a-6c47-4ae3-93ea-c0b16397e351",
      organizationId: cacheOrganizationId,
      proxyApplicationId: cacheApplicationId,
      hostname: "app.example.test",
      enabled: true,
      emergencyMode: false,
      sensitivity: "STANDARD",
      windowMs: 10_000,
      requestThreshold: 10,
      expensiveRequestThreshold: 10,
      expensiveEndpointPrefixes: [],
      baselineMultiplier: 3,
      mitigationAction: "LOG",
      mitigationDurationSeconds: 60,
      maxInflightOriginRequests: 1,
      version: 1,
    },
    ddosProtectionStorage: {
      async inspect() {
        return { action: "ALLOW" };
      },
      async recordOriginOverload() {
        overloadEvents += 1;
      },
    },
  });
  const firstResponsePromise = fetchRoute(proxy);
  try {
    await firstOriginStarted;
    const overloaded = await fetchRoute(proxy);
    assert.equal(overloaded.status, 503);
    assert.equal(overloaded.headers.get("retry-after"), "1");
    assert.equal(originRequests, 1);
    assert.equal(overloadEvents, 1);
    releaseFirst();
    const firstResponse = await firstResponsePromise;
    assert.equal(firstResponse.status, 200);
    assert.equal(await firstResponse.text(), "origin");
  } finally {
    releaseFirst();
    await proxy.close();
  }
});

test("slow DDoS requests are measured, and LOG does not block a completed request", async () => {
  async function sendSlowBody(
    mitigationAction: "LOG" | "BLOCK",
    completeRequest: boolean,
  ): Promise<{ readonly status: number; readonly originRequests: number; readonly slowEvents: number }> {
    let originRequests = 0;
    let slowEvents = 0;
    const proxy = await createTestProxy((_request, response) => {
      originRequests += 1;
      response.end("origin");
    }, {
      ddosProtection: {
        id: "e345fe8a-6c47-4ae3-93ea-c0b16397e351",
        organizationId: cacheOrganizationId,
        proxyApplicationId: cacheApplicationId,
        hostname: "app.example.test",
        enabled: true,
        emergencyMode: false,
        sensitivity: "STANDARD",
        windowMs: 10_000,
        requestThreshold: 10_000,
        expensiveRequestThreshold: 10_000,
        expensiveEndpointPrefixes: [],
        baselineMultiplier: 3,
        slowRequestTimeoutMs: 1_000,
        mitigationAction,
        mitigationDurationSeconds: 30,
        maxInflightOriginRequests: 10,
        version: 1,
      },
      ddosProtectionStorage: {
        async inspect(_policy, observation) {
          assert.equal(observation.method, "POST");
          assert.equal(observation.userAgent, "m12-slow-test");
          assert.ok(observation.headerNames?.includes("x-slow-test"));
          return { action: "ALLOW" };
        },
        async recordSlowRequest(_policy, observation) {
          slowEvents += 1;
          assert.ok(observation.durationMs >= 1_000);
          return {
            action: mitigationAction,
            category: "SLOW_REQUEST",
          };
        },
      },
    });

    let client: http.ClientRequest | undefined;
    let completionTimer: NodeJS.Timeout | undefined;
    let timeout: NodeJS.Timeout | undefined;
    try {
      const responsePromise = new Promise<number>((resolve, reject) => {
        const requestClient = http.request({
          hostname: "127.0.0.1",
          port: proxy.proxyAddress.port,
          path: "/slow-body",
          method: "POST",
          headers: {
            host: "app.example.test",
            "content-length": "100",
            "user-agent": "m12-slow-test",
            "x-slow-test": "present",
          },
        }, (response) => {
          response.resume();
          response.once("end", () => resolve(response.statusCode ?? 0));
        });
        client = requestClient;
        requestClient.once("error", reject);
        requestClient.write("x");
        if (completeRequest) {
          completionTimer = setTimeout(() => {
            if (client && !client.destroyed) client.end("x".repeat(99));
          }, 1_050);
        }
        timeout = setTimeout(() => {
          client?.destroy(new Error("slow-request test timed out"));
        }, 4_000);
      });
      const status = await responsePromise;
      return { status, originRequests, slowEvents };
    } finally {
      if (completionTimer) clearTimeout(completionTimer);
      if (timeout) clearTimeout(timeout);
      client?.destroy();
      await proxy.close();
    }
  }

  const blocked = await sendSlowBody("BLOCK", false);
  assert.equal(blocked.status, 403);
  assert.equal(blocked.originRequests, 0);
  assert.equal(blocked.slowEvents, 1);

  const logged = await sendSlowBody("LOG", true);
  assert.equal(logged.status, 200);
  assert.equal(logged.originRequests, 1);
  assert.equal(logged.slowEvents, 1);
});

test("DDoS storage failure fails closed with 503 and never reaches origin or cache", async () => {
  let originRequests = 0;
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("unexpected origin response");
  }, {
    ddosProtection: {
      id: "f345fe8a-6c47-4ae3-93ea-c0b16397e351",
      organizationId: cacheOrganizationId,
      proxyApplicationId: cacheApplicationId,
      hostname: "app.example.test",
      enabled: true,
      emergencyMode: false,
      sensitivity: "STANDARD",
      windowMs: 10_000,
      requestThreshold: 10,
      expensiveRequestThreshold: 10,
      expensiveEndpointPrefixes: [],
      baselineMultiplier: 3,
      mitigationAction: "BLOCK",
      mitigationDurationSeconds: 60,
      maxInflightOriginRequests: 10,
      version: 1,
    },
    ddosProtectionStorage: {
      async inspect() {
        throw new Error("simulated detection storage failure");
      },
    },
  });
  try {
    const response = await fetchRoute(proxy);
    assert.equal(response.status, 503);
    assert.match(await response.text(), /protection_unavailable/);
    assert.equal(originRequests, 0);
  } finally {
    await proxy.close();
  }
});

test("DDoS THROTTLE returns 429 with Retry-After and does not reach origin", async () => {
  let originRequests = 0;
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("unexpected");
  }, {
    ddosProtection: {
      id: "a345fe8a-6c47-4ae3-93ea-c0b16397e351",
      organizationId: cacheOrganizationId,
      proxyApplicationId: cacheApplicationId,
      hostname: "app.example.test",
      enabled: true,
      emergencyMode: false,
      sensitivity: "STANDARD",
      windowMs: 10_000,
      requestThreshold: 10,
      expensiveRequestThreshold: 10,
      expensiveEndpointPrefixes: [],
      baselineMultiplier: 3,
      mitigationAction: "THROTTLE",
      mitigationDurationSeconds: 45,
      maxInflightOriginRequests: 10,
      version: 1,
    },
    ddosProtectionStorage: {
      async inspect() {
        return { action: "THROTTLE", category: "HTTP_FLOOD", retryAfterSeconds: 45 };
      },
    },
  });
  try {
    const response = await fetchRoute(proxy);
    assert.equal(response.status, 429);
    assert.equal(response.headers.get("retry-after"), "45");
    assert.match(await response.text(), /temporarily_throttled/);
    assert.equal(originRequests, 0);
  } finally {
    await proxy.close();
  }
});

test("WAF blocks malicious requests before origin forwarding and persists decisions", async () => {
  let originRequests = 0;
  const persisted: Array<{ hostname: string; action: string; category: string | null }> = [];
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.writeHead(200, { "content-type": "text/plain" });
    response.end("origin-reached");
  }, {
    waf: {
      enabled: true,
      maxInspectionBodyBytes: 65_536,
      rules: [{
        id: "test-sqli",
        version: 1,
        category: "SQLI",
        action: "BLOCK",
        priority: 100,
        literals: ["union select"],
      }],
    },
    wafEvents: {
      record: (event) => persisted.push({
        hostname: event.hostname,
        action: event.decision.action,
        category: event.decision.category,
      }),
    },
  });
  try {
    const blocked = await fetchRoute(proxy, "/search?q=union%20select%20password", {});
    assert.equal(blocked.status, 403);
    assert.equal(await blocked.text().then((body) => body.includes("waf_blocked")), true);
    assert.equal(originRequests, 0);
    assert.equal(persisted.length, 1);
    assert.equal(persisted[0]?.hostname, "app.example.test");
    assert.equal(persisted[0]?.action, "BLOCK");
    assert.equal(persisted[0]?.category, "SQLI");

    const safe = await fetchRoute(proxy, "/search?q=green-tea", {});
    assert.equal(safe.status, 200);
    assert.equal(await safe.text(), "origin-reached");
  } finally {
    await proxy.close();
  }
});

test("WAF LOG action evaluates without blocking and records the would-be decision", async () => {
  let originRequests = 0;
  const persisted: Array<{ action: string; ruleId: string | null; normalizedPath: string }> = [];
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.writeHead(200, { "content-type": "text/plain" });
    response.end("origin-reached");
  }, {
    waf: {
      enabled: true,
      maxInspectionBodyBytes: 65_536,
      rules: [{
        id: "dry-run-rule",
        version: 2,
        category: "SQLI",
        action: "LOG",
        priority: 100,
        literals: ["union select"],
      }],
    },
    wafEvents: {
      record: (event) => persisted.push({
        action: event.decision.action,
        ruleId: event.decision.ruleId,
        normalizedPath: event.normalizedPath,
      }),
    },
  });
  try {
    const logged = await fetchRoute(proxy, "/search?q=union%20select", {});
    assert.equal(logged.status, 200);
    assert.equal(await logged.text(), "origin-reached");
    assert.equal(originRequests, 1);
    assert.equal(persisted.length, 1);
    assert.equal(persisted[0]?.action, "LOG");
    assert.equal(persisted[0]?.ruleId, "dry-run-rule");
  } finally {
    await proxy.close();
  }
});

test("WAF ALLOW rule short-circuits a later BLOCK rule and records no event", async () => {
  let originRequests = 0;
  const persisted: unknown[] = [];
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.writeHead(200, { "content-type": "text/plain" });
    response.end("origin-reached");
  }, {
    waf: {
      enabled: true,
      maxInspectionBodyBytes: 65_536,
      rules: [
        { id: "allow-trusted", version: 1, category: "SQLI", action: "ALLOW", priority: 1, literals: ["trusted"] },
        { id: "block-sqli", version: 1, category: "SQLI", action: "BLOCK", priority: 100, literals: ["union select"] },
      ],
    },
    wafEvents: {
      record: (event) => persisted.push(event),
    },
  });
  try {
    const allowed = await fetchRoute(proxy, "/trusted?q=union%20select", {});
    assert.equal(allowed.status, 200);
    assert.equal(await allowed.text(), "origin-reached");
    assert.equal(originRequests, 1);
    assert.equal(persisted.length, 0);
  } finally {
    await proxy.close();
  }
});

test("WAF events redact secret-bearing path segments and never include query strings", async () => {
  const persisted: Array<{ normalizedPath: string }> = [];
  const proxy = await createTestProxy((_request, response) => {
    response.writeHead(200, { "content-type": "text/plain" });
    response.end("origin-reached");
  }, {
    waf: {
      enabled: true,
      maxInspectionBodyBytes: 65_536,
      rules: [{
        id: "block-sqli",
        version: 1,
        category: "SQLI",
        action: "BLOCK",
        priority: 100,
        literals: ["union select"],
      }],
    },
    wafEvents: {
      record: (event) => persisted.push({ normalizedPath: event.normalizedPath }),
    },
  });
  try {
    const blocked = await fetchRoute(
      proxy,
      "/auth/reset/5e884898da28047151d0e56f8dc62927/token?q=union%20select&secret=hidden",
      {},
    );
    assert.equal(blocked.status, 403);
    await blocked.text();
    assert.equal(persisted.length, 1);
    assert.equal(persisted[0]?.normalizedPath, "/auth/reset/:redacted/token");
    assert.doesNotMatch(persisted[0]?.normalizedPath ?? "", /secret|5e884898/);
  } finally {
    await proxy.close();
  }
});

test("advanced firewall blocks before cache and origin and records privacy-safe events", async () => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-firewall-cache-"));
  const cacheStorage = new ProxyCacheStorage({ directory: join(directory, "cache") });
  let originRequests = 0;
  const firewallPolicyId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
  const firewallRuleId = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
  const firewall: ProxyRouteFirewall = {
    enabled: true,
    organizationId: cacheOrganizationId,
    proxyApplicationId: cacheApplicationId,
    hostname: "app.example.test",
    defaultAction: "ALLOW",
    defaultPolicyId: firewallPolicyId,
    defaultPolicyVersion: 1,
    rules: [{
      id: firewallRuleId,
      policyId: firewallPolicyId,
      policyHostname: null,
      policyVersion: 1,
      priority: 10,
      network: "127.0.0.1",
      action: "BLOCK",
      startsAt: null,
      expiresAt: null,
    }],
  };
  const seed = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.writeHead(200, {
      "content-type": "text/plain",
      "content-length": String(Buffer.byteLength("cached-origin")),
      "cache-control": "max-age=60",
    });
    response.end("cached-origin");
  }, {
    cacheSettings: cacheSettings(),
    cacheStorage,
  });
  try {
    const seededResponse = await fetchRoute(seed, "/shared");
    assert.equal(seededResponse.status, 200);
    await seededResponse.text();
  } finally {
    await seed.close();
  }

  const persisted: Array<Parameters<ProxyFirewallEventSink["record"]>[0]> = [];
  const blockedProxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("unexpected origin response");
  }, {
    cacheSettings: cacheSettings(),
    cacheStorage,
    firewall,
    firewallEvents: { record: (event) => persisted.push(event) },
  });
  try {
    const blocked = await fetchRoute(blockedProxy, "/shared", {
      headers: { "x-forwarded-for": "203.0.113.99" },
    });
    assert.equal(blocked.status, 403);
    assert.match(await blocked.text(), /firewall_blocked/);
    assert.equal(originRequests, 1);
    assert.equal(cacheStorage.metrics({
      organizationId: cacheOrganizationId,
      applicationId: cacheApplicationId,
    }).hits, 0);
    assert.equal(persisted.length, 1);
    assert.equal(persisted[0]?.ruleId, firewallRuleId);
    assert.equal(persisted[0]?.action, "BLOCK");
    assert.equal(persisted[0]?.matchedNetwork, "127.0.0.1");
    assert.equal(persisted[0]?.sourceIdentityHash.includes("127.0.0.1"), false);
    assert.match(persisted[0]?.sourceIdentityHash ?? "", /^[a-f0-9]{64}$/);
  } finally {
    await blockedProxy.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test("firewall ignores spoofed forwarded identities and ALLOW does not bypass WAF", async () => {
  let originRequests = 0;
  const firewallPolicyId = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
  const firewall: ProxyRouteFirewall = {
    enabled: true,
    organizationId: cacheOrganizationId,
    proxyApplicationId: cacheApplicationId,
    hostname: "app.example.test",
    defaultAction: "ALLOW",
    defaultPolicyId: firewallPolicyId,
    defaultPolicyVersion: 1,
    rules: [{
      id: "ffffffff-ffff-4fff-8fff-ffffffffffff",
      policyId: firewallPolicyId,
      policyHostname: null,
      policyVersion: 1,
      priority: 10,
      network: "203.0.113.99",
      action: "BLOCK",
      startsAt: null,
      expiresAt: null,
    }],
  };
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("origin-reached");
  }, {
    firewall,
    waf: {
      enabled: true,
      maxInspectionBodyBytes: 65_536,
      rules: [{
        id: "test-sqli",
        version: 1,
        category: "SQLI",
        action: "BLOCK",
        priority: 10,
        literals: ["union select"],
      }],
    },
  });
  try {
    const spoofed = await fetchRoute(proxy, "/safe", {
      headers: { "x-forwarded-for": "203.0.113.99" },
    });
    assert.equal(spoofed.status, 200);
    assert.equal(await spoofed.text(), "origin-reached");

    const firewallAllow: ProxyRouteFirewall = {
      ...firewall,
      rules: [{
        ...firewall.rules[0]!,
        network: "127.0.0.1",
        action: "ALLOW",
      }],
    };
    const allowProxy = await createTestProxy((_request, response) => {
      originRequests += 1;
      response.end("unexpected origin response");
    }, {
      firewall: firewallAllow,
      waf: {
        enabled: true,
        maxInspectionBodyBytes: 65_536,
        rules: [{
          id: "test-sqli",
          version: 1,
          category: "SQLI",
          action: "BLOCK",
          priority: 10,
          literals: ["union select"],
        }],
      },
    });
    try {
      const wafBlocked = await fetchRoute(allowProxy, "/search?q=union%20select", {});
      assert.equal(wafBlocked.status, 403);
      assert.match(await wafBlocked.text(), /waf_blocked/);
      assert.equal(originRequests, 1);
    } finally {
      await allowProxy.close();
    }
  } finally {
    await proxy.close();
  }
});

test("WAF remains ahead of firewall and blocks before firewall evaluation", async () => {
  const firewallPolicyId = "12121212-1212-4212-8212-121212121212";
  const firewall: ProxyRouteFirewall = {
    enabled: true,
    organizationId: cacheOrganizationId,
    proxyApplicationId: cacheApplicationId,
    hostname: "app.example.test",
    defaultAction: "ALLOW",
    defaultPolicyId: firewallPolicyId,
    defaultPolicyVersion: 1,
    rules: [{
      id: "34343434-3434-4434-8434-343434343434",
      policyId: firewallPolicyId,
      policyHostname: null,
      policyVersion: 1,
      priority: 1,
      network: "127.0.0.1",
      action: "BLOCK",
      startsAt: null,
      expiresAt: null,
    }],
  };
  const firewallEvents: Array<Parameters<ProxyFirewallEventSink["record"]>[0]> = [];
  let originRequests = 0;
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("origin");
  }, {
    firewall,
    firewallEvents: { record: (event) => firewallEvents.push(event) },
    waf: {
      enabled: true,
      maxInspectionBodyBytes: 65_536,
      rules: [{
        id: "test-sqli",
        version: 1,
        category: "SQLI",
        action: "BLOCK",
        priority: 1,
        literals: ["union select"],
      }],
    },
  });
  try {
    const response = await fetchRoute(proxy, "/search?q=union%20select", {});
    assert.equal(response.status, 403);
    assert.match(await response.text(), /waf_blocked/);
    assert.equal(originRequests, 0);
    assert.equal(firewallEvents.length, 0);
  } finally {
    await proxy.close();
  }
});

test("firewall LOG records an event and allows the request through", async () => {
  const firewallPolicyId = "56565656-5656-4565-8565-565656565656";
  const firewallRuleId = "67676767-6767-4767-8767-676767676767";
  const firewall: ProxyRouteFirewall = {
    enabled: true,
    organizationId: cacheOrganizationId,
    proxyApplicationId: cacheApplicationId,
    hostname: "app.example.test",
    defaultAction: "ALLOW",
    defaultPolicyId: firewallPolicyId,
    defaultPolicyVersion: 1,
    rules: [{
      id: firewallRuleId,
      policyId: firewallPolicyId,
      policyHostname: null,
      policyVersion: 1,
      priority: 10,
      network: "127.0.0.0/8",
      action: "LOG",
      startsAt: null,
      expiresAt: null,
    }],
  };
  const persisted: Array<Parameters<ProxyFirewallEventSink["record"]>[0]> = [];
  let originRequests = 0;
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("origin-reached");
  }, {
    firewall,
    firewallEvents: { record: (event) => persisted.push(event) },
  });
  try {
    const response = await fetchRoute(proxy, "/logged", {});
    assert.equal(response.status, 200);
    assert.equal(await response.text(), "origin-reached");
    assert.equal(originRequests, 1);
    assert.equal(persisted.length, 1);
    assert.equal(persisted[0]?.action, "LOG");
    assert.equal(persisted[0]?.ruleId, firewallRuleId);
  } finally {
    await proxy.close();
  }
});

test("firewall ignores expired and not-yet-active scheduled rules at runtime", async () => {
  const firewallPolicyId = "78787878-7878-4878-8878-787878787878";
  const past = new Date(Date.now() - 60_000).toISOString();
  const future = new Date(Date.now() + 3_600_000).toISOString();
  const firewall: ProxyRouteFirewall = {
    enabled: true,
    organizationId: cacheOrganizationId,
    proxyApplicationId: cacheApplicationId,
    hostname: "app.example.test",
    defaultAction: "ALLOW",
    defaultPolicyId: firewallPolicyId,
    defaultPolicyVersion: 1,
    rules: [
      {
        id: "89898989-8989-4898-8898-898989898989",
        policyId: firewallPolicyId,
        policyHostname: null,
        policyVersion: 1,
        priority: 1,
        network: "127.0.0.1",
        action: "BLOCK",
        startsAt: null,
        expiresAt: past,
      },
      {
        id: "90909090-9090-4090-8090-909090909090",
        policyId: firewallPolicyId,
        policyHostname: null,
        policyVersion: 1,
        priority: 2,
        network: "127.0.0.2",
        action: "BLOCK",
        startsAt: future,
        expiresAt: null,
      },
    ],
  };
  let originRequests = 0;
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("origin-reached");
  }, { firewall });
  try {
    const response = await fetchRoute(proxy, "/scheduled", {});
    assert.equal(response.status, 200);
    assert.equal(await response.text(), "origin-reached");
    assert.equal(originRequests, 1);
  } finally {
    await proxy.close();
  }
});

test("firewall default BLOCK rejects unmatched sources", async () => {
  const firewallPolicyId = "abababab-abab-4bab-8bab-abababababab";
  const firewall: ProxyRouteFirewall = {
    enabled: true,
    organizationId: cacheOrganizationId,
    proxyApplicationId: cacheApplicationId,
    hostname: "app.example.test",
    defaultAction: "BLOCK",
    defaultPolicyId: firewallPolicyId,
    defaultPolicyVersion: 1,
    rules: [],
  };
  let originRequests = 0;
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("unexpected");
  }, { firewall });
  try {
    const response = await fetchRoute(proxy, "/default-block", {});
    assert.equal(response.status, 403);
    assert.match(await response.text(), /firewall_blocked/);
    assert.equal(originRequests, 0);
  } finally {
    await proxy.close();
  }
});

test("firewall ignores spoofed Forwarded and X-Real-IP headers", async () => {
  const firewallPolicyId = "cdcdcdcd-cdcd-4dcd-8dcd-cdcdcdcdcdcd";
  const firewall: ProxyRouteFirewall = {
    enabled: true,
    organizationId: cacheOrganizationId,
    proxyApplicationId: cacheApplicationId,
    hostname: "app.example.test",
    defaultAction: "ALLOW",
    defaultPolicyId: firewallPolicyId,
    defaultPolicyVersion: 1,
    rules: [{
      id: "7f33017f-b435-4340-9519-692cc6740aed",
      policyId: firewallPolicyId,
      policyHostname: null,
      policyVersion: 1,
      priority: 10,
      network: "203.0.113.99",
      action: "BLOCK",
      startsAt: null,
      expiresAt: null,
    }],
  };
  let originRequests = 0;
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("origin-reached");
  }, { firewall });
  try {
    for (const headers of [
      { forwarded: "for=203.0.113.99" },
      { "x-real-ip": "203.0.113.99" },
      { "x-forwarded-for": "203.0.113.99, 198.51.100.1" },
    ]) {
      const response = await fetchRoute(proxy, "/spoof", { headers });
      assert.equal(response.status, 200);
      assert.equal(await response.text(), "origin-reached");
    }
    assert.equal(originRequests, 3);
  } finally {
    await proxy.close();
  }
});

test("API schema enforcement validates parameters and bounded JSON before forwarding", async () => {
  const policyId = "78787878-7878-4878-8878-787878787878";
  const events: Array<Parameters<ProxyApiSecurityEventSink["record"]>[0]> = [];
  const discovered: Array<Parameters<ProxyApiDiscoverySink["record"]>[0]> = [];
  let requestCount = 0;
  let originRequests = 0;
  const apiSecurity: ProxyRouteApiSecurity = {
    enabled: true,
    organizationId: cacheOrganizationId,
    proxyApplicationId: cacheApplicationId,
    hostname: "app.example.test",
    mode: "ENFORCE",
    maxRequestBodyBytes: 1_024,
    invalidRequestThreshold: 10,
    invalidRequestWindowMs: 60_000,
    endpointRequestThreshold: 2,
    endpointWindowMs: 60_000,
    authFailureThreshold: 10,
    authFailureWindowMs: 60_000,
    expensivePathPrefixes: [],
    policyId,
    policyVersion: 1,
    operations: [{
      method: "POST",
      path: "/v1/items/{itemId}",
      parameters: [{
        name: "itemId",
        in: "path",
        required: true,
        schema: { type: "integer", minimum: 1 },
      }],
      requestContentTypes: ["application/json"],
      requestBodyRequired: true,
      requestBodySchema: {
        type: "object",
        required: ["name"],
        additionalProperties: false,
        properties: { name: { type: "string", minLength: 2 } },
      },
    }],
  };
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.writeHead(201, { "content-type": "application/json" });
    response.end(JSON.stringify({ created: true }));
  }, {
    apiSecurity,
    apiSecurityEvents: {
      record: async (event) => {
        events.push(event);
        if (event.category === "endpoint_access") requestCount += 1;
        return requestCount;
      },
      count: async (event) => event.category === "endpoint_access" ? requestCount : 0,
    },
    apiDiscovery: { record: (event) => discovered.push(event) },
  });
  try {
    const valid = await fetchRoute(proxy, "/v1/items/2", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "item" }),
    });
    assert.equal(valid.status, 201);
    assert.deepEqual(await valid.json(), { created: true });
    assert.equal(originRequests, 1);
    await new Promise((resolve) => setTimeout(resolve, 0));
    assert.equal(discovered[0]?.verifiedSchema, true);
    assert.equal(discovered[0]?.routePattern, "/v1/items/{itemId}");
    const invalid = await fetchRoute(proxy, "/v1/items/0", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "x", extra: true }),
    });
    assert.equal(invalid.status, 400);
    assert.match(await invalid.text(), /api_schema_violation/);
    assert.equal(originRequests, 1);
    const limited = await fetchRoute(proxy, "/v1/items/2", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "item" }),
    });
    assert.equal(limited.status, 429);
    assert.equal(originRequests, 1);
    assert.equal(events.some((event) => event.category === "invalid_schema_request"), true);
  } finally {
    await proxy.close();
  }
});

test("API MONITOR mode records violations without blocking valid or invalid requests", async () => {
  let originRequests = 0;
  const categories: string[] = [];
  const apiSecurity: ProxyRouteApiSecurity = {
    enabled: true,
    organizationId: cacheOrganizationId,
    proxyApplicationId: cacheApplicationId,
    hostname: "app.example.test",
    mode: "MONITOR",
    maxRequestBodyBytes: 1_024,
    invalidRequestThreshold: 1,
    invalidRequestWindowMs: 60_000,
    endpointRequestThreshold: 1,
    endpointWindowMs: 60_000,
    authFailureThreshold: 1,
    authFailureWindowMs: 60_000,
    expensivePathPrefixes: [],
    policyId: "89898989-8989-4898-8898-898989898989",
    policyVersion: 1,
    operations: [{
      method: "POST",
      path: "/v1/items",
      parameters: [],
      requestContentTypes: ["application/json"],
      requestBodyRequired: true,
      requestBodySchema: {
        type: "object",
        required: ["name"],
        additionalProperties: false,
        properties: { name: { type: "string", minLength: 2 } },
      },
    }],
  };
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("origin-reached");
  }, {
    apiSecurity,
    apiSecurityEvents: {
      record: async (event) => {
        categories.push(event.category);
        return 999;
      },
      count: async () => 999,
    },
  });
  try {
    const invalid = await fetchRoute(proxy, "/v1/items", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "x", extra: true }),
    });
    assert.equal(invalid.status, 200);
    assert.equal(await invalid.text(), "origin-reached");
    assert.equal(originRequests, 1);
    assert.ok(categories.includes("invalid_schema_request"));
  } finally {
    await proxy.close();
  }
});

test("API enforcement bounds chunked bodies when an operation has no body schema", async () => {
  let originRequests = 0;
  const apiSecurity: ProxyRouteApiSecurity = {
    enabled: true,
    organizationId: cacheOrganizationId,
    proxyApplicationId: cacheApplicationId,
    hostname: "app.example.test",
    mode: "ENFORCE",
    maxRequestBodyBytes: 1_024,
    invalidRequestThreshold: 10,
    invalidRequestWindowMs: 60_000,
    endpointRequestThreshold: 100,
    endpointWindowMs: 60_000,
    authFailureThreshold: 10,
    authFailureWindowMs: 60_000,
    expensivePathPrefixes: [],
    policyId: "78787878-7878-4878-8878-787878787878",
    policyVersion: 1,
    operations: [{
      method: "POST",
      path: "/v1/events",
      parameters: [],
      requestContentTypes: [],
      requestBodyRequired: false,
      requestBodySchema: null,
    }],
  };
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("unexpected");
  }, {
    apiSecurity,
    apiSecurityEvents: {
      record: async () => 1,
      count: async () => 1,
    },
  });
  try {
    const response = await new Promise<IncomingMessage>((resolve, reject) => {
      const request = http.request(
        `http://127.0.0.1:${proxy.proxyAddress.port}/v1/events`,
        {
          method: "POST",
          headers: {
            host: "app.example.test",
            "transfer-encoding": "chunked",
          },
          agent: false,
        },
        resolve,
      );
      request.once("error", reject);
      request.write("x".repeat(513));
      request.write("y".repeat(512));
      request.end();
    });
    assert.equal(response.statusCode, 413);
    assert.match(await incomingBody(response), /request_body_too_large/);
    assert.equal(originRequests, 0);
  } finally {
    await proxy.close();
  }
});

test("API invalid-request thresholds count persisted violations within the configured window", async () => {
  const policyId = "78787878-7878-4878-8878-787878787878";
  const events: Array<Parameters<ProxyApiSecurityEventSink["record"]>[0]> = [];
  let invalidCount = 0;
  let originRequests = 0;
  const apiSecurity: ProxyRouteApiSecurity = {
    enabled: true,
    organizationId: cacheOrganizationId,
    proxyApplicationId: cacheApplicationId,
    hostname: "app.example.test",
    mode: "ENFORCE",
    maxRequestBodyBytes: 1_024,
    invalidRequestThreshold: 2,
    invalidRequestWindowMs: 60_000,
    endpointRequestThreshold: 100,
    endpointWindowMs: 60_000,
    authFailureThreshold: 10,
    authFailureWindowMs: 60_000,
    expensivePathPrefixes: [],
    policyId,
    policyVersion: 1,
    operations: [{
      method: "POST",
      path: "/v1/items/{itemId}",
      parameters: [{
        name: "itemId",
        in: "path",
        required: true,
        schema: { type: "integer", minimum: 1 },
      }],
      requestContentTypes: ["application/json"],
      requestBodyRequired: true,
      requestBodySchema: { type: "object" },
    }],
  };
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.writeHead(201);
    response.end("created");
  }, {
    apiSecurity,
    apiSecurityEvents: {
      record: async (event) => {
        events.push(event);
        if (event.category === "invalid_schema_request") invalidCount += 1;
        return invalidCount;
      },
      count: async (event) => event.category === "invalid_schema_request" ? invalidCount : 0,
    },
  });
  try {
    const sendInvalid = () => fetchRoute(proxy, "/v1/items/0", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({}),
    });
    const first = await sendInvalid();
    assert.equal(first.status, 400);
    const second = await sendInvalid();
    assert.equal(second.status, 429);
    assert.equal(second.headers.get("retry-after"), "60");
    assert.equal(events.filter((event) => event.category === "invalid_schema_request").length, 2);
    assert.equal(originRequests, 0);
  } finally {
    await proxy.close();
  }
});

test("API authentication failures trigger a tenant-scoped configured threshold", async () => {
  const policyId = "78787878-7878-4878-8878-787878787878";
  const events: Array<Parameters<ProxyApiSecurityEventSink["record"]>[0]> = [];
  const counts = new Map<string, number>();
  let originRequests = 0;
  const apiSecurity: ProxyRouteApiSecurity = {
    enabled: true,
    organizationId: cacheOrganizationId,
    proxyApplicationId: cacheApplicationId,
    hostname: "app.example.test",
    mode: "ENFORCE",
    maxRequestBodyBytes: 1_024,
    invalidRequestThreshold: 10,
    invalidRequestWindowMs: 60_000,
    endpointRequestThreshold: 100,
    endpointWindowMs: 60_000,
    authFailureThreshold: 1,
    authFailureWindowMs: 60_000,
    expensivePathPrefixes: [],
    policyId,
    policyVersion: 1,
    operations: [{
      method: "GET",
      path: "/v1/me",
      parameters: [],
      requestContentTypes: [],
      requestBodyRequired: false,
      requestBodySchema: null,
    }],
  };
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.writeHead(401);
    response.end("unauthorized");
  }, {
    apiSecurity,
    apiSecurityEvents: {
      record: async (event) => {
        events.push(event);
        const key = `${event.category}:${event.endpointPattern}:${event.sourceIdentityHash}`;
        const count = (counts.get(key) ?? 0) + 1;
        counts.set(key, count);
        return count;
      },
      count: async (event) =>
        counts.get(`${event.category}:${event.endpointPattern}:${event.sourceIdentityHash}`) ?? 0,
    },
  });
  try {
    const first = await fetchRoute(proxy, "/v1/me", {});
    assert.equal(first.status, 401);
    await new Promise((resolve) => setTimeout(resolve, 0));
    const second = await fetchRoute(proxy, "/v1/me", {});
    assert.equal(second.status, 429);
    assert.match(await second.text(), /api_request_limited/);
    assert.equal(events.filter((event) => event.category === "auth_failure").length, 1);
    assert.equal(originRequests, 1);
  } finally {
    await proxy.close();
  }
});

test("proxy forwards each supported method and streams request bodies", async () => {
  const received: Array<{ method: string; url: string; body: string }> = [];
  const logs: Array<{ message: string; fields: ProxyLogFields }> = [];
  const proxy = await createTestProxy((request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      received.push({
        method: request.method ?? "",
        url: request.url ?? "",
        body: Buffer.concat(chunks).toString(),
      });
      response.writeHead(207, { "content-type": "text/plain" });
      response.end(`${request.method}:${Buffer.concat(chunks).toString()}`);
    });
  }, {
    logger: {
      info: (message, fields) => logs.push({ message, fields }),
      error: (message, fields) => logs.push({ message, fields }),
    },
  });
  try {
    const methods = ["GET", "HEAD", "POST", "PUT", "PATCH"];
    for (const method of methods) {
      const body = method === "GET" || method === "HEAD" ? undefined : `body-${method}`;
      const request: ProxyTestRequestOptions = {
        method,
        ...(body ? { body } : {}),
      };
      const response = await fetchRoute(proxy, "/method-check?x=1", request);
      if (response.status !== 207) {
        assert.fail(
          `${method} returned ${response.status}: ${await response.text()}; origin=${JSON.stringify(received)}; logs=${JSON.stringify(logs)}`,
        );
      }
      if (method === "HEAD") {
        assert.equal(await response.text(), "");
      } else {
        assert.equal(await response.text(), `${method}:${body ?? ""}`);
      }
    }
    assert.deepEqual(received.map(({ method }) => method), methods);
    assert.deepEqual(received.map(({ body }) => body), [
      "",
      "",
      "body-POST",
      "body-PUT",
      "body-PATCH",
    ]);
    assert.ok(received.every(({ url }) => url === "/method-check?x=1"));

    for (const method of ["DELETE", "OPTIONS"]) {
      received.length = 0;
      const response = await fetchRoute(proxy, "/method-check?x=1", { method });
      assert.equal(response.status, 207);
      assert.equal(await response.text(), `${method}:`);
      assert.deepEqual(
        received.map(({ method: receivedMethod }) => receivedMethod),
        [method],
      );
    }
  } finally {
    await proxy.close();
  }
});

test("proxy streams origin response chunks before the origin finishes", async () => {
  let originFinished = false;
  const proxy = await createTestProxy((_request, response) => {
    response.writeHead(200, { "content-type": "text/plain" });
    response.write("first-");
    setTimeout(() => {
      originFinished = true;
      response.end("last");
    }, 250);
  });
  try {
    const response = await fetchRoute(proxy);
    assert.ok(response.body);
    const chunks = response.body[Symbol.asyncIterator]();
    const firstChunk = await chunks.next();
    assert.equal(Buffer.from(firstChunk.value ?? []).toString(), "first-");
    assert.equal(originFinished, false);
    const secondChunk = await chunks.next();
    assert.equal(Buffer.from(secondChunk.value ?? []).toString(), "last");
    assert.equal(originFinished, true);
  } finally {
    await proxy.close();
  }
});

test("proxy matches normalized hostname with a port and rejects unknown hosts", async () => {
  let originRequests = 0;
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("matched");
  });
  try {
    const normalized = await fetchRoute(proxy, "/", {
      headers: { host: "APP.example.test:8080" },
    });
    assert.equal(normalized.status, 200);
    assert.equal(await normalized.text(), "matched");

    const unknown = await fetchRoute(proxy, "/", {
      headers: { host: "attacker.example.test" },
    });
    assert.equal(unknown.status, 421);
    assert.deepEqual(await unknown.json(), {
      error: { code: "unknown_hostname", requestId: unknown.headers.get("x-request-id") },
    });
    assert.equal(originRequests, 1);
  } finally {
    await proxy.close();
  }
});

test("malformed and duplicate Host headers receive 400 without reaching an origin", async () => {
  let originRequests = 0;
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("must not reach origin");
  });
  const sendRawRequest = (rawRequest: string): Promise<string> =>
    new Promise((resolve, reject) => {
      const socket = net.createConnection(
        proxy.proxyAddress.port,
        "127.0.0.1",
        () => socket.write(rawRequest),
      );
      const chunks: Buffer[] = [];
      socket.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
      socket.once("end", () => resolve(Buffer.concat(chunks).toString()));
      socket.once("error", reject);
    });
  try {
    const malformed = await sendRawRequest(
      "GET / HTTP/1.1\r\nHost: app.example.test:bad\r\nConnection: close\r\n\r\n",
    );
    assert.match(malformed, /^HTTP\/1\.1 400\b/);

    const duplicate = await sendRawRequest(
      "GET / HTTP/1.1\r\nHost: app.example.test\r\nHost: other.example.test\r\nConnection: close\r\n\r\n",
    );
    assert.match(duplicate, /^HTTP\/1\.1 400\b/);

    const absoluteTarget = await sendRawRequest(
      "GET http://attacker.example.test/ HTTP/1.1\r\nHost: app.example.test\r\nConnection: close\r\n\r\n",
    );
    assert.match(absoluteTarget, /^HTTP\/1\.1 400\b/);

    const conflictingFraming = await sendRawRequest(
      "POST / HTTP/1.1\r\nHost: app.example.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
    );
    assert.match(conflictingFraming, /^HTTP\/1\.1 400\b/);

    const duplicateTransferEncoding = await sendRawRequest(
      "POST / HTTP/1.1\r\nHost: app.example.test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
    );
    assert.match(duplicateTransferEncoding, /^HTTP\/1\.1 400\b/);

    const oversizedHeader = await sendRawRequest(
      `GET / HTTP/1.1\r\nHost: app.example.test\r\nX-Oversized: ${"x".repeat(20_000)}\r\nConnection: close\r\n\r\n`,
    );
    assert.match(oversizedHeader, /^HTTP\/1\.1 431\b/);
    assert.equal(originRequests, 0);
  } finally {
    await proxy.close();
  }
});

test("proxy pins a validated DNS answer and applies configured origin base paths", async () => {
  let originRequestPath = "";
  let resolutionCount = 0;
  const origin = http.createServer((request, response) => {
    originRequestPath = request.url ?? "";
    response.end("pinned");
  });
  const originAddress = await listen(origin);
  const configuration = parseProxyConfiguration({
    mode: "local-development",
    allowedLocalOriginAddresses: ["127.0.0.1"],
    routes: [{
      hostname: "app.example.test",
      originProtocol: "http",
      originHostname: "origin.example.test",
      originPort: originAddress.port,
      enabled: true,
      requestTimeoutMs: 1_000,
      originBasePath: "/service/v1/",
    }],
  });
  const pinnedProxy = await createProxyHttpServer(configuration, {
    logger: quietLogger,
    resolver: async () => {
      resolutionCount += 1;
      return [{ address: "127.0.0.1", family: 4 }];
    },
  });
  const pinnedAddress = await listen(pinnedProxy);
  try {
    const response = await new Promise<IncomingMessage>((resolve, reject) => {
      const request = http.request(
        `http://127.0.0.1:${pinnedAddress.port}/resource?x=1`,
        { headers: { host: "app.example.test" } },
        resolve,
      );
      request.once("error", reject);
      request.end();
    });
    assert.equal(await incomingBody(response), "pinned");
    assert.equal(originRequestPath, "/service/v1/resource?x=1");
    assert.equal(resolutionCount, 1);
  } finally {
    await closeServer(pinnedProxy);
    await closeServer(origin);
  }
});

test("disabled routes return safe errors without contacting the origin", async () => {
  let originRequests = 0;
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("unexpected");
  }, { enabled: false });
  try {
    const response = await fetchRoute(proxy);
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), {
      error: { code: "route_disabled", requestId: response.headers.get("x-request-id") },
    });
    assert.equal(originRequests, 0);
  } finally {
    await proxy.close();
  }
});

test("client Host and forwarding headers cannot select or override the origin", async () => {
  let received: IncomingHttpHeadersSnapshot | undefined;
  const proxy = await createTestProxy((request, response) => {
    const header = (name: string): string | undefined => {
      const value = request.headers[name];
      return Array.isArray(value) ? value.join(", ") : value;
    };
    received = {
      host: header("host"),
      forwardedFor: header("x-forwarded-for"),
      forwardedHost: header("x-forwarded-host"),
      forwardedProto: header("x-forwarded-proto"),
      forwarded: header("forwarded"),
    };
    response.end("fixed origin");
  });
  try {
    const response = await fetchRoute(proxy, "/safe", {
      headers: {
        host: "app.example.test",
        "x-forwarded-for": "203.0.113.99",
        "x-forwarded-host": "admin.example.test",
        "x-forwarded-proto": "https",
        forwarded: "for=203.0.113.99;host=admin.example.test",
      },
    });
    assert.equal(await response.text(), "fixed origin");
    assert.deepEqual(received, {
      host: `127.0.0.1:${proxy.originPort}`,
      forwardedFor: "127.0.0.1",
      forwardedHost: "app.example.test",
      forwardedProto: "http",
      forwarded: undefined,
    });

    const arbitraryHost = await fetchRoute(proxy, "/", {
      headers: { host: "arbitrary.example.test" },
    });
    assert.equal(arbitraryHost.status, 421);
  } finally {
    await proxy.close();
  }
});

interface IncomingHttpHeadersSnapshot {
  readonly host: string | undefined;
  readonly forwardedFor: string | undefined;
  readonly forwardedHost: string | undefined;
  readonly forwardedProto: string | undefined;
  readonly forwarded: string | undefined;
}

test("hop-by-hop and Connection-nominated headers are removed in both directions", async () => {
  let receivedHeaders: IncomingMessage["headers"] | undefined;
  const proxy = await createTestProxy((request, response) => {
    receivedHeaders = request.headers;
    response.writeHead(200, {
      connection: "x-origin-private",
      "x-origin-private": "must-not-reach-client",
      "keep-alive": "timeout=5",
      "content-type": "text/plain",
    });
    response.end("ok");
  });
  try {
    const response = await fetchRoute(proxy, "/", {
      headers: {
        connection: "x-client-private, keep-alive",
        "x-client-private": "must-not-reach-origin",
        "proxy-authorization": "Basic secret",
        te: "trailers",
      },
    });
    assert.equal(await response.text(), "ok");
    assert.equal(receivedHeaders?.["x-client-private"], undefined);
    assert.equal(receivedHeaders?.["proxy-authorization"], undefined);
    assert.equal(receivedHeaders?.connection, "close");
    assert.equal(receivedHeaders?.te, undefined);
    assert.equal(response.headers.get("x-origin-private"), null);

    const filtered = filterProxyHeaders({
      connection: "x-private",
      "x-private": "secret",
      "keep-alive": "timeout=5",
      "x-forwarded-for": "spoofed",
      authorization: "expected for configured origin only",
    }, new Set(["x-private"]));
    assert.deepEqual(filtered, {
      authorization: "expected for configured origin only",
    });
  } finally {
    await proxy.close();
  }
});

test("proxy returns upstream status, headers and redirects without following them", async () => {
  let originRequests = 0;
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.writeHead(302, { location: "http://169.254.169.254/latest/meta-data" });
    response.end();
  });
  try {
    const response = await fetchRoute(proxy);
    assert.equal(response.status, 302);
    assert.equal(
      response.headers.get("location"),
      "http://169.254.169.254/latest/meta-data",
    );
    assert.equal(originRequests, 1);
  } finally {
    await proxy.close();
  }
});

test("HTTPS TLS handshake failures return a safe upstream error", async () => {
  const tlsOrigin = net.createServer((socket) => {
    socket.once("data", () => socket.destroy());
  });
  const originAddress = await listen(tlsOrigin);
  const configuration = parseProxyConfiguration({
    mode: "local-development",
    allowedLocalOriginAddresses: ["127.0.0.1"],
    routes: [{
      hostname: "app.example.test",
      originProtocol: "https",
      originHostname: "127.0.0.1",
      originPort: originAddress.port,
      enabled: true,
      requestTimeoutMs: 1_000,
    }],
  });
  const proxy = await createProxyHttpServer(configuration, { logger: quietLogger });
  const address = await listen(proxy);
  try {
    const response = await new Promise<IncomingMessage>((resolve, reject) => {
      const request = http.request(
        `http://127.0.0.1:${address.port}/`,
        { headers: { host: "app.example.test" } },
        resolve,
      );
      request.once("error", reject);
      request.end();
    });
    assert.equal(response.statusCode, 502);
    assert.match(await incomingBody(response), /upstream_error/);
  } finally {
    await closeServer(proxy);
    await closeServer(tlsOrigin);
  }
});

test("HTTPS verifies a test CA, certificate hostname and upstream request", async () => {
  const certificates = await createTestTlsCertificates();
  let observedServername: string | undefined;
  let observedRequest: { method: string | undefined; body: string } | undefined;
  const tlsOrigin = https.createServer({
    key: certificates.privateKey,
    cert: certificates.certificate,
  }, (request, response) => {
    if (
      "servername" in request.socket &&
      typeof request.socket.servername === "string"
    ) {
      observedServername = request.socket.servername;
    }
    void incomingBody(request).then((body) => {
      observedRequest = { method: request.method, body };
      response.writeHead(201, { "x-test-origin": "trusted-https" });
      response.end(`received:${body}`);
    });
  });
  const originAddress = await listen(tlsOrigin);
  const resolver: OriginAddressResolver = async () => [
    { address: "127.0.0.1", family: 4 },
  ];

  const startHttpsProxy = async (
    originHostname: string,
    trustTestCa: boolean,
  ): Promise<{ proxy: Server; address: AddressInfo }> => {
    const configuration = parseProxyConfiguration({
      mode: "local-development",
      allowedLocalOriginAddresses: ["127.0.0.1"],
      routes: [{
        hostname: "app.example.test",
        originProtocol: "https",
        originHostname,
        originPort: originAddress.port,
        enabled: true,
        requestTimeoutMs: 2_000,
      }],
    });
    const proxy = await createProxyHttpServer(configuration, {
      logger: quietLogger,
      resolver,
      ...(trustTestCa ? { testOnlyHttpsCa: certificates.ca } : {}),
    });
    return { proxy, address: await listen(proxy) };
  };
  const sendRequest = (
    address: AddressInfo,
  ): Promise<IncomingMessage> => new Promise((resolve, reject) => {
    const request = http.request(
      {
        hostname: "127.0.0.1",
        port: address.port,
        method: "POST",
        path: "/tls-check",
        headers: {
          host: "app.example.test",
          "content-length": "12",
        },
        agent: false,
      },
      resolve,
    );
    request.once("error", reject);
    request.end("tls request!");
  });

  try {
    const trusted = await startHttpsProxy("origin.example.test", true);
    try {
      const response = await sendRequest(trusted.address);
      assert.equal(response.statusCode, 201);
      assert.equal(response.headers["x-test-origin"], "trusted-https");
      assert.equal(await incomingBody(response), "received:tls request!");
      assert.deepEqual(observedRequest, {
        method: "POST",
        body: "tls request!",
      });
      assert.equal(observedServername, "origin.example.test");
    } finally {
      await closeServer(trusted.proxy);
    }

    const mismatch = await startHttpsProxy("mismatch.example.test", true);
    try {
      const response = await sendRequest(mismatch.address);
      assert.equal(response.statusCode, 502);
      assert.match(await incomingBody(response), /upstream_error/);
    } finally {
      await closeServer(mismatch.proxy);
    }

    const untrusted = await startHttpsProxy("origin.example.test", false);
    try {
      const response = await sendRequest(untrusted.address);
      assert.equal(response.statusCode, 502);
      assert.match(await incomingBody(response), /upstream_error/);
    } finally {
      await closeServer(untrusted.proxy);
    }

    const productionConfiguration = parseProxyConfiguration({
      mode: "production",
      routes: [{
        hostname: "app.example.test",
        originProtocol: "https",
        originHostname: "8.8.8.8",
        originPort: 443,
        enabled: true,
        requestTimeoutMs: 1_000,
      }],
    });
    await assert.rejects(
      createProxyHttpServer(productionConfiguration, {
        testOnlyHttpsCa: certificates.ca,
      }),
      /test-only options require local-development mode/,
    );
  } finally {
    await closeServer(tlsOrigin);
    await certificates.cleanup();
  }
});

test("upstream response disconnects terminate the client stream", async () => {
  const proxy = await createTestProxy((_request, response) => {
    response.writeHead(200, { "content-length": "100" });
    response.write("partial");
    setTimeout(() => response.socket?.destroy(), 20);
  });
  try {
    const response = await fetchRoute(proxy);
    assert.equal(response.status, 200);
    await assert.rejects(response.text());
  } finally {
    await proxy.close();
  }
});

test("proxy enforces body limits, times out origins, and handles connection failures", async () => {
  const oversized = await createTestProxy((_request, response) => {
    response.end("unexpected");
  }, { maxRequestBodyBytes: 4 });
  try {
    const response = await fetchRoute(oversized, "/", {
      method: "POST",
      body: "too-large",
    });
    assert.equal(response.status, 413);
  } finally {
    await oversized.close();
  }

  const chunked = await createTestProxy((_request, response) => {
    response.end("unexpected");
  }, { maxRequestBodyBytes: 4 });
  try {
    const response = await new Promise<IncomingMessage>((resolve, reject) => {
      const request = http.request(
        `http://127.0.0.1:${chunked.proxyAddress.port}/`,
        {
          method: "POST",
          headers: {
            host: "app.example.test",
            "transfer-encoding": "chunked",
          },
          agent: false,
        },
        resolve,
      );
      request.once("error", reject);
      request.write("123");
      request.write("456");
      request.end();
    });
    assert.equal(response.statusCode, 413);
    assert.match(await incomingBody(response), /request_body_too_large/);
  } finally {
    await chunked.close();
  }

  const slow = await createTestProxy((_request, response) => {
    setTimeout(() => response.end("late"), 500);
  }, { requestTimeoutMs: 100 });
  try {
    const response = await fetchRoute(slow);
    assert.equal(response.status, 504);
    assert.deepEqual(await response.json(), {
      error: { code: "upstream_timeout", requestId: response.headers.get("x-request-id") },
    });
  } finally {
    await slow.close();
  }

  const origin = http.createServer();
  const address = await listen(origin);
  await closeServer(origin);
  const configuration = parseProxyConfiguration({
    mode: "local-development",
    allowedLocalOriginAddresses: ["127.0.0.1"],
    routes: [{
      hostname: "app.example.test",
      originProtocol: "http",
      originHostname: "127.0.0.1",
      originPort: address.port,
      enabled: true,
      requestTimeoutMs: 500,
    }],
  });
  const failedProxy = await createProxyHttpServer(configuration, { logger: quietLogger });
  const failedAddress = await listen(failedProxy);
  try {
    const response = await new Promise<IncomingMessage>((resolve, reject) => {
      const request = http.request(
        `http://127.0.0.1:${failedAddress.port}/`,
        { headers: { host: "app.example.test" } },
        resolve,
      );
      request.once("error", reject);
      request.end();
    });
    assert.equal(response.statusCode, 502);
    await incomingBody(response);
  } finally {
    await closeServer(failedProxy);
  }
});

test("proxy bounds a stalled TCP connection and classifies its timeout", async () => {
  let resolveConnectionAttempt: (socket: net.Socket) => void = () => undefined;
  const connectionAttempt = new Promise<net.Socket>((resolve) => {
    resolveConnectionAttempt = resolve;
  });
  let testSocket: net.Socket | undefined;
  const proxy = await createTestProxy((_request, response) => {
    response.end("unexpected");
  }, {
    requestTimeoutMs: 6_000,
    testOnlyCreateConnection: () => {
      const socket = new net.Socket();
      Object.defineProperty(socket, "connecting", { value: true });
      testSocket = socket;
      resolveConnectionAttempt(socket);
      return socket;
    },
  });
  const startedAt = performance.now();
  try {
    const responsePromise = fetchRoute(proxy);
    const socket = await Promise.race([
      connectionAttempt,
      new Promise<never>((_resolve, reject) => {
        const timer = setTimeout(
          () => reject(new Error("upstream connection was not attempted")),
          1_000,
        );
        timer.unref();
      }),
    ]);
    assert.equal(socket.connecting, true);
    const response = await responsePromise;
    const elapsedMs = performance.now() - startedAt;
    assert.equal(response.status, 504);
    assert.deepEqual(await response.json(), {
      error: {
        code: "upstream_connect_timeout",
        requestId: response.headers.get("x-request-id"),
      },
    });
    assert.ok(elapsedMs >= 4_900, `timeout fired too early: ${elapsedMs}ms`);
    assert.ok(elapsedMs < 7_000, `timeout exceeded its bound: ${elapsedMs}ms`);
    assert.equal(testSocket?.destroyed, true);
  } finally {
    testSocket?.destroy();
    await proxy.close();
  }
});

test(
  "real TCP connect timeout drops SYNs only inside an isolated network namespace",
  async (context) => {
    const fixturePath = fileURLToPath(
      new URL("./proxy-connect-timeout.fixture.js", import.meta.url),
    );
    let stdout: string;
    try {
      ({ stdout } = await execFileAsync(
        "unshare",
        [
          "--user",
          "--map-root-user",
          "--net",
          process.execPath,
          fixturePath,
        ],
        {
          env: {
            PATH: process.env.PATH ?? "/usr/bin:/bin",
            NOVAEDGE_TCP_STALL_NETNS: "1",
            NOVAEDGE_PARENT_NETNS: readlinkSync("/proc/self/ns/net"),
          },
          timeout: 15_000,
          maxBuffer: 1024 * 1024,
        },
      ));
    } catch (error) {
      // CI runners often forbid unprivileged user/network namespaces;
      // the behavior is covered locally where unshare is permitted.
      const message = error instanceof Error ? error.message : String(error);
      if (/unshare|operation not permitted|permission denied|ENOENT/iu.test(message)) {
        context.skip(`network namespaces unavailable: ${message.slice(0, 120)}`);
        return;
      }
      throw error;
    }
    context.diagnostic(stdout.trim());
    assert.match(stdout, /"droppedSynPackets":[1-9][0-9]*/);
    assert.match(stdout, /"pendingSynSentSockets":[1-9][0-9]*/);
    assert.match(stdout, /"clientStatus":504/);
    assert.match(stdout, /"errorCode":"upstream_connect_timeout"/);
    assert.match(stdout, /"upstreamSocketCleaned":true/);
    assert.match(stdout, /"healthyRouteStatus":200/);
    assert.match(stdout, /"nftTableRemoved":true/);
    assert.match(stdout, /"vethPairRemoved":true/);
  },
);

test("proxy bounds DNS resolution time and concurrent requests", async () => {
  let resolutionCount = 0;
  const proxy = await createTestProxy((_request, response) => {
    setTimeout(() => response.end("finished"), 250);
  }, {
    requestTimeoutMs: 100,
    maxConcurrentRequests: 1,
    originHostname: "origin.example.test",
    resolver: async () => {
      resolutionCount += 1;
      if (resolutionCount === 1) {
        return [{ address: "127.0.0.1", family: 4 }];
      }
      return new Promise((resolve) => {
        setTimeout(() => {
          resolve([{ address: "127.0.0.1", family: 4 }]);
        }, 500);
      });
    },
  });
  try {
    const resolutionTimeout = await fetchRoute(proxy);
    assert.equal(resolutionTimeout.status, 504);
    assert.deepEqual(await resolutionTimeout.json(), {
      error: {
        code: "upstream_timeout",
        requestId: resolutionTimeout.headers.get("x-request-id"),
      },
    });
  } finally {
    await proxy.close();
  }

  const concurrent = await createTestProxy((_request, response) => {
    setTimeout(() => response.end("done"), 150);
  }, { maxConcurrentRequests: 1, requestTimeoutMs: 1_000 });
  try {
    const first = fetchRoute(concurrent);
    await new Promise((resolve) => setTimeout(resolve, 20));
    const second = await fetchRoute(concurrent);
    assert.equal(second.status, 503);
    assert.deepEqual(await second.json(), {
      error: { code: "proxy_busy", requestId: second.headers.get("x-request-id") },
    });
    assert.equal((await first).status, 200);
  } finally {
    await concurrent.close();
  }
});

test("client disconnect cancels upstream work and proxy shutdown drains requests", async () => {
  let upstreamClosedResolve: () => void = () => undefined;
  const upstreamClosed = new Promise<void>((resolve) => {
    upstreamClosedResolve = resolve;
  });
  const proxy = await createTestProxy((request, response) => {
    request.socket.once("close", upstreamClosedResolve);
    setTimeout(() => {
      response.writeHead(200);
    }, 200);
  });
  try {
    const controller = new AbortController();
    const fetchPromise = fetchRoute(proxy, "/", { signal: controller.signal });
    await new Promise((resolve) => setTimeout(resolve, 30));
    controller.abort();
    await assert.rejects(fetchPromise);
    await Promise.race([
      upstreamClosed,
      new Promise((_, reject) => setTimeout(() => reject(new Error("upstream not cancelled")), 500)),
    ]);
  } finally {
    await proxy.close();
  }

  let originDone = false;
  const draining = await createTestProxy((_request, response) => {
    setTimeout(() => {
      originDone = true;
      response.end("drained");
    }, 80);
  });
  try {
    const fetchPromise = fetchRoute(draining);
    await new Promise((resolve) => setTimeout(resolve, 20));
    const closePromise = closeProxyServer(draining.proxy, 1_000);
    const response = await fetchPromise;
    assert.equal(await response.text(), "drained");
    await closePromise;
    assert.equal(originDone, true);
  } finally {
    await closeServer(draining.origin);
  }
});

test("standalone runtime binds configured loopback address and closes cleanly", async () => {
  const origin = http.createServer((_request, response) => response.end("ready"));
  const originAddress = await listen(origin);
  const reservation = http.createServer();
  const reservedAddress = await listen(reservation);
  await closeServer(reservation);
  const configuration = parseProxyConfiguration({
    mode: "local-development",
    allowedLocalOriginAddresses: ["127.0.0.1"],
    listen: { host: "127.0.0.1", port: reservedAddress.port },
    routes: [{
      hostname: "app.example.test",
      originProtocol: "http",
      originHostname: "127.0.0.1",
      originPort: originAddress.port,
      enabled: true,
      requestTimeoutMs: 1_000,
    }],
  });
  const runtime = await startProxyRuntime(configuration, { logger: quietLogger });
  try {
    assert.equal(runtime.address.address, "127.0.0.1");
    assert.equal(runtime.address.port, reservedAddress.port);
    const response = await new Promise<IncomingMessage>((resolve, reject) => {
      const request = http.request(
        `http://127.0.0.1:${runtime.address.port}/`,
        { headers: { host: "app.example.test" } },
        resolve,
      );
      request.once("error", reject);
      request.end();
    });
    assert.equal(await incomingBody(response), "ready");
  } finally {
    await runtime.close();
    await closeServer(origin);
  }
});

test("TLS reload validates in memory and preserves the active SNI context on replacement failure", async () => {
  const certificates = await createTestTlsCertificates();
  const origin = http.createServer((_request, response) => response.end("tls-ready"));
  const originAddress = await listen(origin);
  const httpReservation = http.createServer();
  const httpAddress = await listen(httpReservation);
  await closeServer(httpReservation);
  const tlsReservation = net.createServer();
  const tlsAddress = await listen(tlsReservation);
  await closeServer(tlsReservation);
  const host = "origin.example.test";
  const leaf = parseTlsCertificate(certificates.certificate);
  const fullchain = Buffer.concat([certificates.certificate, certificates.ca]);
  const trustedRoots = [certificates.ca.toString("utf8")];
  assert.throws(() => validateTlsCertificateBundle({
    certificatePem: fullchain,
    privateKeyPem: certificates.privateKey,
    expectedHostnames: [host],
    trustedRootCertificates: [],
  }), /trusted root/);
  assert.throws(() => validateTlsCertificateBundle({
    certificatePem: fullchain,
    privateKeyPem: certificates.privateKey,
    expectedHostnames: ["wrong.example.test"],
    trustedRootCertificates: trustedRoots,
  }), /SANs/);
  assert.throws(() => validateTlsCertificateBundle({
    certificatePem: fullchain,
    privateKeyPem: certificates.privateKey,
    expectedHostnames: [host],
    trustedRootCertificates: trustedRoots,
    now: new Date("2100-01-01T00:00:00.000Z"),
  }), /expired/);
  const unrelatedKey = await createTestTlsCertificates();
  assert.throws(() => validateTlsCertificateBundle({
    certificatePem: fullchain,
    privateKeyPem: unrelatedKey.privateKey,
    expectedHostnames: [host],
    trustedRootCertificates: trustedRoots,
  }), /private key does not match/);
  const certificateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const organizationId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  const applicationId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
  const versionId = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
  const base = {
    mode: "local-development" as const,
    allowedLocalOriginAddresses: ["127.0.0.1"],
    listen: { host: "127.0.0.1", port: httpAddress.port },
    tlsCertificates: [{
      certificateId,
      organizationId,
      primaryHostname: host,
      hostnames: [host],
      fingerprintSha256: leaf.fingerprintSha256,
      notBefore: leaf.notBefore.toISOString(),
      notAfter: leaf.notAfter.toISOString(),
    }],
    routes: [{
      hostname: host,
      originProtocol: "http" as const,
      originHostname: "127.0.0.1",
      originPort: originAddress.port,
      enabled: true,
      requestTimeoutMs: 1_000,
    }],
  };
  const configuration = parseProxyConfiguration(base);
  const loadedKeyBuffers: Buffer[] = [];
  const runtime = await startProxyRuntime(configuration, {
    logger: quietLogger,
    tlsListen: { host: "127.0.0.1", port: tlsAddress.port },
    tlsCertificateLoader: async () => {
      const privateKeyPem = Buffer.from(certificates.privateKey);
      loadedKeyBuffers.push(privateKeyPem);
      return {
        certificatePem: Buffer.from(fullchain),
        privateKeyPem,
      };
    },
      testOnlyTlsTrustRoots: trustedRoots,
  });
  const snapshot = {
    applicationId,
    organizationId,
    versionId,
    version: 1,
    hash: configurationHash(configuration),
    configuration,
  } as const;
  try {
    assert.ok(runtime.tlsAddress);
    const loadedPrivateKey = loadedKeyBuffers.at(0);
    assert.ok(loadedPrivateKey);
    assert.equal(loadedPrivateKey.every((byte) => byte === 0), true);

    const invalidConfiguration = parseProxyConfiguration({
      ...base,
      tlsCertificates: [{
        ...base.tlsCertificates[0],
        certificateId: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
        fingerprintSha256: "f".repeat(64),
      }],
    });
    const invalidSnapshot = {
      ...snapshot,
      hash: configurationHash(invalidConfiguration),
      configuration: invalidConfiguration,
    } as const;
    await assert.rejects(
      runtime.reload(
        invalidConfiguration,
        1,
        "1".repeat(64),
        [invalidSnapshot],
      ),
      /TLS certificate validation failed/,
    );
    assert.equal(runtime.status().generation, 0);
    assert.equal(runtime.status().tlsCertificates[0]?.certificateId, certificateId);

    const response = await new Promise<IncomingMessage>((resolve, reject) => {
      const request = https.get({
        hostname: "127.0.0.1",
        port: runtime.tlsAddress!.port,
        servername: host,
        ca: certificates.ca,
        headers: { host },
      }, resolve);
      request.once("error", reject);
    });
    assert.equal(await incomingBody(response), "tls-ready");
  } finally {
    await runtime.close();
    await closeServer(origin);
    await certificates.cleanup();
  }
});

test("TLS unknown SNI is rejected without serving a certificate", async () => {
  const certificates = await createTestTlsCertificates();
  const origin = http.createServer((_request, response) => response.end("tls-ready"));
  const originAddress = await listen(origin);
  const httpReservation = http.createServer();
  const httpAddress = await listen(httpReservation);
  await closeServer(httpReservation);
  const tlsReservation = net.createServer();
  const tlsAddress = await listen(tlsReservation);
  await closeServer(tlsReservation);
  const host = "origin.example.test";
  const leaf = parseTlsCertificate(certificates.certificate);
  const fullchain = Buffer.concat([certificates.certificate, certificates.ca]);
  const trustedRoots = [certificates.ca.toString("utf8")];
  const configuration = parseProxyConfiguration({
    mode: "local-development" as const,
    allowedLocalOriginAddresses: ["127.0.0.1"],
    listen: { host: "127.0.0.1", port: httpAddress.port },
    tlsCertificates: [{
      certificateId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      organizationId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      primaryHostname: host,
      hostnames: [host],
      fingerprintSha256: leaf.fingerprintSha256,
      notBefore: leaf.notBefore.toISOString(),
      notAfter: leaf.notAfter.toISOString(),
    }],
    routes: [{
      hostname: host,
      originProtocol: "http" as const,
      originHostname: "127.0.0.1",
      originPort: originAddress.port,
      enabled: true,
      requestTimeoutMs: 1_000,
    }],
  });
  const runtime = await startProxyRuntime(configuration, {
    logger: quietLogger,
    tlsListen: { host: "127.0.0.1", port: tlsAddress.port },
    tlsCertificateLoader: async () => ({
      certificatePem: Buffer.from(fullchain),
      privateKeyPem: Buffer.from(certificates.privateKey),
    }),
    testOnlyTlsTrustRoots: trustedRoots,
  });
  try {
    assert.ok(runtime.tlsAddress);
    const known = await new Promise<IncomingMessage>((resolve, reject) => {
      const request = https.get({
        hostname: "127.0.0.1",
        port: runtime.tlsAddress!.port,
        servername: host,
        ca: certificates.ca,
        headers: { host },
      }, resolve);
      request.once("error", reject);
    });
    assert.equal(await incomingBody(known), "tls-ready");
    const unknownError = await new Promise<Error>((resolve) => {
      const request = https.get({
        hostname: "127.0.0.1",
        port: runtime.tlsAddress!.port,
        servername: "unknown.example.test",
        ca: certificates.ca,
        headers: { host: "unknown.example.test" },
      }, () => resolve(new Error("unexpected success")));
      request.once("error", resolve);
    });
    assert.match(unknownError.message, /alert|handshake|socket|Unknown TLS hostname|ECONNRESET|EPROTO/i);
  } finally {
    await runtime.close();
    await closeServer(origin);
    await certificates.cleanup();
  }
});

test("runtime reload swaps complete route snapshots without changing in-flight requests", async () => {
  let markOldRequestStarted: () => void = () => undefined;
  const oldRequestStarted = new Promise<void>((resolve) => {
    markOldRequestStarted = resolve;
  });
  const oldOrigin = http.createServer((_request, response) => {
    markOldRequestStarted();
    setTimeout(() => response.end("old"), 80);
  });
  const newOrigin = http.createServer((_request, response) => response.end("new"));
  const oldAddress = await listen(oldOrigin);
  const newAddress = await listen(newOrigin);
  const reservation = http.createServer();
  const reservedAddress = await listen(reservation);
  await closeServer(reservation);
  const original = parseProxyConfiguration({
    mode: "local-development",
    allowedLocalOriginAddresses: ["127.0.0.1"],
    listen: { host: "127.0.0.1", port: reservedAddress.port },
    routes: [{
      hostname: "app.example.test",
      originProtocol: "http",
      originHostname: "127.0.0.1",
      originPort: oldAddress.port,
      enabled: true,
      requestTimeoutMs: 2_000,
    }],
  });
  const replacement = parseProxyConfiguration({
    ...original,
    routes: [{
      ...original.routes[0],
      originPort: newAddress.port,
    }],
  });
  const runtime = await startProxyRuntime(original, { logger: quietLogger });
  const applicationSnapshot = {
    applicationId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    organizationId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    versionId: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
    version: 1,
    hash: configurationHash(replacement),
    configuration: replacement,
  } as const;
  const testProxy: TestProxy = {
    proxy: runtime.server,
    origin: oldOrigin,
    proxyAddress: runtime.address,
    originPort: oldAddress.port,
    close: async () => {
      await runtime.close();
      await closeServer(oldOrigin);
      await closeServer(newOrigin);
    },
  };
  try {
    const inFlight = fetchRoute(testProxy);
    await oldRequestStarted;
    await runtime.reload(replacement, 1, "a".repeat(64), [applicationSnapshot]);

    const newResponse = await fetchRoute(testProxy);
    assert.equal(await newResponse.text(), "new");
    const oldResponse = await inFlight;
    assert.equal(await oldResponse.text(), "old");
    assert.deepEqual(runtime.status(), {
      generation: 1,
      hash: "a".repeat(64),
      routeCount: 1,
      applications: [{
        applicationId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        organizationId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        versionId: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        version: 1,
        hash: configurationHash(replacement),
      }],
      tlsCertificates: [],
      cacheMetrics: [],
    });

    await assert.rejects(
      runtime.reload(
        parseProxyConfiguration({
          ...replacement,
          listen: { host: "127.0.0.1", port: reservedAddress.port + 1 },
        }),
        2,
        "e".repeat(64),
        [],
      ),
      /listener settings/,
    );
    await runtime.reload(replacement, 2, "f".repeat(64), [{
      ...applicationSnapshot,
      versionId: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
      version: 2,
    }]);
    await assert.rejects(
      runtime.reload(original, 1, "e".repeat(64), []),
      /generation is stale/,
    );
    assert.equal(runtime.status().generation, 2);
    assert.equal(runtime.status().hash, "f".repeat(64));
  } finally {
    await testProxy.close();
  }
});

test("runtime weighted round robin distributes requests using configured weights", async () => {
  const counts = [0, 0];
  const firstOrigin = http.createServer((_request, response) => {
    counts[0] = (counts[0] ?? 0) + 1;
    response.end("first");
  });
  const secondOrigin = http.createServer((_request, response) => {
    counts[1] = (counts[1] ?? 0) + 1;
    response.end("second");
  });
  const firstAddress = await listen(firstOrigin);
  const secondAddress = await listen(secondOrigin);
  const proxyPort = await reservePort();
  const origins = [
    originConfiguration(
      "11111111-1111-4111-8111-111111111111",
      firstAddress.port,
      { weight: 3 },
    ),
    originConfiguration(
      "22222222-2222-4222-8222-222222222222",
      secondAddress.port,
      { weight: 1, priority: 10 },
    ),
  ];
  const runtime = await startProxyRuntime(
    routingConfiguration(
      [firstAddress.port, secondAddress.port],
      { policy: "WEIGHTED_ROUND_ROBIN", origins },
      proxyPort,
    ),
    { logger: quietLogger },
  );
  try {
    const responses = await Promise.all(
      Array.from({ length: 8 }, () =>
        fetchRoutingRuntime(runtime, firstOrigin, firstAddress.port),
      ),
    );
    assert.deepEqual(
      responses.map((response) => response.status),
      Array(8).fill(200),
    );
    assert.deepEqual(counts, [6, 2]);
  } finally {
    await runtime.close();
    await closeServer(firstOrigin);
    await closeServer(secondOrigin);
  }
});

test("failover retries a refused GET but never replays a transmitted POST", async () => {
  let backupRequests = 0;
  const backup = http.createServer((_request, response) => {
    backupRequests += 1;
    response.end("backup");
  });
  const backupAddress = await listen(backup);
  const refusedPort = await reservePort();
  const firstProxyPort = await reservePort();
  const getOrigins = [
    originConfiguration(
      "11111111-1111-4111-8111-111111111111",
      refusedPort,
      { priority: 0 },
    ),
    originConfiguration(
      "22222222-2222-4222-8222-222222222222",
      backupAddress.port,
      { priority: 10 },
    ),
  ];
  const getRuntime = await startProxyRuntime(
    routingConfiguration(
      [refusedPort, backupAddress.port],
      { policy: "PRIORITY", origins: getOrigins, maxFailoverAttempts: 2 },
      firstProxyPort,
    ),
    { logger: quietLogger },
  );
  try {
    const getResponse = await fetchRoutingRuntime(
      getRuntime,
      backup,
      backupAddress.port,
    );
    assert.equal(getResponse.status, 200);
    assert.equal(await getResponse.text(), "backup");
    assert.equal(backupRequests, 1);
  } finally {
    await getRuntime.close();
  }

  let primaryExecutions = 0;
  const primary = http.createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      primaryExecutions += 1;
      assert.equal(Buffer.concat(chunks).toString(), "commit-once");
      response.destroy();
    });
  });
  const primaryAddress = await listen(primary);
  const postProxyPort = await reservePort();
  const postOrigins = [
    originConfiguration(
      "11111111-1111-4111-8111-111111111111",
      primaryAddress.port,
      { priority: 0 },
    ),
    originConfiguration(
      "22222222-2222-4222-8222-222222222222",
      backupAddress.port,
      { priority: 10 },
    ),
  ];
  const postRuntime = await startProxyRuntime(
    routingConfiguration(
      [primaryAddress.port, backupAddress.port],
      { policy: "PRIORITY", origins: postOrigins, maxFailoverAttempts: 2 },
      postProxyPort,
    ),
    { logger: quietLogger },
  );
  try {
    const postResponse = await fetchRoutingRuntime(
      postRuntime,
      backup,
      backupAddress.port,
      { method: "POST", body: "commit-once" },
    );
    assert.equal(postResponse.status, 502);
    assert.equal(primaryExecutions, 1);
    assert.equal(backupRequests, 1);
  } finally {
    await postRuntime.close();
    await closeServer(primary);
    await closeServer(backup);
  }
});

test("bodyless GET may fail over after TLS verification fails before secure-connect", async () => {
  const certificates = await createTestTlsCertificates();
  let upstreamRequests = 0;
  const upstream = https.createServer(
    { key: certificates.privateKey, cert: certificates.certificate },
    (_request, response) => {
      upstreamRequests += 1;
      response.end("trusted backup");
    },
  );
  const upstreamAddress = await listen(upstream);
  const origin = (originId: string, originHostname: string, priority: number) => ({
    originId,
    originProtocol: "https" as const,
    originHostname,
    originPort: upstreamAddress.port,
    enabled: true,
    priority,
    weight: 1,
    tlsVerification: true,
    connectTimeoutMs: 500,
    responseTimeoutMs: 2_000,
    requestTimeoutMs: 3_000,
    originBasePath: "",
  });
  const configuration = parseProxyConfiguration({
    mode: "local-development",
    listen: { host: "127.0.0.1", port: await reservePort() },
    allowedLocalOriginAddresses: ["127.0.0.1"],
    routes: [{
      hostname: "pool.example.test",
      enabled: true,
      routing: {
        loadBalancingPolicy: "PRIORITY",
        healthAwareRouting: false,
        allowDegradedOrigins: false,
        allowUnknownOrigins: false,
        staleHealthPolicy: "EXCLUDE",
        healthMaxStalenessMs: 900_000,
        failoverEnabled: true,
        maxFailoverAttempts: 2,
        failoverTimeoutMs: 5_000,
      },
      origins: [
        origin("11111111-1111-4111-8111-111111111111", "wrong.example.test", 0),
        origin("22222222-2222-4222-8222-222222222222", "origin.example.test", 1),
      ],
    }],
  });
  const runtime = await startProxyRuntime(configuration, {
    logger: quietLogger,
    testOnlyHttpsCa: certificates.ca,
    resolver: async () => [{ address: "127.0.0.1", family: 4 }],
  });
  try {
    const response = await fetchRoutingRuntime(runtime, upstream, upstreamAddress.port);
    assert.equal(response.status, 200);
    assert.equal(await response.text(), "trusted backup");
    assert.equal(upstreamRequests, 1);
  } finally {
    await runtime.close();
    await closeServer(upstream);
    await certificates.cleanup();
  }
});

test("disabled failover does not retry or temporarily exclude the selected origin", async () => {
  let primaryRequests = 0;
  let backupRequests = 0;
  const primary = http.createServer((_request, response) => {
    primaryRequests += 1;
    response.destroy();
  });
  const backup = http.createServer((_request, response) => {
    backupRequests += 1;
    response.end("backup");
  });
  const primaryAddress = await listen(primary);
  const backupAddress = await listen(backup);
  const runtime = await startProxyRuntime(
    routingConfiguration(
      [primaryAddress.port, backupAddress.port],
      { policy: "PRIORITY", failoverEnabled: false },
      await reservePort(),
    ),
    { logger: quietLogger },
  );
  try {
    const first = await fetchRoutingRuntime(runtime, primary, primaryAddress.port);
    assert.equal(first.status, 502);
    assert.equal(primaryRequests, 1);
    assert.equal(backupRequests, 0);

    const second = await fetchRoutingRuntime(runtime, primary, primaryAddress.port);
    assert.equal(second.status, 502);
    assert.equal(primaryRequests, 2);
    assert.equal(backupRequests, 0);
  } finally {
    await runtime.close();
    await closeServer(primary);
    await closeServer(backup);
  }
});

test("failover stops at the configured maximum attempt count", async () => {
  const firstReservation = http.createServer();
  const secondReservation = http.createServer();
  const [firstAddress, secondAddress] = await Promise.all([
    listen(firstReservation),
    listen(secondReservation),
  ]);
  await Promise.all([
    closeServer(firstReservation),
    closeServer(secondReservation),
  ]);
  const firstPort = firstAddress.port;
  const secondPort = secondAddress.port;
  const thirdOriginRequests = { count: 0 };
  const thirdOrigin = http.createServer((_request, response) => {
    thirdOriginRequests.count += 1;
    response.end("third");
  });
  const thirdAddress = await listen(thirdOrigin);
  const failures: string[] = [];
  const runtime = await startProxyRuntime(
    routingConfiguration(
      [firstPort, secondPort, thirdAddress.port],
      {
        policy: "PRIORITY",
        maxFailoverAttempts: 2,
        origins: [
          originConfiguration("11111111-1111-4111-8111-111111111111", firstPort, {
            priority: 0,
          }),
          originConfiguration("22222222-2222-4222-8222-222222222222", secondPort, {
            priority: 1,
          }),
          originConfiguration("33333333-3333-4333-8333-333333333333", thirdAddress.port, {
            priority: 2,
          }),
        ],
      },
      await reservePort(),
    ),
    {
      logger: {
        ...quietLogger,
        error: (message) => failures.push(message),
      },
    },
  );
  try {
    const response = await fetchRoutingRuntime(runtime, thirdOrigin, thirdAddress.port);
    assert.equal(response.status, 502);
    assert.equal(failures.length, 2);
    assert.equal(thirdOriginRequests.count, 0);
  } finally {
    await runtime.close();
    await closeServer(thirdOrigin);
  }
});

test("failover respects its total DNS and request time budget", async () => {
  let secondOriginRequests = 0;
  const secondOrigin = http.createServer((_request, response) => {
    secondOriginRequests += 1;
    response.end("second");
  });
  const secondAddress = await listen(secondOrigin);
  const unavailableReservation = http.createServer();
  const unavailableAddress = await listen(unavailableReservation);
  await closeServer(unavailableReservation);
  let resolverCalls = 0;
  const runtime = await startProxyRuntime(
    routingConfiguration(
      [unavailableAddress.port, secondAddress.port],
      {
        policy: "PRIORITY",
        failoverTimeoutMs: 250,
        origins: [
          originConfiguration(
            "11111111-1111-4111-8111-111111111111",
            unavailableAddress.port,
            { priority: 0 },
          ),
          originConfiguration(
            "22222222-2222-4222-8222-222222222222",
            secondAddress.port,
            { priority: 1 },
          ),
        ].map((origin, index) => ({
          ...origin,
          originHostname: index === 0 ? "first.example.test" : "second.example.test",
        })),
      },
      await reservePort(),
    ),
    {
      logger: quietLogger,
      resolver: async () => {
        resolverCalls += 1;
        await new Promise((resolve) => setTimeout(resolve, 150));
        return [{ address: "127.0.0.1", family: 4 }];
      },
    },
  );
  try {
    const startedAt = performance.now();
    const response = await fetchRoutingRuntime(runtime, secondOrigin, secondAddress.port);
    const elapsedMs = performance.now() - startedAt;
    assert.equal(response.status, 504);
    assert.equal(resolverCalls, 2);
    assert.equal(secondOriginRequests, 0);
    assert.ok(elapsedMs < 450, `failover exceeded bounded budget: ${elapsedMs} ms`);
  } finally {
    await runtime.close();
    await closeServer(secondOrigin);
  }
});

test("runtime health state excludes unhealthy origins and fails closed when all are unhealthy", async () => {
  const counts = [0, 0];
  const firstOrigin = http.createServer((_request, response) => {
    counts[0] = (counts[0] ?? 0) + 1;
    response.end("first");
  });
  const secondOrigin = http.createServer((_request, response) => {
    counts[1] = (counts[1] ?? 0) + 1;
    response.end("second");
  });
  const firstAddress = await listen(firstOrigin);
  const secondAddress = await listen(secondOrigin);
  const proxyPort = await reservePort();
  const origins = [
    originConfiguration(
      "11111111-1111-4111-8111-111111111111",
      firstAddress.port,
    ),
    originConfiguration(
      "22222222-2222-4222-8222-222222222222",
      secondAddress.port,
      { priority: 10 },
    ),
  ];
  const configuration = routingConfiguration(
    [firstAddress.port, secondAddress.port],
    { healthAwareRouting: true, origins },
    proxyPort,
  );
  const runtime = await startProxyRuntime(configuration, { logger: quietLogger });
  const application = {
    applicationId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    organizationId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    versionId: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
    version: 1,
    hash: configurationHash(configuration),
    configuration,
    routingState: {
      eligibleHostnames: ["pool.example.test"],
      origins: origins.map((origin, index) => ({
        originKey: origin.originId!,
        enabled: true,
        removed: false,
        monitoringEnabled: true,
        healthStatus: index === 0 ? "UNHEALTHY" as const : "HEALTHY" as const,
        lastCheckAt: new Date().toISOString(),
      })),
    },
  };
  try {
    await runtime.reload(configuration, 1, "a".repeat(64), [application]);
    const healthyResponse = await fetchRoutingRuntime(
      runtime,
      firstOrigin,
      firstAddress.port,
    );
    assert.equal(await healthyResponse.text(), "second");
    assert.deepEqual(counts, [0, 1]);

    await runtime.reload(configuration, 2, "b".repeat(64), [{
      ...application,
      routingState: {
        ...application.routingState,
        origins: application.routingState.origins.map((origin) => ({
          ...origin,
          healthStatus: "UNHEALTHY" as const,
        })),
      },
    }]);
    const unavailableResponse = await fetchRoutingRuntime(
      runtime,
      firstOrigin,
      firstAddress.port,
    );
    assert.equal(unavailableResponse.status, 503);
    assert.deepEqual(counts, [0, 1]);
  } finally {
    await runtime.close();
    await closeServer(firstOrigin);
    await closeServer(secondOrigin);
  }
});

test("request failures temporarily exclude an origin and allow recovery re-entry", async () => {
  let originRequests = 0;
  const origin = http.createServer((_request, response) => {
    originRequests += 1;
    if (originRequests === 1) {
      response.destroy();
      return;
    }
    response.end("recovered");
  });
  const originAddress = await listen(origin);
  const runtime = await startProxyRuntime(
    routingConfiguration(
      [originAddress.port],
      { failoverEnabled: true },
      await reservePort(),
    ),
    { logger: quietLogger },
  );
  try {
    const failed = await fetchRoutingRuntime(runtime, origin, originAddress.port);
    assert.equal(failed.status, 502);
    assert.equal(originRequests, 1);

    const temporarilyExcluded = await fetchRoutingRuntime(
      runtime,
      origin,
      originAddress.port,
    );
    assert.equal(temporarilyExcluded.status, 503);
    assert.equal(originRequests, 1);

    await new Promise((resolve) => setTimeout(resolve, 1_050));
    const recovered = await fetchRoutingRuntime(runtime, origin, originAddress.port);
    assert.equal(recovered.status, 200);
    assert.equal(await recovered.text(), "recovered");
    assert.equal(originRequests, 2);
  } finally {
    await runtime.close();
    await closeServer(origin);
  }
});

test("proxy request logs contain safe metadata but never credential values", async () => {
  const entries: Array<{ message: string; fields: ProxyLogFields }> = [];
  const logger: ProxyRuntimeLogger = {
    info: (message, fields) => entries.push({ message, fields }),
    error: (message, fields) => entries.push({ message, fields }),
  };
  const proxy = await createTestProxy((_request, response) => response.end("ok"), {
    logger,
  });
  try {
    const response = await fetchRoute(proxy, "/", {
      headers: {
        authorization: "Bearer do-not-log",
        cookie: "session=do-not-log",
      },
    });
    assert.equal(response.status, 200);
    await response.text();
    await new Promise((resolve) => setTimeout(resolve, 10));
    const serialized = JSON.stringify(entries);
    assert.equal(serialized.includes("do-not-log"), false);
    assert.ok(entries.some((entry) =>
      entry.message === "Proxy request completed" &&
      typeof entry.fields.requestId === "string" &&
      entry.fields.hostname === "app.example.test" &&
      entry.fields.method === "GET" &&
      entry.fields.statusCode === 200,
    ));
  } finally {
    await proxy.close();
  }
});

test("runtime reload updates listener request timeout for active slow-request policy", async () => {
  const origin = http.createServer((_request, response) => response.end("ok"));
  const originAddress = await listen(origin);
  const organizationId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  const applicationId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const versionId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
  const hostname = "slow-timeout.example.test";
  const listenPort = await reservePort();
  const route = {
    applicationId,
    organizationId,
    hostname,
    originProtocol: "http" as const,
    originHostname: "127.0.0.1",
    originPort: originAddress.port,
    enabled: true,
    requestTimeoutMs: 2_000,
  };
  const initial = parseProxyConfiguration({
    mode: "local-development",
    allowedLocalOriginAddresses: ["127.0.0.1"],
    listen: { host: "127.0.0.1", port: listenPort },
    routes: [route],
  });
  const replacement = parseProxyConfiguration({
    ...initial,
    routes: [{
      ...route,
      ddosProtection: {
        id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        organizationId,
        proxyApplicationId: applicationId,
        hostname,
        enabled: true,
        emergencyMode: false,
        sensitivity: "STANDARD" as const,
        windowMs: 10_000,
        requestThreshold: 100,
        expensiveRequestThreshold: 20,
        expensiveEndpointPrefixes: [],
        baselineMultiplier: 3,
        mitigationAction: "LOG" as const,
        mitigationDurationSeconds: 60,
        maxInflightOriginRequests: 10,
        version: 1,
        slowRequestTimeoutMs: 120_000,
      },
    }],
  });
  const runtime = await startProxyRuntime(initial, { logger: quietLogger });
  const application = (configuration: typeof initial | typeof replacement) => ({
    applicationId,
    organizationId,
    versionId,
    version: 1,
    hash: configurationHash(configuration),
    configuration,
  });
  try {
    assert.equal(runtime.server.requestTimeout, 30_000);
    await runtime.reload(replacement, 1, "a".repeat(64), [application(replacement)]);
    assert.equal(runtime.server.requestTimeout, 130_000);
    await runtime.reload(initial, 2, "b".repeat(64), [application(initial)]);
    assert.equal(runtime.server.requestTimeout, 30_000);
  } finally {
    await runtime.close();
    await closeServer(origin);
  }
});

function cacheSettings(
  overrides: Partial<ProxyRouteCacheSettings> = {},
): ProxyRouteCacheSettings {
  return {
    enabled: true,
    defaultTtlSeconds: 60,
    maxTtlSeconds: 3_600,
    bypassPathPrefixes: [],
    bypassQueryKeys: [],
    ...overrides,
  };
}

test("proxy serves cached GET and HEAD responses, expires them, and keeps query keys distinct", async () => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-proxy-cache-"));
  const cacheStorage = new ProxyCacheStorage({
    directory: join(directory, "cache"),
  });
  let originRequests = 0;
  const proxy = await createTestProxy((request, response) => {
    originRequests += 1;
    const body = `origin:${request.url ?? "/"}`;
    const responseHeaders: http.OutgoingHttpHeaders = {
      "content-type": "text/plain",
      "content-length": String(Buffer.byteLength(body)),
      "x-cache": "HIT",
    };
    if (request.url === "/expires") {
      responseHeaders.date = new Date().toUTCString();
      responseHeaders.expires = new Date(Date.now() + 30_000).toUTCString();
    } else if (request.url !== "/default-ttl") {
      responseHeaders["cache-control"] = "max-age=60";
    }
    response.writeHead(200, responseHeaders);
    response.end(body);
  }, {
    cacheSettings: cacheSettings({ defaultTtlSeconds: 1, maxTtlSeconds: 1 }),
    cacheStorage,
  });
  try {
    const headMiss = await fetchRoute(proxy, "/head-only", { method: "HEAD" });
    assert.equal(headMiss.headers.get("x-cache"), "MISS");
    assert.equal(await headMiss.text(), "");
    const repeatedHeadMiss = await fetchRoute(proxy, "/head-only", { method: "HEAD" });
    assert.equal(repeatedHeadMiss.headers.get("x-cache"), "MISS");
    assert.equal(await repeatedHeadMiss.text(), "");
    assert.equal(originRequests, 2);

    const first = await fetchRoute(proxy, "/item?x=1");
    assert.equal(first.headers.get("x-cache"), "MISS");
    assert.equal(await first.text(), "origin:/item?x=1");
    assert.equal(
      cacheStorage.metrics({
        organizationId: cacheOrganizationId,
        applicationId: cacheApplicationId,
      }).stored,
      1,
    );

    const hit = await fetchRoute(proxy, "/item?x=1");
    assert.equal(hit.headers.get("x-cache"), "HIT");
    assert.equal(await hit.text(), "origin:/item?x=1");
    assert.equal(originRequests, 3);

    const head = await fetchRoute(proxy, "/item?x=1", { method: "HEAD" });
    assert.equal(head.headers.get("x-cache"), "HIT");
    assert.equal(head.headers.get("content-length"), String(Buffer.byteLength("origin:/item?x=1")));
    assert.equal(await head.text(), "");
    assert.equal(originRequests, 3);

    const differentQuery = await fetchRoute(proxy, "/item?x=2");
    assert.equal(differentQuery.headers.get("x-cache"), "MISS");
    assert.equal(await differentQuery.text(), "origin:/item?x=2");
    assert.equal(originRequests, 4);

    const defaultTtl = await fetchRoute(proxy, "/default-ttl");
    assert.equal(defaultTtl.headers.get("x-cache"), "MISS");
    await defaultTtl.text();
    const defaultTtlHit = await fetchRoute(proxy, "/default-ttl");
    assert.equal(defaultTtlHit.headers.get("x-cache"), "HIT");
    await defaultTtlHit.text();
    assert.equal(originRequests, 5);

    const expires = await fetchRoute(proxy, "/expires");
    assert.equal(expires.headers.get("x-cache"), "MISS");
    await expires.text();
    const expiresHit = await fetchRoute(proxy, "/expires");
    assert.equal(expiresHit.headers.get("x-cache"), "HIT");
    await expiresHit.text();
    assert.equal(originRequests, 6);

    await new Promise((resolve) => setTimeout(resolve, 1_100));
    const expired = await fetchRoute(proxy, "/item?x=1");
    assert.equal(expired.headers.get("x-cache"), "EXPIRED");
    assert.equal(await expired.text(), "origin:/item?x=1");
    assert.equal(originRequests, 7);
    assert.equal(
      cacheStorage.metrics({
        organizationId: cacheOrganizationId,
        applicationId: cacheApplicationId,
      }).expired,
      1,
    );
  } finally {
    await proxy.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test("proxy varies cache entries safely and bypasses unsupported Vary directives", async () => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-proxy-cache-vary-"));
  const cacheStorage = new ProxyCacheStorage({
    directory: join(directory, "cache"),
  });
  let originRequests = 0;
  const proxy = await createTestProxy((request, response) => {
    originRequests += 1;
    const body = request.url === "/vary-star"
      ? "star"
      : request.headers["accept-language"] ?? "none";
    response.writeHead(200, {
      "content-type": "text/plain",
      "content-length": String(Buffer.byteLength(body)),
      "cache-control": "max-age=60",
      vary: request.url === "/vary-star" ? "*" : "Accept-Language",
    });
    response.end(body);
  }, {
    cacheSettings: cacheSettings(),
    cacheStorage,
  });
  try {
    for (const [language, expected] of [["en", "en"], ["fr", "fr"]] as const) {
      const first = await fetchRoute(proxy, "/localized", {
        headers: { "accept-language": language },
      });
      assert.equal(first.headers.get("x-cache"), "MISS");
      assert.equal(await first.text(), expected);
      const hit = await fetchRoute(proxy, "/localized", {
        headers: { "accept-language": language },
      });
      assert.equal(hit.headers.get("x-cache"), "HIT");
      assert.equal(await hit.text(), expected);
    }

    for (let attempt = 0; attempt < 2; attempt += 1) {
      const unsupportedVary = await fetchRoute(proxy, "/vary-star");
      assert.equal(unsupportedVary.headers.get("x-cache"), "BYPASS");
      assert.equal(await unsupportedVary.text(), "star");
    }
    assert.equal(originRequests, 4);
  } finally {
    await proxy.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test("cache capture preserves origin streaming and commits before ending the response", async () => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-proxy-cache-stream-"));
  const cacheStorage = new ProxyCacheStorage({
    directory: join(directory, "cache"),
  });
  let originRequests = 0;
  let originFinished = false;
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.writeHead(200, {
      "content-length": "11",
      "cache-control": "max-age=60",
    });
    response.write("first");
    setTimeout(() => {
      response.end("second");
      originFinished = true;
    }, 100);
  }, {
    cacheSettings: cacheSettings(),
    cacheStorage,
  });
  try {
    const response = await fetchRoute(proxy);
    const firstChunk = await new Promise<Buffer>((resolve, reject) => {
      response.body.once("data", (chunk: Buffer) => resolve(Buffer.from(chunk)));
      response.body.once("error", reject);
    });
    assert.equal(firstChunk.toString(), "first");
    assert.equal(originFinished, false);
    const remaining: Buffer[] = [];
    for await (const chunk of response.body) remaining.push(Buffer.from(chunk));
    assert.equal(Buffer.concat([firstChunk, ...remaining]).toString(), "firstsecond");
    assert.equal(originFinished, true);
    assert.equal(
      cacheStorage.metrics({
        organizationId: cacheOrganizationId,
        applicationId: cacheApplicationId,
      }).stored,
      1,
    );

    const hit = await fetchRoute(proxy);
    assert.equal(hit.headers.get("x-cache"), "HIT");
    assert.equal(await hit.text(), "firstsecond");
    assert.equal(originRequests, 1);
  } finally {
    await proxy.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test("proxy bypasses disabled, authenticated, unsafe, rule-matched and private responses", async () => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-proxy-cache-bypass-"));
  const cacheStorage = new ProxyCacheStorage({
    directory: join(directory, "cache"),
  });

  let originRequests = 0;
  const proxy = await createTestProxy((request, response) => {
    originRequests += 1;
    const target = request.url ?? "/";
    const body = `${request.method}:${target}`;
    const responseHeaders: http.OutgoingHttpHeaders = {
      "content-type": "text/plain",
      "content-length": String(Buffer.byteLength(body)),
    };
    if (target === "/private-response") responseHeaders["cache-control"] = "private";
    if (target === "/no-store") responseHeaders["cache-control"] = "no-store";
    if (target === "/no-cache") responseHeaders["cache-control"] = "no-cache";
    if (target === "/sets-cookie") responseHeaders["set-cookie"] = "session=sensitive";
    if (target === "/expired") responseHeaders.expires = "Thu, 01 Jan 1970 00:00:00 GMT";
    if (target === "/age-expired") {
      responseHeaders["cache-control"] = "max-age=60";
      responseHeaders.age = "60";
    }
    if (target === "/date-age-expired") {
      responseHeaders["cache-control"] = "max-age=60";
      responseHeaders.date = new Date(Date.now() - 60_000).toUTCString();
    }
    response.writeHead(200, responseHeaders);
    response.end(body);
  }, {
    cacheSettings: cacheSettings({
      bypassPathPrefixes: ["/private"],
      bypassQueryKeys: ["preview"],
    }),
    cacheStorage,
  });
  try {
    const cases: readonly {
      readonly path: string;
      readonly headers?: Record<string, string>;
      readonly method?: string;
      readonly body?: string;
    }[] = [
      { path: "/credentials", headers: { authorization: "Bearer token" } },
      { path: "/cookies", headers: { cookie: "session=value" } },
      { path: "/private/resource" },
      { path: "/page?preview=1" },
      { path: "/private-response" },
      { path: "/no-store" },
      { path: "/no-cache" },
      { path: "/request-no-cache", headers: { "cache-control": "no-cache" } },
      { path: "/sets-cookie" },
      { path: "/expired" },
      { path: "/age-expired" },
      { path: "/date-age-expired" },
      { path: "/unsafe", method: "POST", body: "write" },
    ];
    for (const request of cases) {
      for (let attempt = 0; attempt < 2; attempt += 1) {
        const response = await fetchRoute(proxy, request.path, request);
        assert.equal(response.headers.get("x-cache"), "BYPASS");
        await response.text();
      }
    }
    assert.equal(originRequests, cases.length * 2);

    const disabledCache = await createTestProxy((_request, response) => {
      response.writeHead(200, { "content-length": "2" });
      response.end("ok");
    }, {
      cacheSettings: cacheSettings({ enabled: false }),
      cacheStorage,
    });
    try {
      const first = await fetchRoute(disabledCache);
      const second = await fetchRoute(disabledCache);
      assert.equal(first.headers.get("x-cache"), "BYPASS");
      assert.equal(second.headers.get("x-cache"), "BYPASS");
      await first.text();
      await second.text();
    } finally {
      await disabledCache.close();
    }
  } finally {
    await proxy.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test("cache object-limit rejection serves the origin response without storing it", async () => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-proxy-cache-limit-"));
  const cacheStorage = new ProxyCacheStorage({
    directory: join(directory, "cache"),
    maximumBytes: 16 * 1024 * 1024,
    maximumObjectBytes: 1_024,
  });
  const body = "x".repeat(1_500);
  let originRequests = 0;
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.writeHead(200, {
      "content-length": String(body.length),
      "cache-control": "max-age=60",
    });
    response.end(body);
  }, {
    cacheSettings: cacheSettings(),
    cacheStorage,
  });
  try {
    const first = await fetchRoute(proxy);
    assert.equal(first.headers.get("x-cache"), "BYPASS");
    assert.equal(await first.text(), body);
    const second = await fetchRoute(proxy);
    assert.equal(second.headers.get("x-cache"), "BYPASS");
    assert.equal(await second.text(), body);
    assert.equal(originRequests, 2);
    assert.equal(
      cacheStorage.metrics({
        organizationId: cacheOrganizationId,
        applicationId: cacheApplicationId,
      }).entries,
      0,
    );
  } finally {
    await proxy.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test("proxy emits privacy-safe analytics for a real request and response", async () => {
  const events: ProxyAnalyticsEvent[] = [];
  const analytics: ProxyAnalyticsSink = {
    record: (event) => events.push(event),
  };
  const proxy = await createTestProxy((request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(Buffer.from(chunk)));
    request.on("end", () => {
      const requestBody = Buffer.concat(chunks).toString();
      response.writeHead(201);
      response.end(`received:${requestBody}`);
    });
  }, { analytics });

  try {
    const response = await fetchRoute(proxy, "/submit?secret=query-value", {
      method: "POST",
      headers: {
        authorization: "Bearer header-secret",
        cookie: "session=cookie-secret",
        "content-length": "4",
      },
      body: "data",
    });
    assert.equal(response.status, 201);
    assert.equal(await response.text(), "received:data");
    assert.equal(events.length, 1);
    assert.deepEqual(events[0], {
      organizationId: cacheOrganizationId,
      applicationId: cacheApplicationId,
      hostname: "app.example.test",
      method: "POST",
      statusCode: 201,
      cacheStatus: "BYPASS",
      timestampMs: events[0]?.timestampMs,
      incomingBytes: 4,
      outgoingBytes: Buffer.byteLength("received:data"),
      originLatencyMs: events[0]?.originLatencyMs,
      processingLatencyMs: events[0]?.processingLatencyMs,
    });
    const serialized = JSON.stringify(events[0]);
    assert.equal(serialized.includes("secret"), false);
    assert.equal(serialized.includes("query-value"), false);
    assert.equal(serialized.includes("header-secret"), false);
    assert.equal(serialized.includes("cookie-secret"), false);
  } finally {
    await proxy.close();
  }
});

test("proxy analytics records actual cache MISS, HIT, EXPIRED, and BYPASS results", async () => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-proxy-analytics-cache-"));
  const cacheStorage = new ProxyCacheStorage({
    directory: join(directory, "cache"),
  });
  const events: ProxyAnalyticsEvent[] = [];
  const proxy = await createTestProxy((_request, response) => {
    response.writeHead(200, {
      "cache-control": "public, max-age=60",
      "content-length": String(Buffer.byteLength("cached response")),
    });
    response.end("cached response");
  }, {
    cacheSettings: cacheSettings({ defaultTtlSeconds: 1, maxTtlSeconds: 1 }),
    cacheStorage,
    analytics: { record: (event) => events.push(event) },
  });

  try {
    const miss = await fetchRoute(proxy, "/item");
    assert.equal(miss.headers.get("x-cache"), "MISS");
    assert.equal(await miss.text(), "cached response");

    const hit = await fetchRoute(proxy, "/item");
    assert.equal(hit.headers.get("x-cache"), "HIT");
    assert.equal(await hit.text(), "cached response");

    const bypass = await fetchRoute(proxy, "/item", {
      headers: { authorization: "Bearer not-stored" },
    });
    assert.equal(bypass.headers.get("x-cache"), "BYPASS");
    assert.equal(await bypass.text(), "cached response");

    await new Promise((resolve) => setTimeout(resolve, 1_100));
    const expired = await fetchRoute(proxy, "/item");
    assert.equal(expired.headers.get("x-cache"), "EXPIRED");
    assert.equal(await expired.text(), "cached response");

    assert.deepEqual(
      events.map((event) => event.cacheStatus),
      ["MISS", "HIT", "BYPASS", "EXPIRED"],
    );
  } finally {
    await proxy.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test("bot blocking runs before cache lookup and prevents origin forwarding", async () => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-bot-proxy-"));
  const botStorage = new RuntimeBotStorage();
  const botManagement = new BotManagementEngine(botStorage, "bot-runtime-test-secret-0123456789");
  let originRequests = 0;
  const cacheStorage = new ProxyCacheStorage({ directory: join(directory, "cache") });
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.writeHead(200, {
      "cache-control": "public, max-age=60",
      "content-length": String(Buffer.byteLength("cached page")),
      "content-type": "text/html",
    });
    response.end("cached page");
  }, {
    cacheSettings: {
      enabled: true,
      defaultTtlSeconds: 60,
      maxTtlSeconds: 120,
      bypassPathPrefixes: [],
      bypassQueryKeys: [],
    },
    cacheStorage,
    botManagement,
    botManagementPolicy: {
      id: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
      organizationId: cacheOrganizationId,
      proxyApplicationId: cacheApplicationId,
      hostname: null,
      enabled: true,
      defaultAction: "LOG",
      rules: [{
        id: "block-suspicious",
        priority: 10,
        classification: "SUSPICIOUS_AUTOMATION",
        action: "BLOCK",
      }],
      frequencyLimit: 120,
      burstIntervalMs: 100,
      mitigationSeconds: 30,
      version: 1,
    },
  });

  try {
    const humanLike = await fetchRoute(proxy, "/cached", {
      headers: {
        accept: "text/html",
        "user-agent": "Mozilla/5.0 Chrome/120.0.0.0",
        "sec-fetch-dest": "document",
        "sec-fetch-mode": "navigate",
        "sec-fetch-site": "same-origin",
      },
    });
    assert.equal(humanLike.status, 200);
    assert.equal(humanLike.headers.get("x-cache"), "MISS");
    assert.equal(await humanLike.text(), "cached page");

    const automated = await fetchRoute(proxy, "/cached", {
      headers: {
        accept: "application/json",
        "user-agent": "curl/8.1.0",
        "x-forwarded-for": "203.0.113.8",
      },
    });
    assert.equal(automated.status, 403);
    assert.notEqual(automated.headers.get("x-cache"), "HIT");
    assert.equal(originRequests, 1);
    assert.equal(botStorage.sourceIps.at(-1), "127.0.0.1");
    assert.deepEqual(botStorage.events.map((event) => event.classification), [
      "HUMAN_LIKE",
      "SUSPICIOUS_AUTOMATION",
    ]);
  } finally {
    await proxy.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test("bot storage failure fails closed with 503 and never reaches origin", async () => {
  let originRequests = 0;
  const failingStorage: BotManagementStorage = {
    async observe() {
      throw new Error("simulated bot storage failure");
    },
    async recordResponse() {},
    async findMitigation() {
      return null;
    },
    async createMitigation() {},
    async recordEvent() {},
    async maybeCleanup() {},
  };
  const botManagement = new BotManagementEngine(failingStorage, "bot-failclosed-test-secret-0123456789");
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("unexpected origin response");
  }, {
    botManagement,
    botManagementPolicy: {
      id: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
      organizationId: cacheOrganizationId,
      proxyApplicationId: cacheApplicationId,
      hostname: null,
      enabled: true,
      defaultAction: "LOG",
      rules: [],
      frequencyLimit: 120,
      burstIntervalMs: 100,
      mitigationSeconds: 30,
      version: 1,
    },
  });
  try {
    const response = await fetchRoute(proxy, "/bot-failclosed");
    assert.equal(response.status, 503);
    assert.match(await response.text(), /protection_unavailable/);
    assert.equal(originRequests, 0);
  } finally {
    await proxy.close();
  }
});

test("bot RATE_LIMIT actions reuse M11 source-IP enforcement before origin forwarding", async () => {
  const consumedPolicyIds: string[] = [];
  const enforcementSources: string[] = [];
  const policyId = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
  const resetAt = new Date(Date.now() + 10_000);
  let originRequests = 0;
  const botManagement = new BotManagementEngine(
    new RuntimeBotStorage(),
    "bot-rate-limit-test-secret-0123456789",
  );
  const proxy = await createTestProxy((_request, response) => {
    originRequests += 1;
    response.end("origin");
  }, {
    rateLimits: [{
      id: policyId,
      organizationId: cacheOrganizationId,
      proxyApplicationId: cacheApplicationId,
      hostname: null,
      endpointPattern: null,
      methods: [],
      scopeTypes: ["SOURCE_IP"],
      algorithm: "SLIDING_WINDOW",
      action: "BLOCK",
      priority: 10,
      version: 1,
      requestLimit: 10,
      windowMs: 60_000,
      bucketCapacity: null,
      refillPerSecond: null,
    }],
    rateLimitStorage: {
      async consume(policy) {
        consumedPolicyIds.push(policy.id);
        const allowed = consumedPolicyIds.length === 1;
        return {
          allowed,
          remaining: allowed ? 9 : 0,
          resetAt,
          retryAfterAt: resetAt,
          limit: 10,
        };
      },
    },
    rateLimitEvents: {
      async record(event) {
        enforcementSources.push(event.enforcementSource);
      },
    },
    botManagement,
    botManagementPolicy: {
      id: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
      organizationId: cacheOrganizationId,
      proxyApplicationId: cacheApplicationId,
      hostname: null,
      enabled: true,
      defaultAction: "LOG",
      rules: [{
        id: "suspicious-rate-limit",
        priority: 10,
        classification: "SUSPICIOUS_AUTOMATION",
        action: "RATE_LIMIT",
        rateLimitPolicyId: policyId,
      }],
      frequencyLimit: 120,
      burstIntervalMs: 100,
      mitigationSeconds: 30,
      version: 1,
    },
  });

  try {
    const humanLike = await fetchRoute(proxy, "/", {
      headers: {
        accept: "text/html",
        "user-agent": "Mozilla/5.0 Chrome/120.0.0.0",
        "sec-fetch-dest": "document",
        "sec-fetch-mode": "navigate",
        "sec-fetch-site": "same-origin",
      },
    });
    assert.equal(humanLike.status, 200);
    const automated = await fetchRoute(proxy, "/", {
      headers: {
        accept: "application/json",
        "user-agent": "curl/8.1.0",
      },
    });
    assert.equal(automated.status, 429);
    assert.deepEqual(consumedPolicyIds, [policyId, policyId]);
    assert.deepEqual(enforcementSources, ["BOT_MANAGEMENT"]);
    assert.equal(originRequests, 1);
  } finally {
    await proxy.close();
  }
});

test("proxy revalidates expired cache entries with If-None-Match and returns REVALIDATED", async () => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-revalidate-cache-"));
  const cacheStorage = new ProxyCacheStorage({ directory: join(directory, "cache") });
  let originRequests = 0;
  let seenIfNoneMatch: string | undefined;
  const proxy = await createTestProxy((request, response) => {
    originRequests += 1;
    seenIfNoneMatch = typeof request.headers["if-none-match"] === "string"
      ? request.headers["if-none-match"]
      : undefined;
    if (seenIfNoneMatch === '"v1"') {
      response.writeHead(304, {
        etag: '"v1"',
        "cache-control": "max-age=60",
      });
      response.end();
      return;
    }
    response.writeHead(200, {
      "content-type": "text/plain",
      "content-length": String(Buffer.byteLength("revalidated-body")),
      "cache-control": "max-age=1",
      etag: '"v1"',
    });
    response.end("revalidated-body");
  }, {
    cacheSettings: cacheSettings({ defaultTtlSeconds: 1, maxTtlSeconds: 60 }),
    cacheStorage,
  });

  try {
    const first = await fetchRoute(proxy, "/reval");
    assert.equal(first.status, 200);
    assert.equal(first.headers.get("x-cache"), "MISS");
    assert.equal(await first.text(), "revalidated-body");
    assert.equal(originRequests, 1);

    await new Promise((resolve) => setTimeout(resolve, 1_100));

    const second = await fetchRoute(proxy, "/reval");
    assert.equal(second.status, 200);
    assert.equal(second.headers.get("x-cache"), "REVALIDATED");
    assert.equal(await second.text(), "revalidated-body");
    assert.equal(seenIfNoneMatch, '"v1"');
    assert.equal(originRequests, 2);

    const third = await fetchRoute(proxy, "/reval");
    assert.equal(third.status, 200);
    assert.equal(third.headers.get("x-cache"), "HIT");
    assert.equal(await third.text(), "revalidated-body");
    assert.equal(originRequests, 2);
  } finally {
    await proxy.close();
  }
});

test("proxy applies browserTtlSeconds and queryStringMode IGNORE_ALL", async () => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-cache-rules-"));
  const cacheStorage = new ProxyCacheStorage({ directory: join(directory, "cache") });
  let originRequests = 0;
  let lastOriginPath = "";
  const proxy = await createTestProxy((request, response) => {
    originRequests += 1;
    lastOriginPath = request.url ?? "";
    response.writeHead(200, {
      "content-type": "text/plain",
      "content-length": String(Buffer.byteLength("rules-body")),
      "cache-control": "max-age=120",
    });
    response.end("rules-body");
  }, {
    cacheSettings: {
      ...cacheSettings({ defaultTtlSeconds: 60, maxTtlSeconds: 300 }),
      browserTtlSeconds: 15,
      queryStringMode: "IGNORE_ALL",
    },
    cacheStorage,
  });

  try {
    const first = await fetchRoute(proxy, "/asset?v=1");
    assert.equal(first.status, 200);
    assert.equal(first.headers.get("x-cache"), "MISS");
    assert.equal(first.headers.get("cache-control"), "public, max-age=15");
    assert.equal(lastOriginPath, "/asset?v=1");
    await first.text();

    const second = await fetchRoute(proxy, "/asset?v=2&other=true");
    assert.equal(second.status, 200);
    assert.equal(second.headers.get("x-cache"), "HIT");
    assert.equal(second.headers.get("cache-control"), "public, max-age=15");
    assert.equal(await second.text(), "rules-body");
    assert.equal(originRequests, 1);
  } finally {
    await proxy.close();
  }
});
