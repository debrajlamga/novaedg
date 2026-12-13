import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import http, { type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { once } from "node:events";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import type { AddressInfo } from "node:net";
import { hashEdgeNodeToken } from "./edge-network.js";
import { createOriginShieldServer } from "./origin-shield-server.js";
import {
  parseProxyConfiguration,
  type ProxyConfiguration,
} from "./proxy-config.js";
import { ProxyCacheStorage } from "./proxy-cache-store.js";
import { createProxyHttpServer } from "./proxy-runtime.js";
import {
  ShieldNonceStore,
  buildShieldAuthHeaders,
  emptyBodySha256,
  shieldErrorHeader,
  shieldHmacKeyFromTokenHash,
} from "./shield-auth.js";

const execFileAsync = promisify(execFile);

const organizationId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const otherOrganizationId = "11111111-1111-4111-8111-111111111111";
const applicationId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const regionId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const senderNodeId = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
const shieldNodeId = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
const senderToken = "origin-shield-sender-token-for-tests-0123456789";
const senderTokenHash = hashEdgeNodeToken(senderToken);
const hostname = "app.example.test";

interface RecordedOriginRequest {
  readonly method: string;
  readonly url: string;
  readonly host: string | undefined;
  readonly shieldHeaders: string[];
}

interface ShieldTestEnv {
  readonly originPort: number;
  readonly shieldPort: number;
  readonly proxyPort: number;
  readonly configuration: ProxyConfiguration;
  readonly originRequests: RecordedOriginRequest[];
  readonly shieldMetrics: () => ReturnType<ReturnType<typeof createOriginShieldServer>["metrics"]>;
  readonly close: () => Promise<void>;
}

function addressOf(server: Server): AddressInfo {
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  return address;
}

async function listen(server: Server): Promise<AddressInfo> {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return addressOf(server);
}

async function closeServer(server: Server | undefined): Promise<void> {
  if (!server || !server.listening) return;
  await new Promise<void>((resolve) => {
    server.close(() => resolve());
    server.closeIdleConnections();
  });
}

interface ProxyResponse {
  readonly status: number;
  readonly headers: http.IncomingHttpHeaders;
  readonly body: string;
}

function requestOverHttp(
  port: number,
  path: string,
  headers: Record<string, string> = {},
  method = "GET",
): Promise<ProxyResponse> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        method,
        path,
        headers: { host: hostname, ...headers },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          }),
        );
      },
    );
    req.on("error", reject);
    req.end();
  });
}

function shieldConfiguration(
  originPort: number,
  options: {
    readonly withShield?: boolean | undefined;
    readonly deduplicate?: boolean | undefined;
    readonly requestTimeoutMs?: number | undefined;
    readonly multiOrigin?: boolean | undefined;
    readonly secondOriginPort?: number | undefined;
    readonly originBasePath?: string | undefined;
  } = {},
): ProxyConfiguration {
  const cache = {
    enabled: true,
    defaultTtlSeconds: 60,
    maxTtlSeconds: 3_600,
    bypassPathPrefixes: [],
    bypassQueryKeys: [],
  };
  const shield = (options.withShield ?? true)
    ? {
      organizationId,
      applicationId,
      hostname,
      policies: [{
        regionId,
        deduplicateOriginRequests: options.deduplicate ?? true,
        fillConcurrency: 4,
      }],
    }
    : undefined;
  if (options.multiOrigin) {
    assert.ok(options.secondOriginPort);
    return parseProxyConfiguration({
      mode: "local-development",
      allowedLocalOriginAddresses: ["127.0.0.1"],
      routes: [{
        applicationId,
        organizationId,
        hostname,
        enabled: true,
        cache,
        ...(shield ? { shield } : {}),
        routing: {
          loadBalancingPolicy: "PRIORITY",
          healthAwareRouting: false,
          allowDegradedOrigins: true,
          allowUnknownOrigins: true,
          staleHealthPolicy: "ALLOW",
          healthMaxStalenessMs: 900_000,
          failoverEnabled: true,
          maxFailoverAttempts: 2,
          failoverTimeoutMs: 10_000,
        },
        origins: [
          {
            originId: "22222222-2222-4222-8222-222222222222",
            originProtocol: "http",
            originHostname: "127.0.0.1",
            originPort,
            enabled: true,
            priority: 1,
            weight: 1,
            tlsVerification: false,
            connectTimeoutMs: 1_000,
            responseTimeoutMs: 2_000,
            requestTimeoutMs: options.requestTimeoutMs ?? 2_000,
            originBasePath: "",
          },
          {
            originId: "33333333-3333-4333-8333-333333333333",
            originProtocol: "http",
            originHostname: "127.0.0.1",
            originPort: options.secondOriginPort,
            enabled: true,
            priority: 2,
            weight: 1,
            tlsVerification: false,
            connectTimeoutMs: 1_000,
            responseTimeoutMs: 2_000,
            requestTimeoutMs: options.requestTimeoutMs ?? 2_000,
            originBasePath: "",
          },
        ],
      }],
    });
  }
  return parseProxyConfiguration({
    mode: "local-development",
    allowedLocalOriginAddresses: ["127.0.0.1"],
    routes: [{
      applicationId,
      organizationId,
      hostname,
      originProtocol: "http",
      originHostname: "127.0.0.1",
      originPort,
      enabled: true,
      requestTimeoutMs: options.requestTimeoutMs ?? 2_000,
      ...(options.originBasePath ? { originBasePath: options.originBasePath } : {}),
      cache,
      ...(shield ? { shield } : {}),
    }],
  });
}

async function createShieldEnv(options: {
  readonly withShield?: boolean;
  readonly deduplicate?: boolean;
  readonly requestTimeoutMs?: number;
  readonly originDelayMs?: number;
  readonly originBody?: string;
  readonly startShield?: boolean;
  readonly senderTokenHash?: string;
  readonly senderOrganizationId?: string;
  readonly proxySenderTokenHash?: string;
  readonly shieldPortOverride?: number;
  readonly loopToOrigin?: boolean;
  readonly configuration?: ProxyConfiguration;
  readonly originPortOverride?: number;
  readonly extraProxyNodes?: number;
  readonly tlsCertificate?: { readonly cert: Buffer; readonly key: Buffer } | false;
  readonly shieldProtocol?: "http" | "https";
  readonly shieldCa?: Buffer;
  readonly originChunked?: boolean;
  readonly originBasePath?: string;
} = {}): Promise<ShieldTestEnv & { readonly proxyPorts: number[] }> {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-origin-shield-"));
  const originRequests: RecordedOriginRequest[] = [];
  const origin = http.createServer((request: IncomingMessage, response: ServerResponse) => {
    originRequests.push({
      method: request.method ?? "",
      url: request.url ?? "",
      host: request.headers.host,
      shieldHeaders: Object.keys(request.headers).filter((name) =>
        name.toLowerCase().startsWith("x-novaedge-shield-")
      ),
    });
    const respond = (): void => {
      const bodyText = options.originBody ?? "origin-body";
      response.writeHead(200, {
        "content-type": "text/plain",
        "content-length": String(Buffer.byteLength(bodyText)),
        "cache-control": "public, max-age=60",
      });
      if (request.method === "HEAD") response.end();
      else if (options.originChunked) {
        const third = Math.ceil(bodyText.length / 3);
        response.write(bodyText.slice(0, third));
        setTimeout(() => response.write(bodyText.slice(third, third * 2)), 30);
        setTimeout(() => response.end(bodyText.slice(third * 2)), 60);
      } else response.end(bodyText);
    };
    if (options.originDelayMs) setTimeout(respond, options.originDelayMs);
    else respond();
  });
  const originAddress = await listen(origin);
  const configuration = options.configuration ??
    shieldConfiguration(options.originPortOverride ?? originAddress.port, {
      withShield: options.withShield ?? true,
      deduplicate: options.deduplicate ?? true,
      requestTimeoutMs: options.requestTimeoutMs,
      originBasePath: options.originBasePath,
    });

  const nonceStore = new ShieldNonceStore(join(directory, "nonces"));
  await nonceStore.initialize();
  const shield = createOriginShieldServer(configuration, {
    shieldNodeId,
    shieldRegionId: regionId,
    shieldHostname: "127.0.0.1",
    ...((options.loopToOrigin || options.shieldPortOverride)
      ? { shieldPort: options.loopToOrigin ? originAddress.port : options.shieldPortOverride }
      : {}),
    nonceStore,
    resolveSenderCredential: async (nodeId) =>
      nodeId === senderNodeId
        ? {
          tokenHashes: [senderTokenHash],
          organizationId: options.senderOrganizationId ?? organizationId,
          expiresAt: new Date(Date.now() + 60_000),
          revokedAt: null,
          nodeStatus: "HEALTHY",
        }
        : null,
    ...(options.tlsCertificate
      ? { tls: { certificatePem: options.tlsCertificate.cert, privateKeyPem: options.tlsCertificate.key } }
      : {}),
  });
  let shieldPort = options.shieldPortOverride ?? 0;
  if (options.startShield ?? true) {
    const shieldAddress = await listen(shield.server as Server);
    shieldPort = shieldAddress.port;
  } else if (!options.shieldPortOverride) {
    shieldPort = await closedPort();
  }

  const proxies: Server[] = [];
  const proxyPorts: number[] = [];
  const nodeCount = 1 + (options.extraProxyNodes ?? 0);
  for (let index = 0; index < nodeCount; index++) {
    const cacheStorage = new ProxyCacheStorage({
      directory: join(directory, `cache-${index}`),
    });
    const proxy = await createProxyHttpServer(configuration, {
      cacheStorage,
      originShieldEndpoints: [{
        regionId,
        nodeId: shieldNodeId,
        hostname: "127.0.0.1",
        port: shieldPort,
        protocol: options.shieldProtocol ?? "http",
        ...(options.shieldProtocol === "https" ? { tlsVerification: true } : {}),
      }],
      originShieldSenderNodeId: senderNodeId,
      originShieldSenderTokenHash: options.proxySenderTokenHash ??
        options.senderTokenHash ??
        senderTokenHash,
      ...(options.shieldCa ? { testOnlyOriginShieldCa: options.shieldCa } : {}),
    });
    const proxyAddress = await listen(proxy);
    proxies.push(proxy);
    proxyPorts.push(proxyAddress.port);
  }

  return {
    originPort: originAddress.port,
    shieldPort,
    proxyPort: proxyPorts[0]!,
    proxyPorts,
    configuration,
    originRequests,
    shieldMetrics: () => shield.metrics(),
    close: async () => {
      for (const proxy of proxies) await closeServer(proxy);
      await shield.close();
      await closeServer(origin);
      await rm(directory, { recursive: true, force: true });
    },
  };
}

async function closedPort(): Promise<number> {
  const server = http.createServer();
  const address = await listen(server);
  await closeServer(server);
  return address.port;
}

async function selfSignedCertificate(): Promise<{
  readonly cert: Buffer;
  readonly key: Buffer;
  readonly cleanup: () => Promise<void>;
}> {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-shield-tls-"));
  const keyPath = join(directory, "shield.key");
  const certPath = join(directory, "shield.crt");
  await execFileAsync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", keyPath, "-out", certPath, "-days", "2",
    "-subj", "/CN=127.0.0.1",
    "-addext", "subjectAltName=IP:127.0.0.1",
    "-addext", "basicConstraints=critical,CA:TRUE",
  ]);
  return {
    cert: await readFile(certPath),
    key: await readFile(keyPath),
    cleanup: async () => rm(directory, { recursive: true, force: true }),
  };
}

test("shield disabled: direct origin serves cache fill without shield traversal", async () => {
  const env = await createShieldEnv({ withShield: false });
  try {
    const first = await requestOverHttp(env.proxyPort, "/asset");
    assert.equal(first.status, 200);
    assert.equal(first.body, "origin-body");
    assert.equal(env.originRequests.length, 1);
    assert.equal(env.shieldMetrics().requestsTotal, 0);
  } finally {
    await env.close();
  }
});

test("shield enabled: cache miss traverses shield, preserves Host, second request is a cache HIT", async () => {
  const env = await createShieldEnv();
  try {
    const first = await requestOverHttp(env.proxyPort, "/asset");
    assert.equal(first.status, 200);
    assert.equal(first.body, "origin-body");
    assert.equal(env.shieldMetrics().authenticatedTotal, 1);
    assert.equal(env.originRequests.length, 1);
    // Original Host header (origin authority) preserved through the shield hop.
    assert.equal(env.originRequests[0]!.host, `127.0.0.1:${env.originPort}`);
    // Shield auth headers must never reach the origin.
    assert.deepEqual(env.originRequests[0]!.shieldHeaders, []);

    const second = await requestOverHttp(env.proxyPort, "/asset");
    assert.equal(second.status, 200);
    assert.equal(second.headers["x-cache"], "HIT");
    assert.equal(env.shieldMetrics().requestsTotal, 1);
    assert.equal(env.originRequests.length, 1);
  } finally {
    await env.close();
  }
});

test("multiple proxy nodes both traverse the same shield on cache miss", async () => {
  const env = await createShieldEnv({ extraProxyNodes: 1 });
  try {
    const a = await requestOverHttp(env.proxyPorts[0]!, "/shared-a");
    const b = await requestOverHttp(env.proxyPorts[1]!, "/shared-b");
    assert.equal(a.status, 200);
    assert.equal(b.status, 200);
    assert.equal(env.shieldMetrics().authenticatedTotal, 2);
    assert.equal(env.originRequests.length, 2);
  } finally {
    await env.close();
  }
});

test("shield unavailable: fail closed with 502 and origin is never contacted", async () => {
  const env = await createShieldEnv({ startShield: false });
  try {
    const response = await requestOverHttp(env.proxyPort, "/asset");
    assert.equal(response.status, 502);
    assert.match(response.body, /shield_unavailable/);
    assert.equal(env.originRequests.length, 0);
  } finally {
    await env.close();
  }
});

test("origin unavailable behind shield: bounded 502 shield_unavailable", async () => {
  const dead = await closedPort();
  const configuration = shieldConfiguration(dead);
  const env = await createShieldEnv({ configuration });
  try {
    const response = await requestOverHttp(env.proxyPort, "/asset");
    assert.equal(response.status, 502);
    assert.match(response.body, /shield_unavailable/);
    assert.equal(env.shieldMetrics().originFailuresTotal, 1);
  } finally {
    await env.close();
  }
});

test("origin timeout behind shield: bounded failure, no hang", async () => {
  const env = await createShieldEnv({ originDelayMs: 2_500, requestTimeoutMs: 400 });
  try {
    const started = Date.now();
    const response = await requestOverHttp(env.proxyPort, "/slow");
    const elapsed = Date.now() - started;
    assert.equal(response.status, 504);
    assert.match(response.body, /shield_unavailable/);
    assert.ok(elapsed < 2_000, `expected bounded timeout, took ${elapsed}ms`);
  } finally {
    await env.close();
  }
});

test("failover retry: first origin unreachable, second origin serves through shield", async () => {
  const dead = await closedPort();
  // Build env with a live origin, then a config whose first origin is dead
  // and second origin is the live one.
  const holder = await createShieldEnv({ withShield: false });
  try {
    const configuration = shieldConfiguration(dead, {
      multiOrigin: true,
      secondOriginPort: holder.originPort,
    });
    const env = await createShieldEnv({ configuration });
    try {
      const response = await requestOverHttp(env.proxyPort, "/failover");
      assert.equal(response.status, 200);
      assert.equal(response.body, "origin-body");
      assert.equal(holder.originRequests.length, 1);
      assert.ok(env.shieldMetrics().authenticatedTotal >= 1);
    } finally {
      await env.close();
    }
  } finally {
    await holder.close();
  }
});

test("invalid shield configuration: tenant-mismatched shield policy is rejected at parse", () => {
  assert.throws(
    () =>
      parseProxyConfiguration({
        mode: "local-development",
        allowedLocalOriginAddresses: ["127.0.0.1"],
        routes: [{
          applicationId,
          organizationId,
          hostname,
          originProtocol: "http",
          originHostname: "127.0.0.1",
          originPort: 9_000,
          enabled: true,
          requestTimeoutMs: 2_000,
          shield: {
            organizationId: otherOrganizationId,
            applicationId,
            hostname,
            policies: [{ regionId, deduplicateOriginRequests: true, fillConcurrency: 4 }],
          },
        }],
      }),
    /routes\.0\.shield/,
  );
});

test("unauthorized shield endpoint: wrong signing key and unsigned requests are rejected", async () => {
  const env = await createShieldEnv({
    proxySenderTokenHash: hashEdgeNodeToken("wrong-token-wrong-token-wrong-token-00"),
  });
  try {
    const viaProxy = await requestOverHttp(env.proxyPort, "/asset");
    assert.equal(viaProxy.status, 502);
    assert.match(viaProxy.body, /shield_unavailable/);
    assert.ok(env.shieldMetrics().authenticationFailuresTotal >= 1);
    assert.equal(env.originRequests.length, 0);

    const unsigned = await requestOverHttp(env.shieldPort, "/asset", { host: "127.0.0.1" });
    assert.equal(unsigned.status, 401);
    assert.equal(unsigned.headers[shieldErrorHeader], "true");
  } finally {
    await env.close();
  }
});

function signedDirectHeaders(
  env: ShieldTestEnv,
  overrides: {
    readonly organizationId?: string;
    readonly applicationId?: string;
    readonly hostname?: string;
    readonly path?: string;
  } = {},
): Record<string, string> {
  return buildShieldAuthHeaders(
    {
      method: "GET",
      path: overrides.path ?? "/direct",
      sourceNodeId: senderNodeId,
      targetNodeId: shieldNodeId,
      timestampMs: Date.now(),
      organizationId: overrides.organizationId ?? organizationId,
      applicationId: overrides.applicationId ?? applicationId,
      hostname: overrides.hostname ?? hostname,
      originScope: `http|127.0.0.1|${env.originPort}|`,
      regionId,
      contentLength: 0,
      bodySha256: emptyBodySha256,
    },
    shieldHmacKeyFromTokenHash(senderTokenHash),
  );
}

test("tenant isolation: correctly signed request for a foreign organization is forbidden at the shield", async () => {
  const env = await createShieldEnv();
  try {
    const foreign = await requestOverHttp(
      env.shieldPort,
      "/direct",
      signedDirectHeaders(env, { organizationId: otherOrganizationId }),
    );
    assert.equal(foreign.status, 403);
    assert.equal(foreign.headers[shieldErrorHeader], "true");
    assert.equal(env.originRequests.length, 0);

    const wrongApp = await requestOverHttp(
      env.shieldPort,
      "/direct",
      signedDirectHeaders(env, {
        applicationId: "99999999-9999-4999-8999-999999999999",
      }),
    );
    assert.equal(wrongApp.status, 403);

    const ok = await requestOverHttp(
      env.shieldPort,
      "/direct",
      signedDirectHeaders(env),
    );
    assert.equal(ok.status, 200);
    assert.equal(ok.body, "origin-body");
    assert.equal(env.originRequests.length, 1);
  } finally {
    await env.close();
  }
});

test("replay protection: a captured shield signature cannot be reused", async () => {
  const env = await createShieldEnv();
  try {
    const headers = signedDirectHeaders(env, { path: "/replay-target" });
    const first = await requestOverHttp(env.shieldPort, "/replay-target", headers);
    assert.equal(first.status, 200);
    const second = await requestOverHttp(env.shieldPort, "/replay-target", headers);
    assert.equal(second.status, 401);
  } finally {
    await env.close();
  }
});

test("forwarding-loop prevention: shield refuses to forward to itself", async () => {
  const env = await createShieldEnv({ loopToOrigin: true });
  try {
    const headers = signedDirectHeaders(env, { path: "/loop" });
    const response = await requestOverHttp(env.shieldPort, "/loop", headers);
    assert.equal(response.status, 403);
    assert.equal(env.originRequests.length, 0);
  } finally {
    await env.close();
  }
});

test("client-supplied shield headers are stripped before reaching the origin", async () => {
  const env = await createShieldEnv({ withShield: false });
  try {
    const response = await requestOverHttp(env.proxyPort, "/spoof", {
      "x-novaedge-shield-signature": "deadbeef",
      "x-novaedge-shield-source-node": senderNodeId,
    });
    assert.equal(response.status, 200);
    assert.deepEqual(env.originRequests[0]!.shieldHeaders, []);
  } finally {
    await env.close();
  }
});

test("deduplication: concurrent identical fills coalesce to one origin fetch at the shield", async () => {
  const env = await createShieldEnv({ originDelayMs: 250, deduplicate: true });
  try {
    const results = await Promise.all([
      requestOverHttp(env.proxyPort, "/hot"),
      requestOverHttp(env.proxyPort, "/hot"),
      requestOverHttp(env.proxyPort, "/hot"),
    ]);
    for (const result of results) {
      assert.equal(result.status, 200);
      assert.equal(result.body, "origin-body");
    }
    assert.equal(env.originRequests.length, 1);
    assert.ok(env.shieldMetrics().coalescedFollowersTotal >= 1);
  } finally {
    await env.close();
  }
});

test("deduplication disabled: concurrent fills each traverse shield to origin", async () => {
  const env = await createShieldEnv({ originDelayMs: 150, deduplicate: false });
  try {
    const results = await Promise.all([
      requestOverHttp(env.proxyPort, "/hot"),
      requestOverHttp(env.proxyPort, "/hot"),
    ]);
    for (const result of results) assert.equal(result.status, 200);
    assert.equal(env.originRequests.length, 2);
  } finally {
    await env.close();
  }
});

test("TLS: shield HTTPS endpoint with verified certificate serves fills", async () => {
  const tls = await selfSignedCertificate();
  const env = await createShieldEnv({
    tlsCertificate: tls,
    shieldProtocol: "https",
    shieldCa: tls.cert,
  });
  try {
    const response = await requestOverHttp(env.proxyPort, "/tls-fill");
    assert.equal(response.status, 200);
    assert.equal(response.body, "origin-body");
    assert.equal(env.shieldMetrics().authenticatedTotal, 1);
    assert.equal(env.originRequests.length, 1);
  } finally {
    await env.close();
    await tls.cleanup();
  }
});

test("TLS validation failure: edge rejects shield certificate for wrong name", async () => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-shield-tls-bad-"));
  const keyPath = join(directory, "bad.key");
  const certPath = join(directory, "bad.crt");
  await execFileAsync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", keyPath, "-out", certPath, "-days", "2",
    "-subj", "/CN=wrong.example.test",
    "-addext", "basicConstraints=critical,CA:TRUE",
  ]);
  const tls = {
    cert: await readFile(certPath),
    key: await readFile(keyPath),
  };
  const env = await createShieldEnv({
    tlsCertificate: tls,
    shieldProtocol: "https",
  });
  try {
    const response = await requestOverHttp(env.proxyPort, "/tls-fail");
    assert.equal(response.status, 502);
    assert.match(response.body, /shield_unavailable/);
    assert.equal(env.originRequests.length, 0);
  } finally {
    await env.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test("sender organization binding: a credential may only act for its own organization", async () => {
  const env = await createShieldEnv({ senderOrganizationId: otherOrganizationId });
  try {
    const viaProxy = await requestOverHttp(env.proxyPort, "/asset");
    assert.equal(viaProxy.status, 502);
    assert.match(viaProxy.body, /shield_unavailable/);
    assert.ok(env.shieldMetrics().forbiddenTotal >= 1);
    assert.equal(env.originRequests.length, 0);
  } finally {
    await env.close();
  }
});

test("deduplication replays multi-chunk bodies in full to coalesced followers", async () => {
  const longBody = "chunked-origin-body-that-arrives-in-several-pieces";
  const env = await createShieldEnv({
    originChunked: true,
    originDelayMs: 120,
    originBody: longBody,
    deduplicate: true,
  });
  try {
    const results = await Promise.all([
      requestOverHttp(env.proxyPort, "/streamed"),
      requestOverHttp(env.proxyPort, "/streamed"),
      requestOverHttp(env.proxyPort, "/streamed"),
    ]);
    for (const result of results) {
      assert.equal(result.status, 200);
      assert.equal(result.body, longBody);
    }
    assert.equal(env.originRequests.length, 1);
  } finally {
    await env.close();
  }
});

test("deduplication does not coalesce HEAD with GET", async () => {
  const env = await createShieldEnv({ originDelayMs: 200, deduplicate: true });
  try {
    const [head, get] = await Promise.all([
      requestOverHttp(env.proxyPort, "/method-split", {}, "HEAD"),
      requestOverHttp(env.proxyPort, "/method-split"),
    ]);
    assert.equal(head.status, 200);
    assert.equal(get.status, 200);
    assert.equal(get.body, "origin-body");
    assert.equal(env.originRequests.length, 2);
  } finally {
    await env.close();
  }
});

test("origin base path is applied exactly once through the shield", async () => {
  const env = await createShieldEnv({ originBasePath: "/base" });
  try {
    const response = await requestOverHttp(env.proxyPort, "/item");
    assert.equal(response.status, 200);
    assert.equal(env.originRequests.length, 1);
    assert.equal(env.originRequests[0]!.url, "/base/item");
  } finally {
    await env.close();
  }
});

test("plaintext http shield endpoints are rejected outside loopback test mode", async () => {
  const { originShieldRuntimeOptionsFromEnvironment } = await import("./proxy-server.js");
  const saved = {
    nodeEnv: process.env.NODE_ENV,
    endpoints: process.env.ORIGIN_SHIELD_ENDPOINTS,
    edgeNodeId: process.env.EDGE_NODE_ID,
    edgeCredential: process.env.EDGE_NODE_CREDENTIAL,
  };
  const restore = (): void => {
    const restoreValue = (key: string, value: string | undefined): void => {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    };
    restoreValue("NODE_ENV", saved.nodeEnv);
    restoreValue("ORIGIN_SHIELD_ENDPOINTS", saved.endpoints);
    restoreValue("EDGE_NODE_ID", saved.edgeNodeId);
    restoreValue("EDGE_NODE_CREDENTIAL", saved.edgeCredential);
  };
  try {
    process.env.EDGE_NODE_ID = senderNodeId;
    process.env.EDGE_NODE_CREDENTIAL = `edge_${senderNodeId}.${"a".repeat(43)}`;
    const endpointsJson = (protocol: string, hostname: string): string =>
      JSON.stringify([{ regionId, nodeId: shieldNodeId, hostname, port: 39001, protocol }]);

    process.env.NODE_ENV = "production";
    process.env.ORIGIN_SHIELD_ENDPOINTS = endpointsJson("http", "127.0.0.1");
    assert.throws(
      () => originShieldRuntimeOptionsFromEnvironment(),
      /HTTPS/,
    );
    process.env.ORIGIN_SHIELD_ENDPOINTS = endpointsJson("http", "shield.example.com");
    assert.throws(
      () => originShieldRuntimeOptionsFromEnvironment(),
      /HTTPS/,
    );
    process.env.ORIGIN_SHIELD_ENDPOINTS = endpointsJson("https", "127.0.0.1");
    assert.equal(
      originShieldRuntimeOptionsFromEnvironment().originShieldEndpoints?.[0]?.protocol,
      "https",
    );

    process.env.NODE_ENV = "test";
    process.env.ORIGIN_SHIELD_ENDPOINTS = endpointsJson("http", "127.0.0.1");
    assert.equal(
      originShieldRuntimeOptionsFromEnvironment().originShieldEndpoints?.[0]?.protocol,
      "http",
    );
    process.env.ORIGIN_SHIELD_ENDPOINTS = endpointsJson("http", "shield.example.com");
    assert.throws(
      () => originShieldRuntimeOptionsFromEnvironment(),
      /HTTPS/,
    );
  } finally {
    restore();
  }
});
