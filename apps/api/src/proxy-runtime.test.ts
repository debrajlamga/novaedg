import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { once } from "node:events";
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
} from "./proxy-runtime.js";
import {
  parseProxyConfiguration,
  type OriginAddressResolver,
} from "./proxy-config.js";

type OriginHandler = (request: IncomingMessage, response: ServerResponse) => void;

const quietLogger: ProxyRuntimeLogger = {
  info: () => undefined,
  error: () => undefined,
};
const execFileAsync = promisify(execFile);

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
    assert.equal(resolutionCount, 2);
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
  const startedAt = Date.now();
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
    const elapsedMs = Date.now() - startedAt;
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
    const { stdout } = await execFileAsync(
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
    );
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
    await runtime.reload(replacement, 1, "a".repeat(64), [{
      applicationId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      organizationId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      versionId: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
      version: 1,
      hash: "d".repeat(64),
    }]);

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
        hash: "d".repeat(64),
      }],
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
    await runtime.reload(replacement, 2, "f".repeat(64), []);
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
