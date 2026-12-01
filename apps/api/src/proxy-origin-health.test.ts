import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import http, { type Server } from "node:http";
import https from "node:https";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import test from "node:test";
import {
  applyOriginHealthResult,
  runOriginHealthCheck,
  type OriginHealthCheckTarget,
  type OriginHealthResult,
} from "./proxy-origin-health.js";
import type { OriginAddressResolver } from "./proxy-config.js";

const execFileAsync = promisify(execFile);

function target(overrides: Partial<OriginHealthCheckTarget> = {}): OriginHealthCheckTarget {
  return {
    originHostname: "origin.example.test",
    originPort: 443,
    protocol: "HTTPS",
    originBasePath: "",
    healthCheckPath: "/health",
    monitorTimeoutMs: 1_000,
    expectedStatusCodes: [200],
    ...overrides,
  };
}

function resolvedTo(address: string): OriginAddressResolver {
  const family = net.isIP(address);
  if (family !== 4 && family !== 6) throw new Error("Invalid test IP");
  return async () => [{ address, family }];
}

async function listen(server: Server): Promise<number> {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Expected TCP fixture address");
  return address.port;
}

async function close(server: Server): Promise<void> {
  if (!server.listening) return;
  await new Promise<void>((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
    server.closeAllConnections();
  });
}

const success: OriginHealthResult = {
  outcome: "SUCCEEDED",
  httpStatusCode: 200,
  responseTimeMs: 20,
  failureCategory: null,
  safeErrorSummary: null,
};

const failure: OriginHealthResult = {
  outcome: "FAILED",
  httpStatusCode: 503,
  responseTimeMs: 30,
  failureCategory: "HTTP_STATUS",
  safeErrorSummary: "Status mismatch",
};

const initialState = {
  healthStatus: "UNKNOWN" as const,
  consecutiveFailures: 0,
  consecutiveSuccesses: 0,
  lastCheckAt: null,
  lastSuccessAt: null,
  lastFailureAt: null,
  failureReason: null,
  responseTimeMs: null,
};

test("health state transitions require threshold evidence and recovery success", () => {
  const checkedAt = new Date();
  const policy = { failureThreshold: 3, recoveryThreshold: 2 };
  const healthy = applyOriginHealthResult(initialState, success, checkedAt, policy);
  assert.equal(healthy.healthStatus, "HEALTHY");
  const degraded = applyOriginHealthResult(healthy, failure, checkedAt, policy);
  assert.equal(degraded.healthStatus, "DEGRADED");
  const unhealthy = applyOriginHealthResult(degraded, failure, checkedAt, policy);
  assert.equal(unhealthy.healthStatus, "DEGRADED");
  const failed = applyOriginHealthResult(unhealthy, failure, checkedAt, policy);
  assert.equal(failed.healthStatus, "UNHEALTHY");
  const recovering = applyOriginHealthResult(failed, success, checkedAt, policy);
  assert.equal(recovering.healthStatus, "UNHEALTHY");
  assert.equal(recovering.failureReason, failed.failureReason);
  const recovered = applyOriginHealthResult(recovering, success, checkedAt, policy);
  assert.equal(recovered.healthStatus, "HEALTHY");
  assert.equal(recovered.consecutiveFailures, 0);
  assert.equal(recovered.consecutiveSuccesses, 2);
});

test("a first failed check from UNKNOWN is degraded, not falsely healthy or immediately unhealthy", () => {
  const state = applyOriginHealthResult(
    initialState,
    failure,
    new Date(),
    { failureThreshold: 2, recoveryThreshold: 2 },
  );
  assert.equal(state.healthStatus, "DEGRADED");
  assert.equal(state.lastFailureAt instanceof Date, true);
  assert.equal(state.lastSuccessAt, null);
});

test("origin check rejects private, loopback, link-local, metadata and mixed DNS answers", async () => {
  const addresses = [
    "127.0.0.1",
    "10.1.2.3",
    "169.254.169.254",
    "100.100.100.200",
    "::1",
    "fe80::1",
    "fd00:ec2::254",
  ];
  for (const address of addresses) {
    const result = await runOriginHealthCheck(
      target(),
      { resolver: resolvedTo(address) },
    );
    assert.equal(result.failureCategory, "DNS_REJECTED", address);
  }
  const mixed = await runOriginHealthCheck(target(), {
    resolver: async () => [
      { address: "203.0.113.10", family: 4 },
      { address: "127.0.0.1", family: 4 },
    ],
  });
  assert.equal(mixed.failureCategory, "DNS_REJECTED");
});

test("origin check rejects unsafe ports and malformed paths before connecting", async () => {
  const unsafePort = await runOriginHealthCheck(
    target({ protocol: "HTTP", originPort: 3001 }),
    { resolver: resolvedTo("203.0.113.10") },
  );
  assert.equal(unsafePort.failureCategory, "UNSAFE_PORT");
  const unsafePath = await runOriginHealthCheck(
    target({ healthCheckPath: "/../admin" }),
    { resolver: resolvedTo("203.0.113.10") },
  );
  assert.equal(unsafePath.failureCategory, "DNS_REJECTED");
});

test("DNS resolution has a bounded health-check deadline", async () => {
  const result = await runOriginHealthCheck(
    target({ monitorTimeoutMs: 250 }),
    { resolver: () => new Promise(() => undefined) },
  );
  assert.equal(result.outcome, "TIMEOUT");
  assert.equal(result.failureCategory, "TIMEOUT");
});

test("origin check pins a controlled local fixture and accepts configured status codes", async () => {
  const server = http.createServer((request, response) => {
    assert.equal(request.url, "/base/health");
    assert.equal(request.method, "GET");
    response.writeHead(204, { "content-length": "0" }).end();
  });
  const port = await listen(server);
  try {
    const result = await runOriginHealthCheck(
      target({
        originPort: port,
        protocol: "HTTP",
        originBasePath: "/base",
        expectedStatusCodes: [200, 204],
      }),
      {
        resolver: resolvedTo("127.0.0.1"),
        testOnlyLocalAddresses: ["127.0.0.1"],
        testOnlyAllowedPorts: [port],
      },
    );
    assert.equal(result.outcome, "SUCCEEDED");
    assert.equal(result.httpStatusCode, 204);
    assert.ok(result.responseTimeMs >= 0);
  } finally {
    await close(server);
  }
});

test("redirects are not followed and slow or oversized responses fail boundedly", async () => {
  let requests = 0;
  const redirect = http.createServer((_request, response) => {
    requests += 1;
    response.writeHead(302, { location: "http://127.0.0.1/private" }).end();
  });
  const redirectPort = await listen(redirect);
  try {
    const result = await runOriginHealthCheck(
      target({ originPort: redirectPort, protocol: "HTTP" }),
      {
        resolver: resolvedTo("127.0.0.1"),
        testOnlyLocalAddresses: ["127.0.0.1"],
        testOnlyAllowedPorts: [redirectPort],
      },
    );
    assert.equal(result.failureCategory, "HTTP_STATUS");
    assert.equal(requests, 1);
  } finally {
    await close(redirect);
  }

  const slow = http.createServer((_request, response) => {
    setTimeout(() => response.end("late"), 500);
  });
  const slowPort = await listen(slow);
  try {
    const result = await runOriginHealthCheck(
      target({ originPort: slowPort, protocol: "HTTP", monitorTimeoutMs: 250 }),
      {
        resolver: resolvedTo("127.0.0.1"),
        testOnlyLocalAddresses: ["127.0.0.1"],
        testOnlyAllowedPorts: [slowPort],
      },
    );
    assert.equal(result.outcome, "TIMEOUT");
  } finally {
    await close(slow);
  }

  const oversized = http.createServer((_request, response) => {
    response.writeHead(200, { "content-length": "20000" }).end();
  });
  const oversizedPort = await listen(oversized);
  try {
    const result = await runOriginHealthCheck(
      target({ originPort: oversizedPort, protocol: "HTTP" }),
      {
        resolver: resolvedTo("127.0.0.1"),
        testOnlyLocalAddresses: ["127.0.0.1"],
        testOnlyAllowedPorts: [oversizedPort],
      },
    );
    assert.equal(result.failureCategory, "RESPONSE_TOO_LARGE");
  } finally {
    await close(oversized);
  }
});

test("HTTPS health checks retain certificate verification", async () => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-health-tls-"));
  const keyPath = join(directory, "fixture.key");
  const certPath = join(directory, "fixture.crt");
  try {
    await execFileAsync("openssl", [
      "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
      "-keyout", keyPath, "-out", certPath,
      "-subj", "/CN=wrong.example.test",
    ]);
    const server = https.createServer({
      key: await readFile(keyPath),
      cert: await readFile(certPath),
    }, (_request, response) => response.end("ok"));
    const port = await listen(server);
    try {
      const result = await runOriginHealthCheck(
        target({ originPort: port }),
        {
          resolver: resolvedTo("127.0.0.1"),
          testOnlyLocalAddresses: ["127.0.0.1"],
          testOnlyAllowedPorts: [port],
        },
      );
      assert.equal(result.failureCategory, "TLS_ERROR");
      await close(server);
    } finally {
      await close(server);
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
