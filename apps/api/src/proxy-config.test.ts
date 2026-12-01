import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  getProxyRouteOrigins,
  isOriginAddressAllowed,
  loadProxyConfiguration,
  normalizeProxyHostname,
  parseProxyConfiguration,
  ProxyConfigurationError,
  validateResolvedOriginAddresses,
} from "./proxy-config.js";

const route = {
  hostname: "app.example.test",
  originProtocol: "http",
  originHostname: "8.8.8.8",
  originPort: 8081,
  enabled: true,
  requestTimeoutMs: 1_000,
};

function configuration(
  overrides: Record<string, unknown> = {},
): ReturnType<typeof parseProxyConfiguration> {
  return parseProxyConfiguration({
    mode: "production",
    routes: [route],
    ...overrides,
  });
}

test("proxy config validates explicit routes and applies loopback listener defaults", () => {
  assert.deepEqual(configuration(), {
    mode: "production",
    listen: { host: "127.0.0.1", port: 3080 },
    allowNonLoopbackBind: false,
    allowedLocalOriginAddresses: [],
    maxRequestBodyBytes: 1_048_576,
    maxHeaderSizeBytes: 16_384,
    maxConcurrentRequests: 100,
    gracefulShutdownTimeoutMs: 5_000,
    routes: [{ ...route, originBasePath: "" }],
  });
});

test("proxy route and origin hostnames are normalized and exact duplicates rejected", () => {
  assert.equal(normalizeProxyHostname("BÜCHER.example."), "xn--bcher-kva.example");
  assert.throws(
    () => configuration({
      routes: [
        route,
        { ...route, hostname: "APP.example.test." },
      ],
    }),
    ProxyConfigurationError,
  );
  for (const hostname of ["*.example.test", "bad..example", "host/name", "x".repeat(254)]) {
    assert.throws(
      () => configuration({ routes: [{ ...route, hostname }] }),
      ProxyConfigurationError,
    );
  }
});

test("proxy config rejects invalid ports, protocols, timeouts, paths and empty routes", () => {
  for (const originPort of [0, 65_536, 1.5, "8080"]) {
    assert.throws(
      () => configuration({ routes: [{ ...route, originPort }] }),
      ProxyConfigurationError,
    );
  }
  for (const originProtocol of ["ftp", "HTTP", "https:", ""]) {
    assert.throws(
      () => configuration({ routes: [{ ...route, originProtocol }] }),
      ProxyConfigurationError,
    );
  }
  for (const requestTimeoutMs of [0, 99, 120_001, 1.5]) {
    assert.throws(
      () => configuration({ routes: [{ ...route, requestTimeoutMs }] }),
      ProxyConfigurationError,
    );
  }
  for (const originBasePath of ["relative", "/a/../b", "/a%2fb", "/a?b", "/a\\b"]) {
    assert.throws(
      () => configuration({ routes: [{ ...route, originBasePath }] }),
      ProxyConfigurationError,
    );
  }
  assert.throws(() => configuration({ routes: [] }), ProxyConfigurationError);
  assert.throws(() => parseProxyConfiguration(undefined), ProxyConfigurationError);
});

test("disabled routes remain explicit and metadata hostnames are always rejected", () => {
  const parsed = configuration({
    routes: [{ ...route, enabled: false }],
  });
  assert.equal(parsed.routes[0]?.enabled, false);
  for (const mode of ["local-development", "production"] as const) {
    assert.throws(
      () => parseProxyConfiguration({
        mode,
        routes: [{ ...route, originHostname: "metadata.google.internal" }],
      }),
      ProxyConfigurationError,
    );
  }
});

test("unsafe origin address classes are rejected by default", () => {
  for (const originHostname of [
    "127.0.0.1",
    "10.0.0.1",
    "169.254.169.254",
    "::1",
    "fc00::1",
    "fe80::1",
    "0.0.0.0",
    "224.0.0.1",
    "192.0.2.1",
    "168.63.129.16",
  ]) {
    assert.throws(
      () => configuration({ routes: [{ ...route, originHostname }] }),
      ProxyConfigurationError,
      `expected ${originHostname} to be rejected`,
    );
  }
  assert.equal(isOriginAddressAllowed("8.8.8.8", "production", new Set()), true);
  assert.equal(isOriginAddressAllowed("127.0.0.1", "production", new Set()), false);
});

test("local origins and non-loopback binds require explicit local-development settings", () => {
  const localConfiguration = parseProxyConfiguration({
    mode: "local-development",
    allowedLocalOriginAddresses: ["127.0.0.1"],
    routes: [{ ...route, originHostname: "127.0.0.1" }],
  });
  assert.equal(
    getProxyRouteOrigins(localConfiguration.routes[0]!)[0]?.originHostname,
    "127.0.0.1",
  );
  assert.throws(
    () => parseProxyConfiguration({
      mode: "local-development",
      routes: [{ ...route, originHostname: "127.0.0.1" }],
    }),
    ProxyConfigurationError,
  );
  assert.throws(
    () => parseProxyConfiguration({
      mode: "production",
      listen: { host: "0.0.0.0", port: 3080 },
      routes: [route],
    }),
    ProxyConfigurationError,
  );
  assert.throws(
    () => parseProxyConfiguration({
      mode: "production",
      allowedLocalOriginAddresses: ["127.0.0.1"],
      routes: [route],
    }),
    ProxyConfigurationError,
  );
  assert.throws(
    () => parseProxyConfiguration({
      mode: "local-development",
      listen: { host: "0.0.0.0", port: 3080 },
      routes: [route],
    }),
    ProxyConfigurationError,
  );
  const explicitlyBound = parseProxyConfiguration({
    mode: "local-development",
    listen: { host: "0.0.0.0", port: 3080 },
    allowNonLoopbackBind: true,
    routes: [route],
  });
  assert.equal(explicitlyBound.listen.host, "0.0.0.0");
});

test("origin resolution rejects rebinding, mixed unsafe answers and invalid families", async () => {
  const resolvedConfiguration = parseProxyConfiguration({
    mode: "production",
    routes: [{ ...route, originHostname: "origin.example.test" }],
  });
  const resolvedRoute = resolvedConfiguration.routes[0];
  assert.ok(resolvedRoute);

  await assert.rejects(
    validateResolvedOriginAddresses(
      resolvedConfiguration,
      resolvedRoute,
      async () => [{ address: "127.0.0.1", family: 4 }],
    ),
    ProxyConfigurationError,
  );
  await assert.rejects(
    validateResolvedOriginAddresses(
      resolvedConfiguration,
      resolvedRoute,
      async () => [
        { address: "8.8.8.8", family: 4 },
        { address: "10.0.0.1", family: 4 },
      ],
    ),
    ProxyConfigurationError,
  );
  const mappedAddresses = await validateResolvedOriginAddresses(
    resolvedConfiguration,
    resolvedRoute,
    async () => [{ address: "::ffff:8.8.8.8", family: 6 }],
  );
  assert.deepEqual(mappedAddresses, [{ address: "8.8.8.8", family: 4 }]);
});

test("configuration loading fails closed when path is missing or production mode mismatches", async () => {
  await assert.rejects(
    loadProxyConfiguration({}),
    /PROXY_CONFIG_PATH is required/,
  );
  await assert.rejects(
    loadProxyConfiguration({
      NODE_ENV: "production",
      PROXY_CONFIG_PATH: "/definitely/missing/proxy-config.json",
    }),
    /could not be read/,
  );

  const directory = await mkdtemp(join(tmpdir(), "novaedge-proxy-config-"));
  const configPath = join(directory, "proxy.json");
  try {
    await writeFile(configPath, JSON.stringify({
      mode: "local-development",
      allowedLocalOriginAddresses: ["127.0.0.1"],
      routes: [{ ...route, originHostname: "127.0.0.1" }],
    }));
    await assert.rejects(
      loadProxyConfiguration({
        NODE_ENV: "production",
        PROXY_CONFIG_PATH: configPath,
      }),
      /requires production proxy mode/,
    );
    await writeFile(configPath, "{invalid json");
    await assert.rejects(
      loadProxyConfiguration({ PROXY_CONFIG_PATH: configPath }),
      /not valid JSON/,
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
