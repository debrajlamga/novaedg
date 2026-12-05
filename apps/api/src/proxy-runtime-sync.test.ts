import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { once } from "node:events";
import { performance } from "node:perf_hooks";
import {
  parseProxyConfiguration,
} from "./proxy-config.js";
import { ProxyCacheStorage } from "./proxy-cache-store.js";
import {
  closeProxyServer,
  startProxyRuntime,
} from "./proxy-runtime.js";
import { startProxyRuntimeSynchronization } from "./proxy-runtime-sync.js";
import {
  createProxyRuntimeManifest,
  parseProxyRuntimeAcknowledgement,
  readProxySyncFile,
  writeProxySyncFile,
  type ProxyRuntimeApplicationSnapshot,
} from "./proxy-sync-protocol.js";
import { configurationHash } from "./canonical-json.js";

const quietLogger = {
  info: () => undefined,
  error: () => undefined,
};

async function reservePort(): Promise<number> {
  const server = http.createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("Expected a loopback TCP address");
  }
  await new Promise<void>((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
  return address.port;
}

async function waitForAcknowledgement(directory: string, generation: number) {
  const deadline = performance.now() + 2_000;
  while (performance.now() < deadline) {
    const raw = await readProxySyncFile(directory, "acknowledgement.json");
    if (raw !== null) {
      const acknowledgement = parseProxyRuntimeAcknowledgement(raw);
      if (acknowledgement.observedGeneration === generation) {
        return acknowledgement;
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error("Proxy runtime did not acknowledge the manifest");
}

async function waitForPurgeAcknowledgement(directory: string, purgeId: string) {
  const deadline = performance.now() + 3_000;
  while (performance.now() < deadline) {
    const raw = await readProxySyncFile(
      directory,
      "cache-purge-acknowledgements.json",
    );
    if (raw !== null && typeof raw === "object" && "results" in raw) {
      const results = raw.results;
      if (Array.isArray(results)) {
        const result = results.find(
          (entry) => typeof entry === "object" && entry !== null &&
            "id" in entry && entry.id === purgeId,
        );
        if (result !== undefined) return result;
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error("Proxy runtime did not acknowledge the cache purge");
}

test("runtime file synchronization acknowledges verified snapshots and preserves live routes on failure", async () => {
  const origin = http.createServer((_request, response) => response.end("last-known-good"));
  origin.listen(0, "127.0.0.1");
  await once(origin, "listening");
  const originAddress = origin.address();
  if (!originAddress || typeof originAddress === "string") {
    throw new Error("Expected origin TCP address");
  }
  const configuration = parseProxyConfiguration({
    mode: "local-development",
    allowedLocalOriginAddresses: ["127.0.0.1"],
    listen: { host: "127.0.0.1", port: await reservePort() },
    routes: [{
      hostname: "sync.example.test",
      originProtocol: "http",
      originHostname: "127.0.0.1",
      originPort: originAddress.port,
      enabled: true,
      requestTimeoutMs: 2_000,
    }],
  });

  const appSnapshot: ProxyRuntimeApplicationSnapshot = {
    applicationId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    organizationId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    versionId: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
    version: 1,
    hash: configurationHash(configuration),
    configuration,
  };
  const manifest = createProxyRuntimeManifest(1, [appSnapshot], configuration);
  const directory = await mkdtemp(join(tmpdir(), "novaedge-proxy-runtime-sync-"));
  const runtime = await startProxyRuntime(configuration, {
    logger: quietLogger,
    resolver: async () => [{
      address: "127.0.0.1",
      family: 4,
    }],
  });
  const synchronization = startProxyRuntimeSynchronization(
    runtime,
    directory,
    quietLogger,
  );
  try {
    await writeProxySyncFile(directory, "manifest.json", manifest);
    const success = await waitForAcknowledgement(directory, 1);
    assert.equal(success.errorCode, null);
    assert.equal(success.activeGeneration, 1);
    assert.equal(success.activeHash, manifest.hash);
    assert.deepEqual(runtime.status().applications, [{
      applicationId: appSnapshot.applicationId,
      organizationId: appSnapshot.organizationId,
      versionId: appSnapshot.versionId,
      version: appSnapshot.version,
      hash: appSnapshot.hash,
    }]);

    await writeProxySyncFile(directory, "manifest.json", {
      ...manifest,
      generation: 2,
      hash: "0".repeat(64),
    });
    const failure = await waitForAcknowledgement(directory, 2);
    assert.equal(failure.observedGeneration, 2);
    assert.equal(failure.errorCode, "snapshot_integrity_failed");
    assert.equal(failure.activeGeneration, 1);
    assert.equal(runtime.status().generation, 1);

    const response = await new Promise<http.IncomingMessage>((resolve, reject) => {
      const request = http.request(
        `http://127.0.0.1:${runtime.address.port}/`,
        { headers: { host: "sync.example.test" } },
        resolve,
      );
      request.once("error", reject);
      request.end();
    });
    const chunks: Buffer[] = [];
    for await (const chunk of response) chunks.push(Buffer.from(chunk));
    assert.equal(Buffer.concat(chunks).toString(), "last-known-good");
  } finally {
    await synchronization.stop();
    await runtime.close();
    await closeProxyServer(origin, 1_000);
    await rm(directory, { recursive: true, force: true });
  }
});

test("runtime purges actual cached entries before acknowledging the request", async () => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-proxy-cache-sync-"));
  const cacheStorage = new ProxyCacheStorage({
    directory: join(directory, "cache"),
  });
  const organizationId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  const applicationId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const requestTarget = "/cached?variant=1";
  const cacheScope = {
    organizationId,
    applicationId,
    hostname: "cache-sync.example.test",
  };
  await cacheStorage.initialize();
  const writer = await cacheStorage.createWriter({
    scope: cacheScope,
    requestTarget,
    requestHeaders: {},
    responseHeaders: {
      "content-type": "text/plain",
      "content-length": "7",
    },
    varyNames: [],
    expiresAt: Date.now() + 60_000,
    expectedBytes: 7,
  });
  assert.ok(writer);
  const writerFinished = once(writer, "finish");
  writer.end("cached!");
  await writerFinished;

  const configuration = parseProxyConfiguration({
    mode: "local-development",
    allowedLocalOriginAddresses: ["127.0.0.1"],
    listen: { host: "127.0.0.1", port: await reservePort() },
    routes: [{
      applicationId,
      organizationId,
      hostname: cacheScope.hostname,
      originProtocol: "http",
      originHostname: "127.0.0.1",
      originPort: 3000,
      enabled: true,
      requestTimeoutMs: 2_000,
      cache: {
        enabled: true,
        defaultTtlSeconds: 60,
        maxTtlSeconds: 300,
        bypassPathPrefixes: [],
        bypassQueryKeys: [],
      },
    }],
  });
  const appSnapshot: ProxyRuntimeApplicationSnapshot = {
    applicationId,
    organizationId,
    versionId: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
    version: 1,
    hash: configurationHash(configuration),
    configuration,
  };
  const manifest = createProxyRuntimeManifest(1, [appSnapshot], configuration);
  const runtime = await startProxyRuntime(configuration, {
    cacheStorage,
    logger: quietLogger,
    resolver: async () => [{ address: "127.0.0.1", family: 4 }],
  });
  const synchronization = startProxyRuntimeSynchronization(
    runtime,
    directory,
    quietLogger,
  );
  const purgeId = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
  try {
    await writeProxySyncFile(directory, "manifest.json", manifest);
    const active = await waitForAcknowledgement(directory, 1);
    assert.equal(active.errorCode, null);

    const bytesBeforePurge = cacheStorage.metrics(cacheScope).bytes;
    await writeProxySyncFile(directory, "cache-purges.json", {
      schemaVersion: 1,
      requests: [{
        id: purgeId,
        organizationId,
        applicationId,
        scope: "URL",
        hostname: cacheScope.hostname,
        requestTarget,
      }],
    });
    const purge = await waitForPurgeAcknowledgement(directory, purgeId);
    assert.deepEqual(purge, {
      id: purgeId,
      entriesRemoved: 1,
      bytesRemoved: bytesBeforePurge,
      errorCode: null,
    });
    assert.equal(
      (await cacheStorage.lookup(cacheScope, requestTarget, {}, 300)).kind,
      "miss",
    );
    assert.equal(cacheStorage.metrics(cacheScope).entries, 0);
  } finally {
    await synchronization.stop();
    await runtime.close();
    await rm(directory, { recursive: true, force: true });
  }
});
