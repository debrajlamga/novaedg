import assert from "node:assert/strict";
import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { configurationHash } from "./canonical-json.js";
import { parseProxyConfiguration } from "./proxy-config.js";
import {
  createProxyRuntimeManifest,
  parseProxyRuntimeManifest,
  proxyRuntimeManifestHash,
  readProxySyncFile,
  syncFilePath,
  writeProxySyncFile,
  type ProxyRuntimeApplicationSnapshot,
} from "./proxy-sync-protocol.js";

function application(
  applicationId: string,
  organizationId: string,
  versionId: string,
  hostname: string,
): ProxyRuntimeApplicationSnapshot {
  const configuration = parseProxyConfiguration({
    mode: "production",
    listen: { host: "127.0.0.1", port: 3080 },
    routes: [{
      hostname,
      originProtocol: "https",
      originHostname: "origin.example.test",
      originPort: 443,
      enabled: true,
      requestTimeoutMs: 30_000,
    }],
  });
  return {
    applicationId,
    organizationId,
    versionId,
    version: 1,
    hash: configurationHash(configuration),
    configuration,
  };
}

test("runtime manifests verify every immutable application snapshot and aggregate routes", () => {
  const applications = [
    application(
      "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
      "a.example.test",
    ),
    application(
      "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
      "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
      "b.example.test",
    ),
  ];
  const configuration = parseProxyConfiguration({
    ...applications[0]?.configuration,
    routes: applications.flatMap((entry) => entry.configuration.routes)
      .sort((left, right) => left.hostname.localeCompare(right.hostname)),
  });
  const manifest = createProxyRuntimeManifest(7, applications, configuration);
  const parsed = parseProxyRuntimeManifest(manifest);

  assert.equal(parsed.generation, 7);
  assert.equal(parsed.applications.length, 2);
  assert.deepEqual(
    parsed.configuration.routes.map((route) => route.hostname),
    ["a.example.test", "b.example.test"],
  );
  assert.throws(
    () => parseProxyRuntimeManifest({ ...manifest, hash: "0".repeat(64) }),
    /hash does not match/,
  );
  assert.throws(
    () => parseProxyRuntimeManifest({
      ...manifest,
      applications: [
        { ...manifest.applications[0], hash: "0".repeat(64) },
        manifest.applications[1],
      ],
    }),
    /snapshot hash does not match/,
  );
  assert.throws(
    () => parseProxyRuntimeManifest({
      ...manifest,
      configuration: { ...manifest.configuration, routes: [] },
    }),
    /does not match its applications/,
  );
});

test("runtime manifests reject hostname collisions across applications", () => {
  const first = application(
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
    "same.example.test",
  );
  const second = application(
    "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
    "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
    "same.example.test",
  );
  const configuration = parseProxyConfiguration({
    ...first.configuration,
    routes: first.configuration.routes,
  });
  assert.throws(
    () => createProxyRuntimeManifest(1, [first, second], configuration),
    /hostname/,
  );
});

test("runtime manifests accept pre-M8.4 snapshots without dynamic routing state", () => {
  const legacyApplication = application(
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
    "legacy.example.test",
  );
  const manifest = {
    schemaVersion: 1,
    generation: 1,
    hash: proxyRuntimeManifestHash(
      [legacyApplication],
      legacyApplication.configuration,
    ),
    applications: [legacyApplication],
    configuration: legacyApplication.configuration,
  };
  const parsed = parseProxyRuntimeManifest(manifest);
  assert.equal(parsed.applications[0]?.routingState, undefined);
  assert.equal(parsed.configuration.routes[0]?.hostname, "legacy.example.test");
});

test("runtime synchronization files are atomically persisted with private permissions", async () => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-proxy-sync-"));
  try {
    await writeProxySyncFile(directory, "manifest.json", {
      schemaVersion: 1,
      generation: 1,
    });
    const contents = await readProxySyncFile(directory, "manifest.json");
    const directoryStats = await stat(directory);
    const fileStats = await stat(join(directory, "manifest.json"));
    assert.deepEqual(contents, { schemaVersion: 1, generation: 1 });
    assert.equal(directoryStats.mode & 0o777, 0o700);
    assert.equal(fileStats.mode & 0o777, 0o600);
    assert.throws(() => syncFilePath(directory, "../outside.json"), /file name is invalid/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
