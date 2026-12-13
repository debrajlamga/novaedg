import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { once } from "node:events";
import test from "node:test";
import type { IncomingHttpHeaders } from "node:http";
import {
  normalizeCacheRequestTarget,
  ProxyCacheStorage,
  type ProxyCacheScope,
} from "./proxy-cache-store.js";

const organizationA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const organizationB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const applicationA = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const applicationB = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";

function scope(
  organizationId = organizationA,
  applicationId = applicationA,
  hostname = "cache.example.test",
): ProxyCacheScope {
  return { organizationId, applicationId, hostname };
}

test("cache request targets normalize dot segments and query parameter order", () => {
  assert.equal(
    normalizeCacheRequestTarget("/assets/./item?b=2&a=1"),
    "/assets/item?a=1&b=2",
  );
  assert.equal(
    normalizeCacheRequestTarget("/assets/a/../item?a=1&b=2"),
    "/assets/item?a=1&b=2",
  );
  assert.throws(
    () => normalizeCacheRequestTarget("/%2e%2e/admin"),
    /Unsafe cache path encoding/,
  );
  assert.throws(
    () => normalizeCacheRequestTarget("/safe%2fprivate"),
    /Unsafe cache path encoding/,
  );
});

async function temporaryStorage(
  options: { readonly maximumBytes?: number; readonly maximumObjectBytes?: number } = {},
): Promise<{
  readonly directory: string;
  readonly storage: ProxyCacheStorage;
  readonly cleanup: () => Promise<void>;
}> {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-cache-store-"));
  const storage = new ProxyCacheStorage({
    directory: join(directory, "cache"),
    ...(options.maximumBytes === undefined
      ? {}
      : { maximumBytes: options.maximumBytes }),
    ...(options.maximumObjectBytes === undefined
      ? {}
      : { maximumObjectBytes: options.maximumObjectBytes }),
  });
  await storage.initialize();
  return {
    directory: join(directory, "cache"),
    storage,
    cleanup: () => rm(directory, { recursive: true, force: true }),
  };
}

async function store(
  storage: ProxyCacheStorage,
  input: {
    readonly scope?: ProxyCacheScope;
    readonly requestTarget: string;
    readonly body: Buffer;
    readonly requestHeaders?: IncomingHttpHeaders;
    readonly varyNames?: readonly string[];
    readonly expiresAt?: number;
  },
): Promise<void> {
  const writer = await storage.createWriter({
    scope: input.scope ?? scope(),
    requestTarget: input.requestTarget,
    requestHeaders: input.requestHeaders ?? {},
    responseHeaders: {
      "content-type": "text/plain",
      "content-length": String(input.body.length),
    },
    varyNames: input.varyNames ?? [],
    expiresAt: input.expiresAt ?? Date.now() + 60_000,
    expectedBytes: input.body.length,
  });
  assert.ok(writer, "cache writer should be admitted");
  const finished = once(writer, "finish");
  writer.end(input.body);
  await finished;
}

async function cachedBody(
  storage: ProxyCacheStorage,
  lookup: Awaited<ReturnType<ProxyCacheStorage["lookup"]>>,
): Promise<string> {
  const opened = await storage.openBody(lookup);
  const chunks: Buffer[] = [];
  for await (const chunk of opened.body) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks).toString();
}

test("cache entries persist on disk and remain isolated by tenant and application", async () => {
  const temporary = await temporaryStorage();
  try {
    await store(temporary.storage, {
      requestTarget: "/item?x=1",
      body: Buffer.from("tenant-a"),
    });
    await store(temporary.storage, {
      scope: scope(organizationB, applicationB),
      requestTarget: "/item?x=1",
      body: Buffer.from("tenant-b"),
    });
    const restartedStorage = new ProxyCacheStorage({
      directory: temporary.directory,
    });
    const tenantA = await restartedStorage.lookup(
      scope(),
      "/item?x=1",
      {},
      3_600,
    );
    const tenantB = await restartedStorage.lookup(
      scope(organizationB, applicationB),
      "/item?x=1",
      {},
      3_600,
    );
    assert.equal(tenantA.kind, "hit");
    assert.equal(tenantB.kind, "hit");
    assert.equal(await cachedBody(restartedStorage, tenantA), "tenant-a");
    assert.equal(await cachedBody(restartedStorage, tenantB), "tenant-b");
    assert.equal(restartedStorage.metrics(scope()).entries, 1);
    assert.equal(restartedStorage.metrics(scope(organizationB, applicationB)).entries, 1);
  } finally {
    await temporary.cleanup();
  }
});

test("cache keys preserve query strings and vary request headers", async () => {
  const temporary = await temporaryStorage();
  try {
    await store(temporary.storage, {
      requestTarget: "/page?item=1",
      requestHeaders: { "accept-language": "en" },
      varyNames: ["accept-language"],
      body: Buffer.from("english"),
    });
    await store(temporary.storage, {
      requestTarget: "/page?item=1",
      requestHeaders: { "accept-language": "fr" },
      varyNames: ["accept-language"],
      body: Buffer.from("francais"),
    });
    const english = await temporary.storage.lookup(
      scope(),
      "/page?item=1",
      { "accept-language": "en" },
      3_600,
    );
    const french = await temporary.storage.lookup(
      scope(),
      "/page?item=1",
      { "accept-language": "fr" },
      3_600,
    );
    assert.equal(await cachedBody(temporary.storage, english), "english");
    assert.equal(await cachedBody(temporary.storage, french), "francais");
    assert.equal(
      (await temporary.storage.lookup(scope(), "/page?item=2", {}, 3_600)).kind,
      "miss",
    );
    assert.equal(
      (await temporary.storage.lookup(
        scope(),
        "/page?item=1",
        { "accept-language": "de" },
        3_600,
      )).kind,
      "miss",
    );
  } finally {
    await temporary.cleanup();
  }
});

test("URL, prefix, hostname, zone, and application purges remove only matching entries", async () => {
  const temporary = await temporaryStorage();
  try {
    await store(temporary.storage, {
      requestTarget: "/a?x=1",
      body: Buffer.from("a"),
    });
    await store(temporary.storage, {
      requestTarget: "/a?x=1",
      requestHeaders: { "accept-language": "fr" },
      varyNames: ["accept-language"],
      body: Buffer.from("a-fr"),
    });
    await store(temporary.storage, {
      requestTarget: "/b",
      body: Buffer.from("b"),
    });
    await store(temporary.storage, {
      requestTarget: "/assets/icons/logo.svg",
      body: Buffer.from("logo"),
    });
    await store(temporary.storage, {
      requestTarget: "/assets-old/keep.svg",
      body: Buffer.from("keep"),
    });
    await store(temporary.storage, {
      scope: scope(organizationA, applicationA, "other.example.test"),
      requestTarget: "/a?x=1",
      body: Buffer.from("other-host"),
    });
    await store(temporary.storage, {
      scope: scope(organizationA, applicationA, "www.example.test"),
      requestTarget: "/zone-entry",
      body: Buffer.from("zone"),
    });

    const bytesBeforeUrlPurge = temporary.storage.metrics(scope()).bytes;
    const urlPurge = await temporary.storage.purge(scope(), {
      scope: "URL",
      hostname: "cache.example.test",
      requestTarget: "/a?x=1",
    });
    assert.equal(urlPurge.entriesRemoved, 2);
    assert.equal(
      urlPurge.bytesRemoved,
      bytesBeforeUrlPurge - temporary.storage.metrics(scope()).bytes,
    );
    assert.equal((await temporary.storage.lookup(scope(), "/a?x=1", {}, 3_600)).kind, "miss");
    assert.equal((await temporary.storage.lookup(scope(), "/b", {}, 3_600)).kind, "hit");
    assert.equal((await temporary.storage.lookup(scope(), "/assets/icons/logo.svg", {}, 3_600)).kind, "hit");
    assert.equal(
      (await temporary.storage.lookup(
        scope(organizationA, applicationA, "other.example.test"),
        "/a?x=1",
        {},
        3_600,
      )).kind,
      "hit",
    );

    const prefixPurge = await temporary.storage.purge(scope(), {
      scope: "PREFIX",
      hostname: "cache.example.test",
      pathPrefix: "/assets",
    });
    assert.equal(prefixPurge.entriesRemoved, 1);
    assert.equal((await temporary.storage.lookup(scope(), "/assets/icons/logo.svg", {}, 3_600)).kind, "miss");
    assert.equal((await temporary.storage.lookup(scope(), "/assets-old/keep.svg", {}, 3_600)).kind, "hit");

    const bytesBeforeHostPurge = temporary.storage.metrics(scope()).bytes;
    const hostPurge = await temporary.storage.purge(scope(), {
      scope: "HOSTNAME",
      hostname: "cache.example.test",
    });
    assert.equal(hostPurge.entriesRemoved, 2);
    assert.equal(
      hostPurge.bytesRemoved,
      bytesBeforeHostPurge - temporary.storage.metrics(scope()).bytes,
    );
    assert.equal((await temporary.storage.lookup(scope(), "/b", {}, 3_600)).kind, "miss");
    assert.equal(temporary.storage.metrics(scope()).entries, 2);

    const zonePurge = await temporary.storage.purge(scope(), {
      scope: "ZONE",
      zone: "example.test",
    });
    assert.equal(zonePurge.entriesRemoved, 2);
    assert.equal((await temporary.storage.lookup(scope(organizationA, applicationA, "www.example.test"), "/zone-entry", {}, 3_600)).kind, "miss");

    const bytesBeforeAppPurge = temporary.storage.metrics(scope()).bytes;
    const appPurge = await temporary.storage.purge(scope(), { scope: "APPLICATION" });
    assert.equal(appPurge.entriesRemoved, 0);
    assert.ok(appPurge.bytesRemoved <= bytesBeforeAppPurge);
  } finally {
    await temporary.cleanup();
  }
});

test("a purge prevents an already-started miss from repopulating stale content", async () => {
  const temporary = await temporaryStorage();
  try {
    const requestTarget = "/during-purge";
    const initialLookup = await temporary.storage.lookup(
      scope(),
      requestTarget,
      {},
      3_600,
    );
    assert.equal(initialLookup.kind, "miss");
    assert.ok(initialLookup.generation);

    await temporary.storage.purge(scope(), {
      scope: "URL",
      hostname: "cache.example.test",
      requestTarget,
    });

    const writer = await temporary.storage.createWriter({
      scope: scope(),
      requestTarget,
      requestHeaders: {},
      responseHeaders: {
        "content-type": "text/plain",
        "content-length": String("stale".length),
      },
      varyNames: [],
      expiresAt: Date.now() + 60_000,
      expectedBytes: "stale".length,
      generation: initialLookup.generation,
    });
    assert.ok(writer);
    const finished = once(writer, "finish");
    writer.end("stale");
    await finished;

    assert.equal(
      (await temporary.storage.lookup(scope(), requestTarget, {}, 3_600)).kind,
      "miss",
    );
    assert.equal(temporary.storage.metrics(scope()).entries, 0);
  } finally {
    await temporary.cleanup();
  }
});

test("expiration and lowered maximum TTL prevent stale hits and cleanup disk entries", async () => {
  const temporary = await temporaryStorage();
  try {
    await store(temporary.storage, {
      requestTarget: "/short",
      body: Buffer.from("body"),
      expiresAt: Date.now() + 50,
    });
    await new Promise((resolve) => setTimeout(resolve, 80));
    const expired = await temporary.storage.lookup(scope(), "/short", {}, 3_600);
    assert.equal(expired.kind, "expired");
    assert.equal(temporary.storage.metrics(scope()).expired, 1);

    await store(temporary.storage, {
      requestTarget: "/max-age",
      body: Buffer.from("body"),
      expiresAt: Date.now() + 60_000,
    });
    assert.equal(
      (await temporary.storage.lookup(scope(), "/max-age", {}, 0)).kind,
      "expired",
    );
    await temporary.storage.cleanupExpired();
    assert.equal(temporary.storage.metrics(scope()).entries, 0);
    assert.equal(temporary.storage.metrics(scope()).bytes, 0);
  } finally {
    await temporary.cleanup();
  }
});

test("bounded expiration cleanup advances its cursor past fresh entries", async () => {
  const temporary = await temporaryStorage();
  try {
    await store(temporary.storage, {
      requestTarget: "/fresh-1",
      body: Buffer.from("fresh"),
      expiresAt: Date.now() + 60_000,
    });
    await store(temporary.storage, {
      requestTarget: "/fresh-2",
      body: Buffer.from("fresh"),
      expiresAt: Date.now() + 60_000,
    });
    await store(temporary.storage, {
      requestTarget: "/expired-1",
      body: Buffer.from("stale"),
      expiresAt: Date.now() - 1,
    });
    await store(temporary.storage, {
      requestTarget: "/expired-2",
      body: Buffer.from("stale"),
      expiresAt: Date.now() - 1,
    });

    await temporary.storage.cleanupExpired(2);
    assert.equal(temporary.storage.metrics(scope()).entries, 4);
    await temporary.storage.cleanupExpired(2);
    assert.equal(temporary.storage.metrics(scope()).entries, 2);
  } finally {
    await temporary.cleanup();
  }
});

test("bounded capacity evicts the least recently used entry", async () => {
  const temporary = await temporaryStorage({
    maximumBytes: 16 * 1024 * 1024,
    maximumObjectBytes: 8 * 1024 * 1024,
  });
  try {
    const body = Buffer.alloc(6 * 1024 * 1024, 97);
    await store(temporary.storage, { requestTarget: "/first", body });
    await store(temporary.storage, { requestTarget: "/second", body });
    await new Promise((resolve) => setTimeout(resolve, 10));
    assert.equal((await temporary.storage.lookup(scope(), "/first", {}, 3_600)).kind, "hit");
    await new Promise((resolve) => setTimeout(resolve, 10));
    await store(temporary.storage, { requestTarget: "/third", body });
    assert.equal((await temporary.storage.lookup(scope(), "/second", {}, 3_600)).kind, "miss");
    assert.equal((await temporary.storage.lookup(scope(), "/first", {}, 3_600)).kind, "hit");
    assert.equal((await temporary.storage.lookup(scope(), "/third", {}, 3_600)).kind, "hit");
    assert.ok(temporary.storage.metrics(scope()).bytes <= 16 * 1024 * 1024);
    assert.ok(temporary.storage.metrics(scope()).evictions >= 1);
  } finally {
    await temporary.cleanup();
  }
});

test("cache initialization rejects a symbolic-link root without following it", async () => {
  const parent = await mkdtemp(join(tmpdir(), "novaedge-cache-symlink-"));
  const target = join(parent, "target");
  const link = join(parent, "link");
  try {
    await mkdir(target, { mode: 0o700 });
    await symlink(target, link);
    const storage = new ProxyCacheStorage({ directory: link });
    await assert.rejects(storage.initialize(), /private directory/);
  } finally {
    await rm(parent, { recursive: true, force: true });
  }
});
