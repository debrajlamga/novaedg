import assert from "node:assert/strict";
import test from "node:test";
import { lookupDns, type DnsDiagnosticType } from "./dns-lookup.js";

function fakeResolver(options?: {
  readonly result?: unknown;
  readonly errorCode?: string;
  readonly neverResolve?: boolean;
  readonly onCancel?: () => void;
  readonly onServers?: (servers: readonly string[]) => void;
}) {
  const query = (): Promise<unknown> => {
    if (options?.neverResolve) return new Promise(() => {});
    if (options?.errorCode) {
      return Promise.reject(Object.assign(new Error("DNS error"), { code: options.errorCode }));
    }
    return Promise.resolve(options?.result ?? []);
  };
  return {
    setServers: (servers: readonly string[]) => options?.onServers?.(servers),
    resolve4: query,
    resolve6: query,
    resolveCname: query,
    resolveMx: query,
    resolveTxt: query,
    resolveNs: query,
    resolveSoa: query,
    resolveCaa: query,
    cancel: () => options?.onCancel?.(),
  };
}

test("queries a configured recursive resolver and reports the actual resolver used", async () => {
  let configured: readonly string[] = [];
  const result = await lookupDns(
    "example.test",
    "A",
    ["9.9.9.9"],
    100,
    () =>
      fakeResolver({
        result: ["192.0.2.1"],
        onServers: (servers) => {
          configured = servers;
        },
      }),
  );
  assert.deepEqual(configured, ["9.9.9.9"]);
  assert.deepEqual(result.records, ["192.0.2.1"]);
  assert.equal(result.resolverUsed, "9.9.9.9");
  assert.equal(result.responseStatus, "NOERROR");
  assert.equal(result.type, "A");
});

test("reports NXDOMAIN and no-data responses without treating them as server failures", async () => {
  for (const [errorCode, responseStatus] of [
    ["ENOTFOUND", "NXDOMAIN"],
    ["ENODATA", "NOERROR"],
  ] as const) {
    const result = await lookupDns(
      "missing.example.test",
      "AAAA",
      ["1.1.1.1"],
      100,
      () => fakeResolver({ errorCode }),
    );
    assert.equal(result.responseStatus, responseStatus);
    assert.deepEqual(result.records, []);
  }
});

test("bounds queries with a timeout, cancels the resolver and falls back safely", async () => {
  let cancelCount = 0;
  let resolverIndex = 0;
  const result = await lookupDns(
    "example.test",
    "TXT",
    ["192.0.2.53", "9.9.9.9"],
    10,
    () => {
      resolverIndex += 1;
      return resolverIndex === 1
        ? fakeResolver({ neverResolve: true, onCancel: () => (cancelCount += 1) })
        : fakeResolver({ result: [["verified"]] });
    },
  );
  assert.equal(cancelCount, 1);
  assert.equal(result.responseStatus, "NOERROR");
  assert.equal(result.resolverUsed, "9.9.9.9");
  assert.deepEqual(result.records, [["verified"]]);
});

test("returns a timeout status when all configured resolvers time out", async () => {
  const result = await lookupDns(
    "example.test",
    "SOA",
    ["192.0.2.53"],
    10,
    () => fakeResolver({ neverResolve: true }),
  );
  assert.equal(result.responseStatus, "TIMEOUT");
  assert.equal(result.resolverUsed, "192.0.2.53");
});

test("supports every requested DNS diagnostic query type", async () => {
  const types: readonly DnsDiagnosticType[] = [
    "A",
    "AAAA",
    "CNAME",
    "MX",
    "TXT",
    "NS",
    "SOA",
    "CAA",
  ];
  for (const type of types) {
    const result = await lookupDns(
      "example.test",
      type,
      ["9.9.9.9"],
      100,
      () => fakeResolver({ result: [] }),
    );
    assert.equal(result.type, type);
  }
});
