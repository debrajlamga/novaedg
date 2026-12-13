import assert from "node:assert/strict";
import test from "node:test";
import {
  meterEventKey,
  meterSpecsForPeriod,
  type MeterPeriodTotals,
} from "./billing-meter-sync.js";

function totals(overrides: Partial<MeterPeriodTotals> = {}): MeterPeriodTotals {
  const periodStart = new Date("2026-12-18T10:00:00.000Z");
  return {
    periodStart,
    periodEnd: new Date("2026-12-18T11:00:00.000Z"),
    cdnBandwidthBytes: 0n,
    proxyRequests: 0n,
    dnsQueries: 0n,
    apiRequests: 0n,
    storageUploadBytes: 0n,
    storageDownloadBytes: 0n,
    ...overrides,
  };
}

test("meterEventKey is stable per granularity, period and suffix", () => {
  const period = new Date("2026-12-18T10:00:00.000Z");
  assert.equal(
    meterEventKey("HOUR", period, "bandwidth"),
    "meter:hour:2026-12-18T10:00:00.000Z:bandwidth",
  );
  assert.equal(
    meterEventKey("DAY", period, "dns-queries"),
    "meter:day:2026-12-18T10:00:00.000Z:dns-queries",
  );
  // Deterministic: same inputs always produce the same key.
  assert.equal(
    meterEventKey("HOUR", period, "bandwidth"),
    meterEventKey("HOUR", new Date(period.getTime()), "bandwidth"),
  );
});

test("meterSpecsForPeriod emits only positive measured quantities", () => {
  const specs = meterSpecsForPeriod(
    totals({
      cdnBandwidthBytes: 1500n,
      proxyRequests: 22n,
      dnsQueries: 3n,
      apiRequests: 0n,
      storageUploadBytes: 456n,
      storageDownloadBytes: 0n,
    }),
    "HOUR",
  );
  const byMeter = new Map(specs.map((spec) => [spec.meter, spec]));
  assert.equal(byMeter.get("CDN_BANDWIDTH")?.quantity, "1500");
  assert.equal(byMeter.get("CDN_BANDWIDTH")?.unit, "bytes");
  assert.equal(byMeter.get("PROXY_TRAFFIC")?.quantity, "22");
  assert.equal(byMeter.get("PROXY_TRAFFIC")?.unit, "requests");
  assert.equal(byMeter.get("DNS_QUERIES")?.quantity, "3");
  assert.equal(byMeter.get("DNS_QUERIES")?.unit, "queries");
  assert.equal(byMeter.get("STORAGE_UPLOAD")?.quantity, "456");
  assert.equal(byMeter.has("API_USAGE"), false, "zero quantities must not emit events");
  assert.equal(byMeter.has("STORAGE_DOWNLOAD"), false);
  assert.equal(specs.length, 4);
});

test("meterSpecsForPeriod with all-zero totals emits nothing", () => {
  assert.deepEqual(meterSpecsForPeriod(totals(), "HOUR"), []);
});

test("meter event keys fit the BillingUsageEvent column bound", () => {
  const specs = meterSpecsForPeriod(
    totals({ cdnBandwidthBytes: 1n, proxyRequests: 1n, dnsQueries: 1n, apiRequests: 1n, storageUploadBytes: 1n, storageDownloadBytes: 1n }),
    "DAY",
  );
  for (const spec of specs) {
    assert.ok(spec.eventKey.length <= 128, `eventKey too long: ${spec.eventKey}`);
    assert.ok(spec.eventKey.length >= 8);
  }
});
