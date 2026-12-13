import assert from "node:assert/strict";
import test from "node:test";
import {
  computeDdosThreshold,
  methodDistributionDeviationPercent,
  normalizeDdosSourceIp,
} from "./ddos-protection.js";

test("adaptive DDoS threshold preserves configured minimum when no baseline exists", () => {
  const threshold = computeDdosThreshold({
    sensitivity: "STANDARD",
    requestThreshold: 100,
    baselineMultiplier: 3,
    emergencyMode: false,
  }, 0);
  assert.equal(threshold, 100);
});

test("adaptive DDoS threshold rises with baseline to reduce burst false positives", () => {
  const threshold = computeDdosThreshold({
    sensitivity: "STANDARD",
    requestThreshold: 100,
    baselineMultiplier: 3,
    emergencyMode: false,
  }, 200);
  assert.equal(threshold, 600);
});

test("sensitivity changes threshold and emergency mode applies a lower floor", () => {
  const baseline = {
    requestThreshold: 100,
    baselineMultiplier: 3,
    emergencyMode: false,
  } as const;
  const high = computeDdosThreshold({ ...baseline, sensitivity: "HIGH" }, 100);
  const low = computeDdosThreshold({ ...baseline, sensitivity: "LOW" }, 100);
  const emergency = computeDdosThreshold({
    ...baseline,
    sensitivity: "HIGH",
    emergencyMode: true,
  }, 0);
  assert.equal(high, 225);
  assert.equal(low, 450);
  assert.equal(emergency, 50);
});

test("DDoS source IPs normalize mapped and IPv6 textual forms to one identity", () => {
  assert.equal(normalizeDdosSourceIp("::ffff:192.0.2.1"), "192.0.2.1");
  assert.equal(normalizeDdosSourceIp("192.0.2.1"), "192.0.2.1");
  assert.equal(normalizeDdosSourceIp("2001:DB8::1"), "2001:db8::1");
  assert.equal(normalizeDdosSourceIp("2001:0db8:0000:0000:0000:0000:0000:0001"), "2001:db8::1");
  assert.equal(normalizeDdosSourceIp("::ffff:c000:209"), "192.0.2.9");
  assert.notEqual(normalizeDdosSourceIp("192.0.2.1"), normalizeDdosSourceIp("192.0.2.2"));
  // Malformed values fall back deterministically instead of throwing.
  assert.equal(normalizeDdosSourceIp("  NOT-AN-IP "), "not-an-ip");
});

test("method anomaly detection requires adequate samples and detects a material distribution shift", () => {
  const baseline = {
    GET: 100,
    HEAD: 0,
    POST: 0,
    PUT: 0,
    PATCH: 0,
    DELETE: 0,
    OPTIONS: 0,
    OTHER: 0,
  };
  const attack = {
    GET: 0,
    HEAD: 0,
    POST: 100,
    PUT: 0,
    PATCH: 0,
    DELETE: 0,
    OPTIONS: 0,
    OTHER: 0,
  };
  assert.equal(methodDistributionDeviationPercent(attack, baseline, 50), 100);
  assert.equal(methodDistributionDeviationPercent(baseline, baseline, 10), 0);
  assert.equal(methodDistributionDeviationPercent({
    ...attack,
    POST: 9,
  }, baseline, 10), undefined);
});
