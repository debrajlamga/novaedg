import assert from "node:assert/strict";
import test from "node:test";
import { percentile, sanitizePerformanceTarget } from "./performance-harness.js";

test("performance percentiles use nearest-rank bounded values", () => {
  assert.equal(percentile([3, 1, 2], 50), 2);
  assert.equal(percentile([3, 1, 2], 95), 3);
  assert.equal(percentile([], 99), 0);
});

test("performance targets reject public or non-loopback hosts", () => {
  assert.equal(sanitizePerformanceTarget("http://127.0.0.1:3001"), "http://127.0.0.1:3001");
  assert.equal(sanitizePerformanceTarget("http://localhost:3001"), "http://localhost:3001");
  assert.throws(() => sanitizePerformanceTarget("https://example.com"), /local loopback/i);
});
