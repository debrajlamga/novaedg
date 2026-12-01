import assert from "node:assert/strict";
import test from "node:test";
import { calculateOriginHealthRetryDelay } from "./proxy-origin-health-worker.js";

test("origin monitoring retries use bounded exponential backoff", () => {
  assert.equal(calculateOriginHealthRetryDelay(0), 10_000);
  assert.equal(calculateOriginHealthRetryDelay(1), 10_000);
  assert.equal(calculateOriginHealthRetryDelay(2), 20_000);
  assert.equal(calculateOriginHealthRetryDelay(3), 40_000);
  assert.equal(calculateOriginHealthRetryDelay(20), 60_000);
});
