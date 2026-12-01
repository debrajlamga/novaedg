import assert from "node:assert/strict";
import test from "node:test";
import { calculateProxySynchronizationRetryDelay } from "./proxy-synchronization-worker.js";

test("proxy synchronization retries use capped exponential backoff", () => {
  assert.equal(calculateProxySynchronizationRetryDelay(1), 1_000);
  assert.equal(calculateProxySynchronizationRetryDelay(2), 2_000);
  assert.equal(calculateProxySynchronizationRetryDelay(6), 32_000);
  assert.equal(calculateProxySynchronizationRetryDelay(7), 60_000);
  assert.equal(calculateProxySynchronizationRetryDelay(100), 60_000);
  assert.equal(calculateProxySynchronizationRetryDelay(0), 1_000);
});
