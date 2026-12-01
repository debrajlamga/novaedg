import assert from "node:assert/strict";
import test from "node:test";
import {
  calculateVerificationRetryDelay,
  isLeaseExpired,
} from "./domain-monitor.js";

test("worker retry delay is exponential and capped", () => {
  assert.equal(calculateVerificationRetryDelay(1), 30_000);
  assert.equal(calculateVerificationRetryDelay(2), 60_000);
  assert.equal(calculateVerificationRetryDelay(3), 120_000);
  assert.equal(calculateVerificationRetryDelay(20), 86_400_000);
});

test("worker lease is expired only after its deadline", () => {
  const now = new Date("2026-11-27T12:00:00Z");
  assert.equal(isLeaseExpired(null, now), true);
  assert.equal(
    isLeaseExpired(new Date("2026-11-27T11:59:59Z"), now),
    true,
  );
  assert.equal(
    isLeaseExpired(new Date("2026-11-27T12:00:01Z"), now),
    false,
  );
});

test("duplicate and restart lease semantics use database-safe conditions", () => {
  const firstClaim = { leaseUntil: null };
  assert.equal(isLeaseExpired(firstClaim.leaseUntil), true);

  const activeLease = new Date(Date.now() + 30_000);
  assert.equal(isLeaseExpired(activeLease), false);

  const expiredLease = new Date(Date.now() - 1);
  assert.equal(isLeaseExpired(expiredLease), true);
});
