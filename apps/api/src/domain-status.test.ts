import assert from "node:assert/strict";
import test from "node:test";
import { deriveDomainStatus } from "./domain-status.js";

test("deriveDomainStatus keeps ownership and DNS activation separate", () => {
  assert.equal(deriveDomainStatus(null, null).status, "PENDING_VERIFICATION");
  assert.equal(deriveDomainStatus("FAILED", null).status, "VERIFICATION_FAILED");
  assert.equal(deriveDomainStatus("VERIFIED", null).status, "DNS_NOT_CONFIGURED");
  assert.equal(deriveDomainStatus("VERIFIED", "PENDING").status, "DNS_PENDING_ACTIVATION");
  assert.equal(deriveDomainStatus("VERIFIED", "ACTIVE").status, "DNS_ACTIVE");
  assert.equal(deriveDomainStatus("VERIFIED", "PAUSED").status, "PAUSED");
  assert.equal(deriveDomainStatus("VERIFIED", "ERROR").status, "DNS_ERROR");
});

test("expired verification remains pending and removal is terminal", () => {
  assert.equal(deriveDomainStatus("EXPIRED", null).status, "PENDING_VERIFICATION");
  assert.equal(deriveDomainStatus("VERIFIED", "ACTIVE", true).status, "REMOVED");
});
