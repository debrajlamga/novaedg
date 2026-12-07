import assert from "node:assert/strict";
import test from "node:test";
import { canEditApiSecurity } from "./api-security-dashboard.js";

test("API Security dashboard write access matches organization role values", () => {
  assert.equal(canEditApiSecurity("owner"), true);
  assert.equal(canEditApiSecurity("ADMIN"), true);
  assert.equal(canEditApiSecurity("Developer"), true);
  assert.equal(canEditApiSecurity("viewer"), false);
  assert.equal(canEditApiSecurity(undefined), false);
});
