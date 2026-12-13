import assert from "node:assert/strict";
import test from "node:test";
import {
  deriveRateLimitKey,
  evaluateRateLimit,
  normalizeRateLimitEventPath,
  type RateLimitPolicyConfig,
  type RateLimitStorage,
} from "./rate-limit-engine.js";

const policy: RateLimitPolicyConfig = {
  id: "c345fe8a-6c47-4ae3-93ea-c0b16397e351",
  organizationId: "f2714747-e48e-45bd-a961-a646e83327cb",
  methods: [],
  scopeTypes: ["SOURCE_IP", "ORGANIZATION"],
  algorithm: "SLIDING_WINDOW",
  action: "BLOCK",
  priority: 10,
  version: 3,
  requestLimit: 10,
  windowMs: 60_000,
};

test("rate-limit keys are stable, opaque and independent of scope order", () => {
  const identity = {
    sourceIp: "192.0.2.1",
    organizationId: policy.organizationId,
    endpoint: "/api/v1/test",
  };
  const first = deriveRateLimitKey(policy, identity, "test-secret");
  const second = deriveRateLimitKey(
    { ...policy, scopeTypes: [...policy.scopeTypes].reverse() },
    identity,
    "test-secret",
  );
  assert.ok(first);
  assert.equal(first.key, second?.key);
  assert.doesNotMatch(first.key, /192\.0\.2\.1|f2714747/);
  assert.notEqual(first.key, deriveRateLimitKey(policy, identity, "other-secret")?.key);
  assert.notEqual(first.key, deriveRateLimitKey(policy, { ...identity, organizationId: "b5a2ac94-e1d6-4e51-8ea4-26547b3cf22d" }, "test-secret")?.key);
});

test("a policy is not evaluated when any configured identity is unavailable", async () => {
  let consumed = false;
  const storage: RateLimitStorage = {
    async consume() {
      consumed = true;
      return { allowed: true, remaining: 9, resetAt: new Date(), retryAfterAt: new Date(), limit: 10 };
    },
  };
  const decision = await evaluateRateLimit(
    { ...policy, scopeTypes: ["API_KEY"] },
    { organizationId: policy.organizationId, endpoint: "/api/v1/test" },
    "test-secret",
    storage,
  );
  assert.equal(decision, null);
  assert.equal(consumed, false);
});

test("rate-limit evaluation delegates one derived identity to shared storage", async () => {
  let observedKey = "";
  const resetAt = new Date(Date.now() + 1_000);
  const storage: RateLimitStorage = {
    async consume(_policy, key) {
      observedKey = key;
      return { allowed: false, remaining: 0, resetAt, retryAfterAt: resetAt, limit: 10 };
    },
  };
  const result = await evaluateRateLimit(
    policy,
    { sourceIp: "192.0.2.2", organizationId: policy.organizationId, endpoint: "/api/v1/test" },
    "test-secret",
    storage,
  );
  assert.equal(result?.allowed, false);
  assert.equal(result?.remaining, 0);
  assert.equal(result?.resetAt, resetAt);
  assert.equal(observedKey.length, 64);
});

test("source IP keys normalize IPv4-mapped and IPv6 textual forms", () => {
  const identity = { organizationId: policy.organizationId, endpoint: "/api/v1/test" };
  const keyFor = (sourceIp: string) => deriveRateLimitKey(policy, { ...identity, sourceIp }, "test-secret")?.key;
  assert.equal(keyFor("::ffff:192.0.2.1"), keyFor("192.0.2.1"));
  assert.equal(keyFor("2001:DB8::1"), keyFor("2001:db8::1"));
  assert.equal(keyFor("2001:0db8:0000:0000:0000:0000:0000:0001"), keyFor("2001:db8::1"));
  assert.notEqual(keyFor("192.0.2.1"), keyFor("192.0.2.2"));
  assert.notEqual(keyFor("2001:db8::1"), keyFor("2001:db8::2"));
});

test("duplicate scopes do not change the derived key", () => {
  const identity = { sourceIp: "192.0.2.1", organizationId: policy.organizationId, endpoint: "/api/v1/test" };
  const single = deriveRateLimitKey(policy, identity, "test-secret")?.key;
  const duplicated = deriveRateLimitKey(
    { ...policy, scopeTypes: ["SOURCE_IP", "SOURCE_IP", "ORGANIZATION", "ORGANIZATION"] },
    identity,
    "test-secret",
  )?.key;
  assert.equal(duplicated, single);
});

test("malformed source IPs fall back without throwing and empty scopes skip evaluation", async () => {
  const identity = { sourceIp: "not-an-ip", organizationId: policy.organizationId, endpoint: "/api/v1/test" };
  assert.equal(typeof deriveRateLimitKey(policy, identity, "test-secret")?.key, "string");
  let consumed = false;
  const storage: RateLimitStorage = {
    async consume() {
      consumed = true;
      return { allowed: true, remaining: 9, resetAt: new Date(), retryAfterAt: new Date(), limit: 10 };
    },
  };
  const decision = await evaluateRateLimit(
    { ...policy, scopeTypes: [] },
    { sourceIp: "192.0.2.1", organizationId: policy.organizationId, endpoint: "/api/v1/test" },
    "test-secret",
    storage,
  );
  assert.equal(decision, null);
  assert.equal(consumed, false);
});

test("rate-limit event paths drop query strings and redact high-entropy path segments", () => {
  assert.equal(
    normalizeRateLimitEventPath("/api/reset/5e884898da28047151d0e56f8dc62927/token?secret=hidden"),
    "/api/reset/:redacted/token",
  );
  assert.equal(normalizeRateLimitEventPath("/auth/reset/alice@example.test"), "/auth/reset/:redacted");
});
