import assert from "node:assert/strict";
import test from "node:test";
import {
  BotManagementEngine,
  ForwardConfirmedCrawlerVerifier,
  type BotManagementPolicyRuntime,
  type BotManagementStorage,
  type BotRequestObservation,
  type CrawlerDnsResolver,
  type CrawlerVerification,
} from "./bot-management.js";
import type { BotBehaviorSample, BotDecision } from "./bot-management.js";

const sample: BotBehaviorSample = {
  requestCount: 1,
  rapidRequests: 0,
  getRequests: 1,
  headRequests: 0,
  postRequests: 0,
  otherMethodRequests: 0,
  navigationRequests: 1,
  apiRequests: 0,
  assetRequests: 0,
  cookieRequests: 1,
  refererRequests: 1,
  clientErrorResponses: 0,
  serverErrorResponses: 0,
  repeatedEndpointRequests: 0,
};

class MemoryBotStorage implements BotManagementStorage {
  readonly events: BotDecision[] = [];
  readonly mitigations = new Map<string, {
    readonly classification: BotDecision["classification"];
    readonly action: BotDecision["action"];
    readonly expiresAt: Date;
    readonly version: number;
  }>();
  responseCodes: number[] = [];
  behavior: BotBehaviorSample | null = sample;

  async observe(): Promise<BotBehaviorSample | null> {
    return this.behavior;
  }

  async recordResponse(
    _policyId: string,
    _sourceKey: string,
    _bucketAt: Date,
    statusCode: number,
  ): Promise<void> {
    this.responseCodes.push(statusCode);
  }

  async findMitigation(
    policy: BotManagementPolicyRuntime,
    hostname: string,
    sourceKey: string,
    now: Date,
  ) {
    const stored = this.mitigations.get(`${policy.id}:${hostname}:${sourceKey}`);
    return stored && stored.version === policy.version && stored.expiresAt > now
      ? { classification: stored.classification, action: stored.action }
      : null;
  }

  async createMitigation(
    policy: BotManagementPolicyRuntime,
    hostname: string,
    sourceKey: string,
    classification: BotDecision["classification"],
    action: BotDecision["action"],
    expiresAt: Date,
  ): Promise<void> {
    this.mitigations.set(`${policy.id}:${hostname}:${sourceKey}`, {
      classification,
      action,
      expiresAt,
      version: policy.version,
    });
  }

  async recordEvent(
    _policy: BotManagementPolicyRuntime,
    _observation: BotRequestObservation,
    decision: BotDecision,
  ): Promise<void> {
    this.events.push(decision);
  }

  async maybeCleanup(): Promise<void> {}
}

function createPolicy(
  overrides: Partial<BotManagementPolicyRuntime> = {},
): BotManagementPolicyRuntime {
  return {
    id: "00000000-0000-4000-8000-000000000001",
    organizationId: "00000000-0000-4000-8000-000000000002",
    proxyApplicationId: "00000000-0000-4000-8000-000000000003",
    hostname: null,
    enabled: true,
    defaultAction: "LOG",
    rules: [],
    frequencyLimit: 120,
    burstIntervalMs: 100,
    mitigationSeconds: 30,
    version: 1,
    ...overrides,
  };
}

function createObservation(overrides: Partial<BotRequestObservation> = {}): BotRequestObservation {
  return {
    sourceIp: "203.0.113.8",
    hostname: "bot.example.test",
    method: "GET",
    normalizedPath: "/",
    userAgent: "Mozilla/5.0",
    accept: "text/html",
    acceptLanguage: "en",
    secFetchDest: "document",
    secFetchMode: "navigate",
    secFetchSite: "same-origin",
    secChUa: "",
    hasCookie: true,
    hasReferer: true,
    correlationId: "test-request",
    now: new Date("2026-01-01T00:00:00.000Z"),
    ...overrides,
  };
}

function resolver(overrides: Partial<CrawlerDnsResolver> = {}): CrawlerDnsResolver {
  return {
    reverse: async () => ["crawl.googlebot.com."],
    forward: async () => ["203.0.113.8"],
    ...overrides,
  };
}

test("forward-confirmed reverse DNS verifies only an approved crawler hostname and matching address", async () => {
  const verified = new ForwardConfirmedCrawlerVerifier(resolver());
  assert.deepEqual(await verified.verify("203.0.113.8", "googlebot", 100_000), {
    verified: true,
    reason: "VERIFIED",
  });

  const spoofed = new ForwardConfirmedCrawlerVerifier(resolver({
    reverse: async () => ["attacker.example."],
  }));
  assert.deepEqual(await spoofed.verify("203.0.113.8", "googlebot", 100_000), {
    verified: false,
    reason: "UNAPPROVED_PTR",
  });

  const rebound = new ForwardConfirmedCrawlerVerifier(resolver({
    forward: async () => ["203.0.113.9"],
  }));
  assert.deepEqual(await rebound.verify("203.0.113.8", "googlebot", 100_000), {
    verified: false,
    reason: "FORWARD_MISMATCH",
  });
});

test("crawler DNS errors fail closed and positive results use a bounded cache", async () => {
  let lookups = 0;
  const verifier = new ForwardConfirmedCrawlerVerifier({
    reverse: async () => {
      lookups += 1;
      return ["crawl.googlebot.com"];
    },
    forward: async () => ["203.0.113.8"],
  });
  const first = await verifier.verify("203.0.113.8", "googlebot", 200_000);
  const cached = await verifier.verify("203.0.113.8", "googlebot", 200_001);
  assert.equal(first.verified, true);
  assert.equal(cached.verified, true);
  assert.equal(lookups, 1);

  const failed = new ForwardConfirmedCrawlerVerifier({
    reverse: async () => { throw new Error("resolver unavailable"); },
    forward: async () => [],
  });
  assert.deepEqual(await failed.verify("203.0.113.8", "googlebot", 200_000), {
    verified: false,
    reason: "DNS_ERROR",
  });

  let reverseCalls = 0;
  const negative = new ForwardConfirmedCrawlerVerifier({
    reverse: async () => {
      reverseCalls += 1;
      return reverseCalls === 1 ? ["attacker.example"] : ["crawl.googlebot.com"];
    },
    forward: async () => ["203.0.113.8"],
  });
  assert.equal((await negative.verify("203.0.113.8", "googlebot", 300_000)).verified, false);
  assert.equal((await negative.verify("203.0.113.8", "googlebot", 310_000)).verified, false);
  assert.equal((await negative.verify("203.0.113.8", "googlebot", 315_001)).verified, true);
  assert.equal(reverseCalls, 2);

  const capped = new ForwardConfirmedCrawlerVerifier(resolver());
  const verifications: CrawlerVerification[] = [];
  for (let index = 0; index < 31; index += 1) {
    verifications.push(
      await capped.verify(`203.0.113.${index + 1}`, "googlebot", 400_000),
    );
  }
  assert.equal(verifications.filter((result) => result.reason === "VERIFICATION_CAPACITY").length, 1);
});

test("a crawler User-Agent claim alone cannot produce VERIFIED_BOT or bypass policy", async () => {
  const storage = new MemoryBotStorage();
  const engine = new BotManagementEngine(
    storage,
    "x".repeat(32),
    new ForwardConfirmedCrawlerVerifier(resolver({
      reverse: async () => ["not-google.example"],
    })),
  );
  const policy = createPolicy({
    rules: [{
      id: "verified-only",
      priority: 1,
      classification: "VERIFIED_BOT",
      crawler: "googlebot",
      action: "ALLOW",
    }],
  });
  const decision = await engine.inspect(policy, createObservation({
    userAgent: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
  }));
  assert.equal(decision.classification, "UNKNOWN");
  assert.equal(decision.action, "LOG");
  assert.ok(decision.reasons.includes("CRAWLER_UNAPPROVED_PTR"));
});

test("a scripted User-Agent without corroborating behavior is not classified as a bot", async () => {
  const engine = new BotManagementEngine(new MemoryBotStorage(), "y".repeat(32));
  const decision = await engine.inspect(createPolicy(), createObservation({
    userAgent: "curl/8.1.0",
    secFetchDest: "",
    secFetchMode: "",
    secFetchSite: "",
    hasCookie: false,
    hasReferer: false,
  }));
  assert.equal(decision.classification, "UNKNOWN");
  assert.ok(decision.reasons.includes("SCRIPTED_CLIENT"));
});

test("classification combines browser consistency and behavior without persisting cookie values", async () => {
  const storage = new MemoryBotStorage();
  const engine = new BotManagementEngine(storage, "z".repeat(32));
  const humanLike = await engine.inspect(createPolicy(), createObservation({
    userAgent: "Mozilla/5.0 Chrome/120.0.0.0",
  }));
  assert.equal(humanLike.classification, "HUMAN_LIKE");
  assert.ok(humanLike.reasons.includes("BROWSER_HEADERS_CONSISTENT"));

  storage.behavior = {
    ...sample,
    requestCount: 120,
    navigationRequests: 0,
    apiRequests: 120,
    repeatedEndpointRequests: 30,
    cookieRequests: 0,
    refererRequests: 0,
  };
  const likelyBot = await engine.inspect(createPolicy(), createObservation({
    userAgent: "Mozilla/5.0 compatible-client",
    accept: "application/json",
    secFetchDest: "",
    secFetchMode: "",
    secFetchSite: "",
    hasCookie: false,
    hasReferer: false,
  }));
  assert.equal(likelyBot.classification, "LIKELY_BOT");
  assert.ok(likelyBot.reasons.includes("API_WITHOUT_NAVIGATION"));
  assert.ok(likelyBot.reasons.includes("REPEATED_ENDPOINT_PATTERN"));
});

test("burst timing and abnormal method distribution need corroborating volume", async () => {
  const storage = new MemoryBotStorage();
  storage.behavior = {
    ...sample,
    requestCount: 120,
    rapidRequests: 60,
    navigationRequests: 0,
    apiRequests: 120,
    otherMethodRequests: 36,
    repeatedEndpointRequests: 30,
    cookieRequests: 0,
    refererRequests: 0,
  };
  const engine = new BotManagementEngine(storage, "w".repeat(32));
  const anomalous = await engine.inspect(createPolicy(), createObservation({
    userAgent: "Mozilla/5.0 ordinary-client",
    accept: "application/json",
    secFetchDest: "",
    secFetchMode: "",
    secFetchSite: "",
    hasCookie: false,
    hasReferer: false,
  }));
  assert.equal(anomalous.classification, "LIKELY_BOT");
  assert.ok(anomalous.reasons.includes("RAPID_REQUEST_BURST"));
  assert.ok(anomalous.reasons.includes("UNUSUAL_METHOD_DISTRIBUTION"));

  storage.behavior = {
    ...sample,
    requestCount: 35,
    rapidRequests: 4,
    navigationRequests: 20,
    apiRequests: 10,
    otherMethodRequests: 5,
    assetRequests: 5,
  };
  const ordinary = await engine.inspect(createPolicy(), createObservation({
    userAgent: "Mozilla/5.0 Chrome/120.0.0.0",
  }));
  assert.equal(ordinary.classification, "HUMAN_LIKE");
  assert.ok(!ordinary.reasons.includes("RAPID_REQUEST_BURST"));
  assert.ok(!ordinary.reasons.includes("UNUSUAL_METHOD_DISTRIBUTION"));
});

test("policy rules use ascending priority and temporary BLOCK mitigations expire", async () => {
  const storage = new MemoryBotStorage();
  storage.behavior = {
    ...sample,
    requestCount: 120,
    navigationRequests: 0,
    apiRequests: 120,
    repeatedEndpointRequests: 30,
    cookieRequests: 0,
    refererRequests: 0,
  };
  const engine = new BotManagementEngine(
    storage,
    "a".repeat(32),
    new ForwardConfirmedCrawlerVerifier(resolver({
      reverse: async () => ["attacker.example"],
    })),
  );
  const policy = createPolicy({
    rules: [
      { id: "later-log", priority: 50, classification: "LIKELY_BOT", action: "LOG" },
      { id: "first-block", priority: 10, classification: "LIKELY_BOT", action: "BLOCK" },
    ],
  });
  const first = await engine.inspect(policy, createObservation({
    userAgent: "Mozilla/5.0 ordinary-client",
    accept: "application/json",
    secFetchDest: "",
    secFetchMode: "",
    secFetchSite: "",
    hasCookie: false,
    hasReferer: false,
  }));
  assert.equal(first.action, "BLOCK");
  assert.equal(first.ruleId, "first-block");

  const repeated = await engine.inspect(policy, createObservation({
    secFetchDest: "",
    secFetchMode: "",
    secFetchSite: "",
    now: new Date("2026-01-01T00:00:10.000Z"),
  }));
  assert.equal(repeated.action, "BLOCK");
  assert.ok(repeated.reasons.includes("ACTIVE_TEMPORARY_MITIGATION"));

  const afterExpiry = await engine.inspect(policy, createObservation({
    secFetchDest: "",
    secFetchMode: "",
    secFetchSite: "",
    now: new Date("2026-01-01T00:00:31.000Z"),
  }));
  assert.equal(afterExpiry.action, "BLOCK");
  assert.ok(!afterExpiry.reasons.includes("ACTIVE_TEMPORARY_MITIGATION"));
});

test("malformed source IPs do not crash inspection and mapped forms share one identity", async () => {
  const storage = new MemoryBotStorage();
  const engine = new BotManagementEngine(storage, "c".repeat(32));
  const policy = createPolicy();
  const malformed = await engine.inspect(policy, createObservation({ sourceIp: "not-an-ip" }));
  assert.equal(typeof malformed.sourceKey, "string");
  assert.equal(malformed.sourceKey.length, 64);
  const mapped = await engine.inspect(policy, createObservation({ sourceIp: "::ffff:203.0.113.8" }));
  const plain = await engine.inspect(policy, createObservation({ sourceIp: "203.0.113.8" }));
  assert.equal(mapped.sourceKey, plain.sourceKey);
  const upperV6 = await engine.inspect(policy, createObservation({ sourceIp: "2001:DB8::1" }));
  const lowerV6 = await engine.inspect(policy, createObservation({ sourceIp: "2001:db8::1" }));
  assert.equal(upperV6.sourceKey, lowerV6.sourceKey);
});

test("spoofed crawler claims with mismatched headers never verify", async () => {
  const storage = new MemoryBotStorage();
  const engine = new BotManagementEngine(
    storage,
    "d".repeat(32),
    new ForwardConfirmedCrawlerVerifier(resolver({
      reverse: async () => ["crawl.googlebot.com."],
      forward: async () => ["198.51.100.99"],
    })),
  );
  const decision = await engine.inspect(createPolicy({
    rules: [{
      id: "verified-allow",
      priority: 1,
      classification: "VERIFIED_BOT",
      crawler: "googlebot",
      action: "ALLOW",
    }],
  }), createObservation({
    userAgent: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    secFetchDest: "",
    secFetchMode: "",
    secFetchSite: "",
  }));
  assert.notEqual(decision.classification, "VERIFIED_BOT");
  assert.ok(decision.reasons.includes("CRAWLER_FORWARD_MISMATCH"));
});

test("RATE_LIMIT decisions link to a real existing M11 policy", async () => {
  const storage = new MemoryBotStorage();
  storage.behavior = {
    ...sample,
    requestCount: 120,
    navigationRequests: 0,
    apiRequests: 120,
    repeatedEndpointRequests: 30,
    cookieRequests: 0,
    refererRequests: 0,
  };
  const engine = new BotManagementEngine(storage, "b".repeat(32));
  const decision = await engine.inspect(createPolicy({
    rules: [{
      id: "rate-likely",
      priority: 1,
      classification: "LIKELY_BOT",
      action: "RATE_LIMIT",
      rateLimitPolicyId: "00000000-0000-4000-8000-000000000004",
    }],
  }), createObservation({
    userAgent: "Mozilla/5.0 ordinary-client",
    accept: "application/json",
    secFetchDest: "",
    secFetchMode: "",
    secFetchSite: "",
    hasCookie: false,
    hasReferer: false,
  }));
  assert.equal(decision.action, "RATE_LIMIT");
  assert.equal(decision.rateLimitPolicyId, "00000000-0000-4000-8000-000000000004");
  assert.equal(storage.events.at(-1)?.action, "RATE_LIMIT");
});
