import assert from "node:assert/strict";
import test from "node:test";
import {
  createOriginSelectionState,
  proxyOriginRoutingKey,
  selectEligibleOriginCount,
  selectOriginCandidates,
  type RuntimeOriginHealth,
} from "./proxy-routing.js";
import {
  parseProxyConfiguration,
  type ProxyOriginRouteConfiguration,
} from "./proxy-config.js";

const healthTimestamp = new Date("2026-12-01T00:00:00.000Z").toISOString();
const origins: readonly ProxyOriginRouteConfiguration[] = [
  {
    originId: "00000000-0000-4000-8000-000000000001",
    originProtocol: "http",
    originHostname: "one.example.test",
    originPort: 80,
    enabled: true,
    priority: 10,
    weight: 3,
    tlsVerification: true,
    connectTimeoutMs: 1_000,
    responseTimeoutMs: 2_000,
    requestTimeoutMs: 3_000,
    originBasePath: "",
  },
  {
    originId: "00000000-0000-4000-8000-000000000002",
    originProtocol: "http",
    originHostname: "two.example.test",
    originPort: 80,
    enabled: true,
    priority: 20,
    weight: 1,
    tlsVerification: true,
    connectTimeoutMs: 1_000,
    responseTimeoutMs: 2_000,
    requestTimeoutMs: 3_000,
    originBasePath: "",
  },
];

function route(
  policy: "ROUND_ROBIN" | "WEIGHTED_ROUND_ROBIN" | "PRIORITY",
  settings: Partial<{
    healthAwareRouting: boolean;
    allowDegradedOrigins: boolean;
    allowUnknownOrigins: boolean;
    staleHealthPolicy: "EXCLUDE" | "ALLOW";
    origins: readonly ProxyOriginRouteConfiguration[];
  }> = {},
) {
  return parseProxyConfiguration({
    mode: "production",
    routes: [{
      hostname: "app.example.test",
      enabled: true,
      routing: {
        loadBalancingPolicy: policy,
        healthAwareRouting: settings.healthAwareRouting ?? false,
        allowDegradedOrigins: settings.allowDegradedOrigins ?? false,
        allowUnknownOrigins: settings.allowUnknownOrigins ?? false,
        staleHealthPolicy: settings.staleHealthPolicy ?? "EXCLUDE",
        healthMaxStalenessMs: 60_000,
        failoverEnabled: true,
        maxFailoverAttempts: 3,
        failoverTimeoutMs: 5_000,
      },
      origins: settings.origins ?? origins,
    }],
  }).routes[0]!;
}

function health(
  origin: ProxyOriginRouteConfiguration,
  healthStatus: RuntimeOriginHealth["healthStatus"] = "HEALTHY",
  overrides: Partial<RuntimeOriginHealth> = {},
): RuntimeOriginHealth {
  return {
    originKey: proxyOriginRoutingKey(origin),
    enabled: true,
    removed: false,
    monitoringEnabled: true,
    healthStatus,
    lastCheckAt: healthTimestamp,
    ...overrides,
  };
}

function healthMap(
  values: readonly RuntimeOriginHealth[],
): ReadonlyMap<string, RuntimeOriginHealth> {
  return new Map(values.map((value) => [value.originKey, value]));
}

test("round robin rotates deterministically across eligible origins", () => {
  const config = route("ROUND_ROBIN");
  const state = createOriginSelectionState();
  const selected = Array.from({ length: 4 }, () =>
    selectOriginCandidates(config, new Map(), state).map(proxyOriginRoutingKey)[0],
  );
  assert.deepEqual(selected, [
    proxyOriginRoutingKey(origins[0]!),
    proxyOriginRoutingKey(origins[1]!),
    proxyOriginRoutingKey(origins[0]!),
    proxyOriginRoutingKey(origins[1]!),
  ]);
});

test("weighted round robin distributes traffic according to configured weights", () => {
  const config = route("WEIGHTED_ROUND_ROBIN");
  const state = createOriginSelectionState();
  const selected = Array.from({ length: 8 }, () =>
    selectOriginCandidates(config, new Map(), state).map(proxyOriginRoutingKey)[0],
  );
  assert.equal(selected.filter((key) => key === proxyOriginRoutingKey(origins[0]!)).length, 6);
  assert.equal(selected.filter((key) => key === proxyOriginRoutingKey(origins[1]!)).length, 2);
});

test("priority policy orders preferred origins first and lower priorities for failover", () => {
  const config = route("PRIORITY");
  const state = createOriginSelectionState();
  const selected = selectOriginCandidates(config, new Map(), state);
  assert.equal(selected[0]?.priority, 10);
  assert.equal(selected[1]?.priority, 20);
});

test("health-aware routing excludes disabled, unhealthy, unknown and stale origins by default", () => {
  const config = route("ROUND_ROBIN", { healthAwareRouting: true });
  const healthValues = [
    health(origins[0]!, "HEALTHY"),
    health(origins[1]!, "UNHEALTHY"),
  ];
  assert.equal(selectEligibleOriginCount(config, healthMap(healthValues), Date.parse(healthTimestamp)), 1);
  assert.equal(
    selectEligibleOriginCount(
      config,
      healthMap([health(origins[0]!, "HEALTHY", { monitoringEnabled: false })]),
      Date.parse(healthTimestamp),
    ),
    0,
  );
  assert.equal(
    selectEligibleOriginCount(
      config,
      healthMap([health(origins[0]!, "HEALTHY", { enabled: false })]),
      Date.parse(healthTimestamp),
    ),
    0,
  );
  assert.equal(
    selectEligibleOriginCount(
      config,
      healthMap([health(origins[0]!, "HEALTHY")]),
      Date.parse(healthTimestamp) + 60_001,
    ),
    0,
  );
});

test("degraded and unknown eligibility is explicit and never overrides disabled monitoring", () => {
  const config = route("ROUND_ROBIN", {
    healthAwareRouting: true,
    allowDegradedOrigins: true,
    allowUnknownOrigins: true,
  });
  assert.equal(
    selectEligibleOriginCount(
      config,
      healthMap([health(origins[0]!, "DEGRADED")]),
      Date.parse(healthTimestamp),
    ),
    1,
  );
  assert.equal(
    selectEligibleOriginCount(
      config,
      healthMap([health(origins[0]!, "UNKNOWN", { lastCheckAt: null })]),
      Date.parse(healthTimestamp),
    ),
    1,
  );
  assert.equal(
    selectEligibleOriginCount(
      config,
      healthMap([health(origins[0]!, "UNKNOWN", { monitoringEnabled: false })]),
      Date.parse(healthTimestamp),
    ),
    0,
  );
});

test("stale health policy can explicitly allow stale healthy evidence", () => {
  const config = route("ROUND_ROBIN", {
    healthAwareRouting: true,
    staleHealthPolicy: "ALLOW",
  });
  assert.equal(
    selectEligibleOriginCount(
      config,
      healthMap([health(origins[0]!, "HEALTHY")]),
      Date.parse(healthTimestamp) + 60_001,
    ),
    1,
  );
});

test("disabled and removed origins stay ineligible with health-aware routing off", () => {
  const disabledConfiguration = route("ROUND_ROBIN", {
    origins: [{ ...origins[0]!, enabled: false }, origins[1]!],
  });
  assert.deepEqual(
    selectOriginCandidates(
      disabledConfiguration,
      new Map(),
      createOriginSelectionState(),
    ).map(proxyOriginRoutingKey),
    [proxyOriginRoutingKey(origins[1]!)],
  );

  const removedOrigin = health(origins[0]!, "HEALTHY", { removed: true });
  assert.deepEqual(
    selectOriginCandidates(
      route("ROUND_ROBIN"),
      healthMap([removedOrigin]),
      createOriginSelectionState(),
    ).map(proxyOriginRoutingKey),
    [proxyOriginRoutingKey(origins[1]!)],
  );
});

test("per-request exclusion removes a failed origin without changing monitoring state", () => {
  const config = route("WEIGHTED_ROUND_ROBIN");
  const excluded = new Set([proxyOriginRoutingKey(origins[0]!)]);
  const selected = selectOriginCandidates(
    config,
    new Map(),
    createOriginSelectionState(),
    Date.now(),
    excluded,
  );
  assert.deepEqual(selected.map(proxyOriginRoutingKey), [proxyOriginRoutingKey(origins[1]!)]);
});
