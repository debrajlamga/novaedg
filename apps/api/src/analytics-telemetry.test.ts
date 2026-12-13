import assert from "node:assert/strict";
import test from "node:test";
import {
  nextPeriodStart,
  periodStartFor,
  previousPeriodStart,
} from "./analytics-rollup.js";
import {
  routeGroupFor,
  statusClassFor,
} from "./analytics-telemetry.js";

test("periodStartFor truncates to hour and UTC day boundaries", () => {
  const instant = new Date("2026-12-18T13:47:29.123Z");
  assert.equal(periodStartFor(instant, "HOUR").toISOString(), "2026-12-18T13:00:00.000Z");
  assert.equal(periodStartFor(instant, "DAY").toISOString(), "2026-12-18T00:00:00.000Z");
});

test("period navigation is symmetric", () => {
  const start = new Date("2026-12-18T13:00:00.000Z");
  assert.equal(previousPeriodStart(start, "HOUR").toISOString(), "2026-12-18T12:00:00.000Z");
  assert.equal(nextPeriodStart(start, "HOUR").toISOString(), "2026-12-18T14:00:00.000Z");
  assert.equal(previousPeriodStart(start, "DAY").toISOString(), "2026-12-17T13:00:00.000Z");
  assert.equal(nextPeriodStart(start, "DAY").toISOString(), "2026-12-19T13:00:00.000Z");
});

test("statusClassFor buckets status codes", () => {
  assert.equal(statusClassFor(101), "1xx");
  assert.equal(statusClassFor(200), "2xx");
  assert.equal(statusClassFor(302), "3xx");
  assert.equal(statusClassFor(404), "4xx");
  assert.equal(statusClassFor(503), "5xx");
});

test("routeGroupFor derives stable low-cardinality groups", () => {
  assert.equal(
    routeGroupFor("/api/v1/organizations/:organizationId/storage/buckets", "/api/v1/organizations/x/storage/buckets"),
    "api.v1.organizations",
  );
  assert.equal(routeGroupFor("/health/live", "/health/live"), "health.live");
  assert.equal(routeGroupFor(undefined, "/api/v1/proxy-applications/abc/analytics?range=24h"), "api.v1.proxy-applications");
  assert.equal(routeGroupFor("/", "/"), "root");
});
