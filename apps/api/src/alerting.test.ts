import assert from "node:assert/strict";
import test from "node:test";
import {
  ALERT_SIGNALS,
  compareSignal,
  recoverySatisfied,
  signalById,
} from "./alerting-signals.js";
import { alertFingerprint, alertTitle, dueEscalationLevel } from "./alerting.js";

test("compareSignal evaluates all comparators", () => {
  assert.equal(compareSignal(11, "GT", 10), true);
  assert.equal(compareSignal(10, "GT", 10), false);
  assert.equal(compareSignal(10, "GTE", 10), true);
  assert.equal(compareSignal(9, "LT", 10), true);
  assert.equal(compareSignal(10, "LTE", 10), true);
  assert.equal(compareSignal(1, "EQ", 1), true);
  assert.equal(compareSignal(1, "EQ", 0), false);
  assert.equal(compareSignal(1, "NEQ", 0), true);
});

test("recoverySatisfied applies hysteresis bands", () => {
  // GT 90 with recovery 80: 85 is neither breached nor recovered.
  assert.equal(compareSignal(85, "GT", 90), false);
  assert.equal(recoverySatisfied(85, "GT", 90, 80), false);
  assert.equal(recoverySatisfied(80, "GT", 90, 80), true);
  assert.equal(recoverySatisfied(79, "GT", 90, 80), true);
  // Without recovery threshold, recovery is simply not-breached.
  assert.equal(recoverySatisfied(90, "GT", 90, null), true);
  assert.equal(recoverySatisfied(91, "GT", 90, null), false);
  // LT direction mirrors correctly.
  assert.equal(recoverySatisfied(15, "LT", 10, 20), false);
  assert.equal(recoverySatisfied(20, "LT", 10, 20), true);
});

test("alert fingerprint is stable and scope-bound", () => {
  const ruleId = "11111111-1111-4111-8111-111111111111";
  const orgId = "22222222-2222-4222-8222-222222222222";
  assert.equal(
    alertFingerprint(ruleId, "PLATFORM", null),
    `${ruleId}:PLATFORM:platform`,
  );
  assert.equal(
    alertFingerprint(ruleId, "ORGANIZATION", orgId),
    `${ruleId}:ORGANIZATION:${orgId}`,
  );
  assert.notEqual(
    alertFingerprint(ruleId, "PLATFORM", null),
    alertFingerprint(ruleId, "ORGANIZATION", orgId),
  );
});

test("alert title carries severity and stays bounded", () => {
  assert.equal(alertTitle("Disk full", "CRITICAL"), "[CRITICAL] Disk full");
  assert.equal(alertTitle("Disk full", "WARNING"), "[WARNING] Disk full");
  assert.ok(alertTitle("x".repeat(500), "CRITICAL").length <= 200);
});

test("signal catalog scopes are consistent", () => {
  const ids = new Set<string>();
  for (const signal of ALERT_SIGNALS) {
    assert.ok(!ids.has(signal.id), `duplicate signal ${signal.id}`);
    ids.add(signal.id);
    assert.ok(signal.id.length <= 48);
    assert.ok(signal.unit.length > 0);
    assert.ok(signal.description.length > 0);
  }
  // Platform signals must not require an organization and vice versa.
  for (const signal of ALERT_SIGNALS) {
    if (signal.scope === "PLATFORM") {
      assert.ok(!signal.id.endsWith("_org"), `platform signal ${signal.id} looks org-scoped`);
    }
  }
  assert.equal(signalById.get("queue_dead_letter_jobs")?.scope, "PLATFORM");
  assert.equal(signalById.get("proxy_error_ratio_percent")?.scope, "ORGANIZATION");
  assert.equal(signalById.get("does_not_exist"), undefined);
});

test("dueEscalationLevel defaults to legacy single-level behavior", () => {
  const rule = { escalationAfterMinutes: 60, escalationLevels: null, escalationIntervalMinutes: null };
  assert.equal(dueEscalationLevel(rule, 0), 0);
  assert.equal(dueEscalationLevel(rule, 59), 0);
  assert.equal(dueEscalationLevel(rule, 60), 1);
  assert.equal(dueEscalationLevel(rule, 10_000), 1);
});

test("dueEscalationLevel advances through configured tiers", () => {
  const rule = { escalationAfterMinutes: 60, escalationLevels: 3, escalationIntervalMinutes: 30 };
  assert.equal(dueEscalationLevel(rule, 59), 0);
  assert.equal(dueEscalationLevel(rule, 60), 1);
  assert.equal(dueEscalationLevel(rule, 89), 1);
  assert.equal(dueEscalationLevel(rule, 90), 2);
  assert.equal(dueEscalationLevel(rule, 119), 2);
  assert.equal(dueEscalationLevel(rule, 120), 3);
  assert.equal(dueEscalationLevel(rule, 10_000), 3);
});

test("dueEscalationLevel reuses first delay when interval is unset", () => {
  const rule = { escalationAfterMinutes: 60, escalationLevels: 2, escalationIntervalMinutes: null };
  assert.equal(dueEscalationLevel(rule, 60), 1);
  assert.equal(dueEscalationLevel(rule, 119), 1);
  assert.equal(dueEscalationLevel(rule, 120), 2);
});
