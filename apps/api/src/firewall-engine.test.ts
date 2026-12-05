import assert from "node:assert/strict";
import test from "node:test";
import { evaluateFirewall } from "./firewall-engine.js";
import { firewallNetworkMatches, normalizeFirewallNetwork } from "./firewall-ip.js";
import type { ProxyRouteFirewall } from "./proxy-config.js";

const route: ProxyRouteFirewall = {
  enabled: true,
  organizationId: "00000000-0000-4000-8000-000000000001",
  proxyApplicationId: "00000000-0000-4000-8000-000000000002",
  hostname: "app.example.test",
  defaultAction: "ALLOW",
  defaultPolicyId: "00000000-0000-4000-8000-000000000003",
  defaultPolicyVersion: 1,
  rules: [],
};

test("normalizes IPv4/IPv6 CIDRs and IPv4-mapped addresses", () => {
  assert.equal(normalizeFirewallNetwork("192.0.2.129/24").value, "192.0.2.0/24");
  assert.equal(normalizeFirewallNetwork("2001:db8::1234/64").value, "2001:db8::/64");
  assert.equal(normalizeFirewallNetwork("::ffff:192.0.2.9").value, "192.0.2.9");
  assert.equal(firewallNetworkMatches("192.0.2.255", "192.0.2.0/24"), true);
  assert.equal(firewallNetworkMatches("192.0.3.1", "192.0.2.0/24"), false);
  assert.equal(firewallNetworkMatches("::ffff:192.0.2.9", "192.0.2.0/24"), true);
  assert.equal(firewallNetworkMatches("2001:db8::2", "2001:db8::/64"), true);
  assert.equal(firewallNetworkMatches("2001:db9::2", "2001:db8::/64"), false);
});

test("rejects malformed, ambiguous, and invalid-prefix CIDRs", () => {
  for (const value of ["192.0.2.1/33", "2001:db8::/129", "192.0.2.1/024", "192.0.2.1/1/2", "::ffff:192.0.2.0/80"]) {
    assert.throws(() => normalizeFirewallNetwork(value));
  }
});

test("evaluates by priority, hostname specificity, schedules, and default action", () => {
  const settings: ProxyRouteFirewall = {
    ...route,
    rules: [
      {
        id: "00000000-0000-4000-8000-000000000010",
        policyId: "00000000-0000-4000-8000-000000000004",
        policyHostname: null,
        policyVersion: 2,
        priority: 10,
        network: "192.0.2.0/24",
        action: "BLOCK",
        startsAt: null,
        expiresAt: null,
      },
      {
        id: "00000000-0000-4000-8000-000000000011",
        policyId: "00000000-0000-4000-8000-000000000005",
        policyHostname: "app.example.test",
        policyVersion: 3,
        priority: 10,
        network: "192.0.2.1",
        action: "LOG",
        startsAt: null,
        expiresAt: null,
      },
      {
        id: "00000000-0000-4000-8000-000000000012",
        policyId: "00000000-0000-4000-8000-000000000004",
        policyHostname: null,
        policyVersion: 2,
        priority: 1,
        network: "198.51.100.0/24",
        action: "BLOCK",
        startsAt: "2030-01-01T00:00:00.000Z",
        expiresAt: null,
      },
    ],
  };
  const decision = evaluateFirewall(settings, "192.0.2.1", new Date("2029-01-01T00:00:00.000Z"));
  assert.equal(decision.action, "LOG");
  assert.equal(decision.ruleId, "00000000-0000-4000-8000-000000000011");
  assert.equal(evaluateFirewall(settings, "192.0.2.2").action, "BLOCK");
  assert.equal(evaluateFirewall(settings, "198.51.100.1", new Date("2029-01-01T00:00:00.000Z")).action, "ALLOW");
  assert.equal(evaluateFirewall({
    ...settings,
    defaultAction: "BLOCK",
  }, "203.0.113.4").action, "BLOCK");
});
