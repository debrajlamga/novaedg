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

test("rejects ambiguous and malformed addresses without reinterpretation", () => {
  for (const value of [
    "192.0.2.01",
    "01.2.3.4",
    "1.2.3",
    "1.2.3.4.5",
    "fe80::1%eth0",
    "192.0.2.1 /24",
    "192.0.2.1/+24",
    "192.0.2.1/ 24",
    "192.0.2.1/",
    "/24",
    "",
    "not-an-ip",
    "999.1.1.1",
    "2001:db8:::1",
  ]) {
    assert.throws(() => normalizeFirewallNetwork(value), Error, value);
  }
  assert.throws(() => firewallNetworkMatches("not-an-ip", "192.0.2.0/24"));
  assert.throws(() => firewallNetworkMatches("", "192.0.2.0/24"));
  assert.throws(() => evaluateFirewall(route, "not-an-ip"));
});

test("matches IPv4 and IPv6 boundary addresses deterministically", () => {
  assert.equal(firewallNetworkMatches("192.0.2.0", "192.0.2.0/24"), true);
  assert.equal(firewallNetworkMatches("192.0.2.255", "192.0.2.0/24"), true);
  assert.equal(firewallNetworkMatches("192.0.1.255", "192.0.2.0/24"), false);
  assert.equal(firewallNetworkMatches("192.0.3.0", "192.0.2.0/24"), false);
  assert.equal(firewallNetworkMatches("0.0.0.0", "0.0.0.0/0"), true);
  assert.equal(firewallNetworkMatches("255.255.255.255", "0.0.0.0/0"), true);
  assert.equal(firewallNetworkMatches("255.255.255.255", "255.255.255.255/32"), true);
  assert.equal(firewallNetworkMatches("2001:db8::", "2001:db8::/64"), true);
  assert.equal(firewallNetworkMatches("2001:db8::ffff:ffff", "2001:db8::/64"), true);
  assert.equal(firewallNetworkMatches("2001:db8:0:1::1", "2001:db8::/64"), false);
  assert.equal(firewallNetworkMatches("::", "::/0"), true);
  assert.equal(firewallNetworkMatches("ffff::1", "::/0"), true);
  assert.equal(normalizeFirewallNetwork("0.0.0.0/0").value, "0.0.0.0/0");
  assert.equal(normalizeFirewallNetwork("::/0").value, "::/0");
  assert.equal(normalizeFirewallNetwork("255.255.255.255/32").value, "255.255.255.255");
  assert.equal(normalizeFirewallNetwork("2001:db8::/128").value, "2001:db8::");
});

test("normalizes IPv6 case and IPv4-mapped forms consistently", () => {
  assert.equal(normalizeFirewallNetwork("2001:DB8::1").value, "2001:db8::1");
  assert.equal(normalizeFirewallNetwork("::ffff:c000:209").value, "192.0.2.9");
  assert.equal(normalizeFirewallNetwork("0:0:0:0:0:ffff:192.0.2.9").value, "192.0.2.9");
  assert.equal(normalizeFirewallNetwork("::ffff:192.0.2.0/120").value, "192.0.2.0/24");
  assert.equal(firewallNetworkMatches("192.0.2.9", "::ffff:192.0.2.0/120"), true);
  assert.equal(firewallNetworkMatches("::ffff:c000:209", "192.0.2.0/24"), true);
  assert.equal(firewallNetworkMatches("192.0.2.1", "2001:db8::/64"), false);
  assert.equal(firewallNetworkMatches("2001:db8::1", "192.0.2.0/24"), false);
});

test("applies schedule boundaries with an injectable clock", () => {
  const now = new Date("2029-06-01T12:00:00.000Z");
  const baseRule = {
    id: "00000000-0000-4000-8000-000000000020",
    policyId: "00000000-0000-4000-8000-000000000004",
    policyHostname: null as string | null,
    policyVersion: 2,
    priority: 10,
    network: "192.0.2.0/24",
    action: "BLOCK" as const,
    startsAt: null as string | null,
    expiresAt: null as string | null,
  };
  const withRule = (over: Partial<typeof baseRule>) => ({
    ...route,
    rules: [{ ...baseRule, ...over }],
  });
  // startsAt == now is active; startsAt in the future is inactive.
  assert.equal(evaluateFirewall(withRule({ startsAt: "2029-06-01T12:00:00.000Z" }), "192.0.2.1", now).action, "BLOCK");
  assert.equal(evaluateFirewall(withRule({ startsAt: "2029-06-01T12:00:00.001Z" }), "192.0.2.1", now).action, "ALLOW");
  // expiresAt == now is expired; expiresAt 1ms in the future is still active.
  assert.equal(evaluateFirewall(withRule({ expiresAt: "2029-06-01T12:00:00.000Z" }), "192.0.2.1", now).action, "ALLOW");
  assert.equal(evaluateFirewall(withRule({ expiresAt: "2029-06-01T12:00:00.001Z" }), "192.0.2.1", now).action, "BLOCK");
  // Window entirely in the past never matches.
  assert.equal(evaluateFirewall(withRule({
    startsAt: "2029-01-01T00:00:00.000Z",
    expiresAt: "2029-02-01T00:00:00.000Z",
  }), "192.0.2.1", now).action, "ALLOW");
});

test("resolves equal-priority conflicts deterministically", () => {
  const settings: ProxyRouteFirewall = {
    ...route,
    rules: [
      {
        id: "00000000-0000-4000-8000-0000000000ff",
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
        id: "00000000-0000-4000-8000-000000000001",
        policyId: "00000000-0000-4000-8000-000000000004",
        policyHostname: null,
        policyVersion: 2,
        priority: 10,
        network: "192.0.2.1",
        action: "ALLOW",
        startsAt: null,
        expiresAt: null,
      },
    ],
  };
  const decision = evaluateFirewall(settings, "192.0.2.1");
  assert.equal(decision.action, "ALLOW");
  assert.equal(decision.ruleId, "00000000-0000-4000-8000-000000000001");
});

test("lower priority number wins over more specific overlapping CIDR", () => {
  const settings: ProxyRouteFirewall = {
    ...route,
    rules: [
      {
        id: "00000000-0000-4000-8000-000000000030",
        policyId: "00000000-0000-4000-8000-000000000004",
        policyHostname: null,
        policyVersion: 2,
        priority: 20,
        network: "192.0.2.1",
        action: "ALLOW",
        startsAt: null,
        expiresAt: null,
      },
      {
        id: "00000000-0000-4000-8000-000000000031",
        policyId: "00000000-0000-4000-8000-000000000004",
        policyHostname: null,
        policyVersion: 2,
        priority: 10,
        network: "192.0.2.0/24",
        action: "BLOCK",
        startsAt: null,
        expiresAt: null,
      },
    ],
  };
  assert.equal(evaluateFirewall(settings, "192.0.2.1").action, "BLOCK");
});

test("LOG action is returned distinctly and does not map to ALLOW or BLOCK", () => {
  const settings: ProxyRouteFirewall = {
    ...route,
    rules: [{
      id: "00000000-0000-4000-8000-000000000040",
      policyId: "00000000-0000-4000-8000-000000000004",
      policyHostname: null,
      policyVersion: 2,
      priority: 10,
      network: "192.0.2.0/24",
      action: "LOG",
      startsAt: null,
      expiresAt: null,
    }],
  };
  const decision = evaluateFirewall(settings, "192.0.2.1");
  assert.equal(decision.action, "LOG");
  assert.equal(decision.ruleId, "00000000-0000-4000-8000-000000000040");
  assert.equal(decision.matchedNetwork, "192.0.2.0/24");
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
