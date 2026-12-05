import { firewallNetworkMatches, normalizeFirewallNetwork } from "./firewall-ip.js";
import type { ProxyRouteFirewall } from "./proxy-config.js";

export interface FirewallDecision {
  readonly action: "ALLOW" | "BLOCK" | "LOG";
  readonly policyId: string;
  readonly policyVersion: number;
  readonly ruleId: string | null;
  readonly matchedNetwork: string | null;
  readonly sourceFamily: 4 | 6;
}

export function evaluateFirewall(
  settings: ProxyRouteFirewall,
  sourceAddress: string,
  now: Date = new Date(),
): FirewallDecision {
  const sourceNetwork = normalizeFirewallNetwork(sourceAddress);
  const sourceFamily = sourceNetwork.family;
  const rules = [...settings.rules].sort((left, right) =>
    left.priority - right.priority ||
    Number(right.policyHostname === settings.hostname) -
      Number(left.policyHostname === settings.hostname) ||
    left.id.localeCompare(right.id),
  );
  for (const rule of rules) {
    if (rule.startsAt && new Date(rule.startsAt).getTime() > now.getTime()) continue;
    if (rule.expiresAt && new Date(rule.expiresAt).getTime() <= now.getTime()) continue;
    if (!firewallNetworkMatches(sourceAddress, rule.network)) continue;
    return {
      action: rule.action,
      policyId: rule.policyId,
      policyVersion: rule.policyVersion,
      ruleId: rule.id,
      matchedNetwork: rule.network,
      sourceFamily,
    };
  }
  return {
    action: settings.defaultAction,
    policyId: settings.defaultPolicyId,
    policyVersion: settings.defaultPolicyVersion,
    ruleId: null,
    matchedNetwork: null,
    sourceFamily,
  };
}
