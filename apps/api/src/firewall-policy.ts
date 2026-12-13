import { z } from "zod";
import { normalizeProxyHostname } from "./proxy-config.js";
import { normalizeFirewallNetwork } from "./firewall-ip.js";

const networkSchema = z.string().trim().min(1).max(64)
  .transform((value, context) => {
    try {
      return normalizeFirewallNetwork(value).value;
    } catch {
      context.addIssue({
        code: "custom",
        message: "Enter a valid IPv4/IPv6 address or CIDR range",
      });
      return z.NEVER;
    }
  });

export const firewallRuleSchema = z.object({
  id: z.uuid(),
  name: z.string().trim().min(1).max(80),
  priority: z.number().int().min(0).max(100_000),
  network: networkSchema,
  action: z.enum(["ALLOW", "BLOCK", "LOG"]),
  enabled: z.boolean().default(true),
  startsAt: z.iso.datetime().nullable().default(null),
  expiresAt: z.iso.datetime().nullable().default(null),
}).strict().superRefine((rule, context) => {
  if (
    rule.startsAt !== null &&
    rule.expiresAt !== null &&
    Date.parse(rule.startsAt) >= Date.parse(rule.expiresAt)
  ) {
    context.addIssue({
      code: "custom",
      path: ["expiresAt"],
      message: "Rule expiry must be later than its start time",
    });
  }
});

export const firewallPolicyBodySchema = z.object({
  hostname: z.string().trim().min(1).max(253)
    .transform((value, context) => {
      try {
        return normalizeProxyHostname(value);
      } catch {
        context.addIssue({
          code: "custom",
          message: "Firewall hostname is invalid",
        });
        return z.NEVER;
      }
    })
    .nullable(),
  enabled: z.boolean(),
  defaultAction: z.enum(["ALLOW", "BLOCK", "LOG"]),
  rules: z.array(firewallRuleSchema).max(100),
  expectedVersion: z.number().int().positive().optional(),
}).strict().superRefine((policy, context) => {
  const ids = new Set<string>();
  const networks = new Set<string>();
  for (const [index, rule] of policy.rules.entries()) {
    if (ids.has(rule.id)) {
      context.addIssue({
        code: "custom",
        path: ["rules", index, "id"],
        message: "Firewall rule IDs must be unique",
      });
    }
    ids.add(rule.id);
    if (networks.has(rule.network)) {
      context.addIssue({
        code: "custom",
        path: ["rules", index, "network"],
        message: "Duplicate or conflicting network rules are not allowed",
      });
    }
    networks.add(rule.network);
  }
});

export const firewallSnapshotSchema = z.object({
  hostname: z.string().trim().min(1).max(253)
    .transform((value, context) => {
      try {
        return normalizeProxyHostname(value);
      } catch {
        context.addIssue({
          code: "custom",
          message: "Firewall hostname is invalid",
        });
        return z.NEVER;
      }
    })
    .nullable(),
  enabled: z.boolean(),
  defaultAction: z.enum(["ALLOW", "BLOCK", "LOG"]),
  rules: z.array(firewallRuleSchema).max(100),
  version: z.number().int().positive(),
}).strict().superRefine((policy, context) => {
  const ids = new Set<string>();
  const networks = new Set<string>();
  for (const [index, rule] of policy.rules.entries()) {
    if (ids.has(rule.id)) {
      context.addIssue({
        code: "custom",
        path: ["rules", index, "id"],
        message: "Firewall rule IDs must be unique",
      });
    }
    ids.add(rule.id);
    if (networks.has(rule.network)) {
      context.addIssue({
        code: "custom",
        path: ["rules", index, "network"],
        message: "Duplicate or conflicting network rules are not allowed",
      });
    }
    networks.add(rule.network);
  }
});

export type FirewallRule = z.infer<typeof firewallRuleSchema>;
export type FirewallPolicyBody = z.infer<typeof firewallPolicyBodySchema>;

export function parseStoredFirewallRules(value: unknown): readonly FirewallRule[] {
  const result = z.array(firewallRuleSchema).max(100).safeParse(value);
  if (!result.success) {
    throw new Error("firewall_policy_invalid");
  }
  return result.data;
}
