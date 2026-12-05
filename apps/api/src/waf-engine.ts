import { createHash, randomUUID } from "node:crypto";
import type { IncomingHttpHeaders } from "node:http";

export type WafCategory =
  | "SQLI"
  | "XSS"
  | "PATH_TRAVERSAL"
  | "COMMAND_INJECTION"
  | "LFI"
  | "RFI"
  | "MALICIOUS_HEADER"
  | "PROTOCOL_ANOMALY"
  | "SUSPICIOUS_METHOD"
  | "MALFORMED_ENCODING";

export type WafAction = "BLOCK" | "ALLOW" | "LOG";

export interface WafRuleRuntime {
  readonly id: string;
  readonly version: number;
  readonly category: WafCategory;
  readonly action: WafAction;
  readonly priority: number;
  readonly literals: readonly string[];
}

export interface WafPolicyRuntime {
  readonly enabled: boolean;
  readonly maxInspectionBodyBytes: number;
  readonly rules: readonly WafRuleRuntime[];
}

export interface WafRequestInspection {
  readonly method: string;
  readonly requestTarget: string;
  readonly headers: IncomingHttpHeaders;
  readonly body?: string | undefined;
  readonly sourceIp?: string | undefined;
  readonly correlationId: string;
}

export interface WafDecision {
  readonly action: "ALLOW" | "BLOCK" | "LOG";
  readonly ruleId: string | null;
  readonly ruleVersion: number | null;
  readonly category: WafCategory | null;
  readonly correlationId: string;
}

const protocolHeaderNames = new Set([
  "authorization", "cookie", "set-cookie", "proxy-authorization",
  "proxy-authenticate", "x-api-key", "x-auth-token",
]);

function normalizeInput(value: string): string {
  let decoded = value.slice(0, 262_144);
  for (let pass = 0; pass < 3; pass += 1) {
    try {
      decoded = decodeURIComponent(decoded);
    } catch {
      break;
    }
  }
  return decoded
    .replace(/\+/g, " ")
    .replace(/%25/gi, "%")
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .toLowerCase();
}

const managedLiteralRules: readonly WafRuleRuntime[] = [
  { id: "managed-sqli-1", version: 1, category: "SQLI", action: "BLOCK", priority: 100, literals: ["union select", " or 1=1", "or 1=1", "'or'1'='1", "' or '1'='1", "information_schema", "sleep(", "benchmark(", "drop table", "insert into"] },
  { id: "managed-xss-1", version: 1, category: "XSS", action: "BLOCK", priority: 110, literals: ["<script", "javascript:", "onerror=", "onload=", "data:text/html", "&#x3c;", "&#60;"] },
  { id: "managed-traversal-1", version: 1, category: "PATH_TRAVERSAL", action: "BLOCK", priority: 120, literals: ["../", "..%2f", "..\\", "%2e%2e"] },
  { id: "managed-lfi-1", version: 1, category: "LFI", action: "BLOCK", priority: 130, literals: ["/etc/passwd", "/proc/self/", "php://filter", "file://"] },
  { id: "managed-rfi-1", version: 1, category: "RFI", action: "BLOCK", priority: 140, literals: ["=http://", "=https://", "include=http", "require=http"] },
  { id: "managed-command-1", version: 1, category: "COMMAND_INJECTION", action: "BLOCK", priority: 150, literals: [";cat ", "|cat ", "&&cat ", ";wget ", "|wget ", "`wget ", "$(", "&&whoami", ";whoami"] },
];

export function defaultManagedWafRules(): readonly WafRuleRuntime[] {
  return managedLiteralRules;
}

export function inspectWafRequest(
  policy: WafPolicyRuntime,
  request: WafRequestInspection,
): WafDecision {
  const correlationId = request.correlationId || randomUUID();
  if (!policy.enabled) {
    return { action: "ALLOW", ruleId: null, ruleVersion: null, category: null, correlationId };
  }

  const method = request.method.toUpperCase();
  if (!["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].includes(method)) {
    return { action: "BLOCK", ruleId: "managed-method-1", ruleVersion: 1, category: "SUSPICIOUS_METHOD", correlationId };
  }

  const target = normalizeInput(request.requestTarget);
  const body = normalizeInput(request.body ?? "");
  const normalizedHeaderValues: string[] = [];
  for (const [name, value] of Object.entries(request.headers)) {
    const lowerName = name.toLowerCase();
    if (protocolHeaderNames.has(lowerName)) continue;
    const list = Array.isArray(value) ? value : value === undefined ? [] : [value];
    for (const headerValue of list) {
      normalizedHeaderValues.push(normalizeInput(`${lowerName}: ${headerValue}`));
    }
  }

  const combined = `${target}\n${body}\n${normalizedHeaderValues.join("\n")}`;
  if (
    /\r|\n/.test(request.requestTarget) ||
    /%(?:0[dDaA]|09)/i.test(request.requestTarget) ||
    /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(request.requestTarget)
  ) {
    return { action: "BLOCK", ruleId: "managed-malformed-1", ruleVersion: 1, category: "MALFORMED_ENCODING", correlationId };
  }
  if (!request.requestTarget.startsWith("/") || request.requestTarget.startsWith("//")) {
    return { action: "BLOCK", ruleId: "managed-protocol-1", ruleVersion: 1, category: "PROTOCOL_ANOMALY", correlationId };
  }
  for (const [name, value] of Object.entries(request.headers)) {
    const list = Array.isArray(value) ? value : value === undefined ? [] : [value];
    if (/[^\t\x20-\x7e]/.test(name) || list.some((headerValue) => /[\r\n]/.test(headerValue))) {
      return { action: "BLOCK", ruleId: "managed-header-1", ruleVersion: 1, category: "MALICIOUS_HEADER", correlationId };
    }
  }

  const ordered = [...policy.rules].sort((left, right) =>
    left.priority - right.priority ||
    left.id.localeCompare(right.id),
  );
  for (const rule of ordered) {
    if (rule.action === "ALLOW") {
      const allowed = rule.literals.some((literal) => combined.includes(normalizeInput(literal)));
      if (allowed) return { action: "ALLOW", ruleId: rule.id, ruleVersion: rule.version, category: rule.category, correlationId };
      continue;
    }
    const matched = rule.literals.some((literal) => combined.includes(normalizeInput(literal)));
    if (!matched) continue;
    if (rule.action === "LOG") {
      return { action: "LOG", ruleId: rule.id, ruleVersion: rule.version, category: rule.category, correlationId };
    }
    return { action: "BLOCK", ruleId: rule.id, ruleVersion: rule.version, category: rule.category, correlationId };
  }

  return { action: "ALLOW", ruleId: null, ruleVersion: null, category: null, correlationId };
}

export function safeWafCorrelationId(value: string | undefined): string {
  if (value && /^[A-Za-z0-9._~-]{1,128}$/.test(value)) return value;
  return randomUUID();
}

export function wafEventFingerprint(decision: WafDecision): string {
  return createHash("sha256")
    .update(`${decision.correlationId}\0${decision.ruleId ?? "none"}\0${decision.action}`)
    .digest("hex");
}
