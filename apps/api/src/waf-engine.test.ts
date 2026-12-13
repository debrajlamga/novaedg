import assert from "node:assert/strict";
import test from "node:test";
import {
  defaultManagedWafRules,
  inspectWafRequest,
  type WafPolicyRuntime,
} from "./waf-engine.js";

function policy(rules = defaultManagedWafRules(), enabled = true): WafPolicyRuntime {
  return { enabled, maxInspectionBodyBytes: 65_536, rules };
}

test("WAF detects SQL injection without false-positive ordinary text", () => {
  const blocked = inspectWafRequest(policy(), {
    method: "GET",
    requestTarget: "/search?q=%27%20OR%20%271%27%3D%271",
    headers: {},
    correlationId: "test-correlation-sqli",
  });
  assert.equal(blocked.action, "BLOCK");
  assert.equal(blocked.category, "SQLI");

  const allowed = inspectWafRequest(policy(), {
    method: "GET",
    requestTarget: "/search?q=green-tea",
    headers: {},
    correlationId: "test-correlation-safe",
  });
  assert.equal(allowed.action, "ALLOW");
});

test("WAF detects XSS, traversal, command injection and file inclusion", () => {
  for (const [target, category] of [
    ["/?input=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "XSS"],
    ["/../../etc/passwd", "PATH_TRAVERSAL"],
    ["/?cmd=%3Bwget%20example.test", "COMMAND_INJECTION"],
    ["/?page=php://filter/resource=index.php", "LFI"],
  ] as const) {
    const decision = inspectWafRequest(policy(), {
      method: "GET", requestTarget: target, headers: {},
      correlationId: `test-${category}`,
    });
    assert.equal(decision.action, "BLOCK");
    assert.equal(decision.category, category);
  }
});

test("WAF rejects malformed targets and protocol anomalies", () => {
  for (const target of ["//evil.example.test/", "/bad%0aheader"]) {
    const decision = inspectWafRequest(policy(), {
      method: "GET", requestTarget: target, headers: {},
      correlationId: "test-malformed",
    });
    assert.equal(decision.action, "BLOCK");
  }
});

test("WAF supports BLOCK, LOG and ALLOW deterministic priority", () => {
  const rules: WafPolicyRuntime["rules"] = [
    { id: "custom-log", version: 1, category: "SQLI", action: "LOG", priority: 10, literals: ["needle"] },
    { id: "custom-block", version: 1, category: "XSS", action: "BLOCK", priority: 20, literals: ["needle"] },
  ];
  const logged = inspectWafRequest(policy(rules), {
    method: "POST", requestTarget: "/submit", headers: {}, body: "needle",
    correlationId: "test-log",
  });
  assert.equal(logged.action, "LOG");

  const allowedRule: WafPolicyRuntime["rules"] = [
    { id: "custom-allow", version: 1, category: "SQLI", action: "ALLOW", priority: 1, literals: ["trusted"] },
  ];
  const allowed = inspectWafRequest(policy(allowedRule), {
    method: "GET", requestTarget: "/trusted", headers: {},
    correlationId: "test-allow",
  });
  assert.equal(allowed.action, "ALLOW");
});

test("WAF LOG action is dry-run evaluation: it reports the would-be decision without blocking semantics", () => {
  const rules: WafPolicyRuntime["rules"] = [
    { id: "dry-run-sqli", version: 3, category: "SQLI", action: "LOG", priority: 10, literals: ["union select"] },
  ];
  const decision = inspectWafRequest(policy(rules), {
    method: "GET", requestTarget: "/search?q=union%20select", headers: {},
    correlationId: "test-dry-run",
  });
  assert.equal(decision.action, "LOG");
  assert.equal(decision.ruleId, "dry-run-sqli");
  assert.equal(decision.ruleVersion, 3);
  assert.equal(decision.category, "SQLI");

  const miss = inspectWafRequest(policy(rules), {
    method: "GET", requestTarget: "/search?q=green-tea", headers: {},
    correlationId: "test-dry-run-miss",
  });
  assert.equal(miss.action, "ALLOW");
  assert.equal(miss.ruleId, null);
});

test("WAF priority decides between multiple matching rules deterministically", () => {
  const rules: WafPolicyRuntime["rules"] = [
    { id: "later-block", version: 1, category: "XSS", action: "BLOCK", priority: 20, literals: ["needle"] },
    { id: "earlier-log", version: 2, category: "SQLI", action: "LOG", priority: 10, literals: ["needle"] },
  ];
  const decision = inspectWafRequest(policy(rules), {
    method: "GET", requestTarget: "/?q=needle", headers: {},
    correlationId: "test-priority",
  });
  assert.equal(decision.action, "LOG");
  assert.equal(decision.ruleId, "earlier-log");

  const reversed: WafPolicyRuntime["rules"] = [
    { ...rules[0]!, priority: 5 },
    { ...rules[1]!, priority: 50 },
  ];
  const blocked = inspectWafRequest(policy(reversed), {
    method: "GET", requestTarget: "/?q=needle", headers: {},
    correlationId: "test-priority-reversed",
  });
  assert.equal(blocked.action, "BLOCK");
  assert.equal(blocked.ruleId, "later-block");
});

test("WAF disabled policy fails open only by explicit configuration", () => {
  const decision = inspectWafRequest(policy(defaultManagedWafRules(), false), {
    method: "GET", requestTarget: "/?q=<script>", headers: {},
    correlationId: "test-disabled",
  });
  assert.equal(decision.action, "ALLOW");
});
