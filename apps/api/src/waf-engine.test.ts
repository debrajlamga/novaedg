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

test("WAF disabled policy fails open only by explicit configuration", () => {
  const decision = inspectWafRequest(policy(defaultManagedWafRules(), false), {
    method: "GET", requestTarget: "/?q=<script>", headers: {},
    correlationId: "test-disabled",
  });
  assert.equal(decision.action, "ALLOW");
});
