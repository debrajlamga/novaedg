import assert from "node:assert/strict";
import test from "node:test";
import {
  proxyApplicationHasUnsavedChanges,
  proxyDesiredMatchesRuntime,
  proxyHttpsTlsIsValid,
  proxyStatusLabel,
} from "./proxy-dashboard.js";

test("proxy synchronization labels distinguish runtime states", () => {
  assert.equal(proxyStatusLabel("SYNCHRONIZED"), "Synchronized");
  assert.equal(proxyStatusLabel("PENDING"), "Pending");
  assert.equal(proxyStatusLabel("SYNCHRONIZING"), "Synchronizing");
  assert.equal(proxyStatusLabel("RETRY_SCHEDULED"), "Retry scheduled");
  assert.equal(proxyStatusLabel("RUNTIME_UNAVAILABLE"), "Runtime unavailable");
  assert.equal(proxyStatusLabel(undefined), "Unknown");
});

test("proxy desired and runtime mismatch requires exact version and hash", () => {
  assert.equal(
    proxyDesiredMatchesRuntime(3, 3, "a".repeat(64), "a".repeat(64)),
    true,
  );
  assert.equal(
    proxyDesiredMatchesRuntime(3, 2, "a".repeat(64), "b".repeat(64)),
    false,
  );
  assert.equal(proxyDesiredMatchesRuntime(null, null, null, null), false);
  assert.equal(proxyDesiredMatchesRuntime(3, 3, null, null), false);
});

test("proxy edit drafts detect unsaved application changes", () => {
  const current = { name: "Application", slug: "application", description: null };
  assert.equal(
    proxyApplicationHasUnsavedChanges(current, {
      name: "Application",
      slug: "application",
      description: "",
    }),
    false,
  );
  assert.equal(
    proxyApplicationHasUnsavedChanges(current, {
      name: "Application changed",
      slug: "application",
      description: "",
    }),
    true,
  );
});

test("proxy HTTPS edits cannot disable TLS verification", () => {
  assert.equal(proxyHttpsTlsIsValid("HTTPS", true), true);
  assert.equal(proxyHttpsTlsIsValid("HTTPS", false), false);
  assert.equal(proxyHttpsTlsIsValid("HTTP", false), true);
});
