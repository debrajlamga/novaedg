import assert from "node:assert/strict";
import test from "node:test";
import {
  domainBelongsToZone,
  normalizeDomainNameserver,
  normalizeManagedDomain,
} from "./domain-validation.js";

test("normalizeManagedDomain accepts IDNs and subdomains in canonical ASCII form", () => {
  assert.equal(normalizeManagedDomain(" BÜCHER.Example. "), "xn--bcher-kva.example");
  assert.equal(
    normalizeManagedDomain("api.shop.example.com"),
    "api.shop.example.com",
  );
});

test("normalizeManagedDomain rejects malformed, local-only and IP names", () => {
  for (const value of [
    "",
    "localhost",
    "127.0.0.1",
    "example..com",
    "-bad.example",
    "bad-.example",
    "bad domain.example",
    `${"a".repeat(64)}.example`,
  ]) {
    assert.throws(
      () => normalizeManagedDomain(value),
      /fully qualified domain name/,
      value,
    );
  }
});

test("nameservers normalize and domain-to-zone matching is label-boundary safe", () => {
  assert.equal(
    normalizeDomainNameserver("Ns1.Example.NET."),
    "ns1.example.net",
  );
  assert.equal(domainBelongsToZone("api.example.com", "example.com"), true);
  assert.equal(domainBelongsToZone("example.com", "example.com"), true);
  assert.equal(domainBelongsToZone("badexample.com", "example.com"), false);
});
