import assert from "node:assert/strict";
import test from "node:test";
import {
  dnsRecordConflict,
  DnsValidationError,
  normalizeRecordName,
  normalizeZoneDomain,
  validateDnsRecord,
} from "./dns-validation.js";

const zone = "example.test";
const ttl = 3_600;

test("normalizes zone domains and zone-relative record names", () => {
  assert.equal(normalizeZoneDomain("Exämple.test."), "xn--exmple-cua.test");
  assert.equal(normalizeRecordName("@", zone), "@");
  assert.equal(normalizeRecordName("WWW", zone), "www");
  assert.equal(normalizeRecordName("www.example.test.", zone), "www");
  assert.equal(normalizeRecordName("_acme-challenge", zone), "_acme-challenge");
  assert.throws(
    () => normalizeRecordName("www.other.test.", zone),
    DnsValidationError,
  );
  assert.throws(() => normalizeZoneDomain("192.0.2.1"), DnsValidationError);
});

test("validates and normalizes every supported DNS record type", () => {
  const cases = [
    { name: "@", type: "A", content: "192.0.2.1" },
    { name: "@", type: "AAAA", content: "2001:db8::1" },
    { name: "www", type: "CNAME", content: "edge.example.net." },
    { name: "@", type: "MX", content: "mail", priority: 10 },
    { name: "@", type: "TXT", content: "  preserved text  " },
    { name: "@", type: "NS", content: "ns1.example.net." },
    {
      name: "_sip._tcp",
      type: "SRV",
      content: "sip.example.net.",
      priority: 10,
      weight: 20,
      port: 5060,
    },
    {
      name: "@",
      type: "CAA",
      content: "letsencrypt.org",
      caaFlags: 0,
      caaTag: "issue",
    },
    { name: "4", type: "PTR", content: "host.example.net." },
  ] as const;

  for (const input of cases) {
    const record = validateDnsRecord(input, zone, ttl);
    assert.equal(record.type, input.type);
    assert.equal(record.ttl, ttl);
    if (input.type === "MX" || input.type === "SRV") {
      assert.equal(record.priority, input.priority);
    }
    if (input.type === "SRV") {
      assert.equal(record.weight, input.weight);
      assert.equal(record.port, input.port);
    }
  }
  assert.equal(
    validateDnsRecord(
      { name: "www", type: "CNAME", content: "Edge.Example.Net." },
      zone,
      ttl,
    ).content,
    "edge.example.net",
  );
  assert.equal(
    validateDnsRecord(
      { name: "@", type: "TXT", content: "  value  " },
      zone,
      ttl,
    ).content,
    "  value  ",
  );
});

test("rejects malformed addresses, invalid TTL and type-specific fields", () => {
  const invalidRecords = [
    { name: "@", type: "A", content: "999.1.1.1" },
    { name: "@", type: "AAAA", content: "2001:db8::xyz" },
    { name: "@", type: "A", content: "192.0.2.1", ttl: -1 },
    { name: "@", type: "MX", content: "mail.example.test" },
    { name: "www", type: "A", content: "192.0.2.1", priority: 10 },
    { name: "_sip._udp", type: "SRV", content: "sip.example.test", priority: 1 },
    { name: "@", type: "CAA", content: "ca.example", caaFlags: 256, caaTag: "issue" },
    { name: "@", type: "CAA", content: "ca.example", caaFlags: 0, caaTag: "unknown" },
  ] as const;

  for (const input of invalidRecords) {
    assert.throws(
      () => validateDnsRecord(input, zone, ttl),
      DnsValidationError,
      JSON.stringify(input),
    );
  }
});

test("enforces CNAME apex and owner-name exclusivity", () => {
  assert.throws(
    () => validateDnsRecord({ name: "@", type: "CNAME", content: "edge.test" }, zone, ttl),
    /zone apex/,
  );
  assert.equal(
    dnsRecordConflict(
      { name: "www", type: "CNAME" },
      [{ name: "www", type: "A" }],
    ),
    "CNAME records cannot coexist with other record types at the same name",
  );
  assert.equal(
    dnsRecordConflict(
      { name: "www", type: "A" },
      [{ name: "www", type: "CNAME" }],
    ),
    "CNAME records cannot coexist with other record types at the same name",
  );
  assert.equal(
    dnsRecordConflict(
      { name: "mail", type: "MX" },
      [{ name: "mail", type: "A" }],
    ),
    null,
  );
});
