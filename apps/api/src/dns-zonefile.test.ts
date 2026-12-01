import assert from "node:assert/strict";
import test from "node:test";
import { parseBindZoneFile } from "./dns-zonefile.js";

const validZoneFile = [
  "$ORIGIN example.test.",
  "$TTL 3600",
  "@ 300 IN SOA ns1.example.test. hostmaster.example.test. (",
  "  2026010101 ; serial",
  "  7200 ; refresh",
  "  3600 ; retry",
  "  1209600 ; expire",
  "  300 ; minimum",
  ")",
  "@ IN NS ns1.example.test.",
  "@ IN NS ns2.example.test.",
  "@ IN A 192.0.2.1",
  "www 60 IN AAAA 2001:db8::1",
  "api IN CNAME edge.example.net.",
  "@ IN MX 10 mail.example.test.",
  "mail IN A 192.0.2.25",
  "_acme-challenge IN TXT \"hello \" \"world\"",
  "@ IN CAA 0 issue \"letsencrypt.org\"",
  "_sip._tcp IN SRV 10 5 5060 sip.example.test.",
  "4 IN PTR host.example.net.",
  "",
].join("\n");

test("parses supported BIND records and preserves SOA, TTL and TXT segments", () => {
  const result = parseBindZoneFile(validZoneFile, "example.test", 3_600);
  assert.equal(result.valid, true, result.errors.join("; "));
  assert.equal(result.records.length, 11);
  assert.deepEqual(result.soa, {
    mname: "ns1.example.test",
    rname: "hostmaster.example.test",
    serial: 2_026_010_101n,
    refresh: 7_200n,
    retry: 3_600n,
    expire: 1_209_600n,
    minimum: 300n,
    ttl: 300,
  });
  assert.equal(
    result.records.find((record) => record.type === "TXT")?.content,
    "hello world",
  );
  assert.equal(
    result.records.find((record) => record.name === "_acme-challenge")?.ttl,
    3_600,
  );
  assert.equal(
    result.records.find((record) => record.type === "MX")?.content,
    "mail.example.test",
  );
});

test("rejects unsupported directives, record types, origins and incomplete SOA data", () => {
  for (const invalid of [
    validZoneFile.replace("$ORIGIN example.test.", "$ORIGIN other.test."),
    validZoneFile.replace("@ IN A 192.0.2.1", "@ IN DS 123 8 2 ABCDEF"),
    validZoneFile.replace("$TTL 3600", "$INCLUDE private.zone"),
    validZoneFile.replace("@ 300 IN SOA ns1.example.test. hostmaster.example.test. (", "www 300 IN SOA ns1.example.test. hostmaster.example.test. ("),
  ]) {
    const result = parseBindZoneFile(invalid, "example.test", 3_600);
    assert.equal(result.valid, false);
    assert.ok(result.errors.length > 0);
    assert.deepEqual(result.records, []);
  }
});

test("rejects duplicate and CNAME-conflicting imports without returning partial records", () => {
  const duplicate = validZoneFile.replace(
    "@ IN A 192.0.2.1",
    "@ IN A 192.0.2.1\n@ IN A 192.0.2.1",
  );
  const duplicateResult = parseBindZoneFile(duplicate, "example.test", 3_600);
  assert.equal(duplicateResult.valid, false);
  assert.match(duplicateResult.errors.join(" "), /Duplicate A record/);
  assert.deepEqual(duplicateResult.records, []);

  const cnameConflict = validZoneFile.replace(
    "api IN CNAME edge.example.net.",
    "api IN CNAME edge.example.net.\napi IN A 192.0.2.20",
  );
  const conflictResult = parseBindZoneFile(cnameConflict, "example.test", 3_600);
  assert.equal(conflictResult.valid, false);
  assert.match(conflictResult.errors.join(" "), /CNAME records cannot coexist/);
});

test("rejects malformed addresses, oversized files and missing zone origin", () => {
  const invalidAddress = validZoneFile.replace("@ IN A 192.0.2.1", "@ IN A 999.0.2.1");
  assert.equal(
    parseBindZoneFile(invalidAddress, "example.test", 3_600).valid,
    false,
  );
  assert.equal(
    parseBindZoneFile(`${validZoneFile}\n${" ".repeat(1_048_576)}`, "example.test", 3_600)
      .valid,
    false,
  );
  assert.match(
    parseBindZoneFile(validZoneFile.replace("$ORIGIN example.test.\n", ""), "example.test", 3_600)
      .errors.join(" "),
    /exactly one \$ORIGIN/,
  );
});
