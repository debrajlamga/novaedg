import assert from "node:assert/strict";
import test from "node:test";
import {
  buildNsec,
  derSignatureToRaw,
  decryptPrivateKey,
  encryptPrivateKey,
  generateDnssecKeyPair,
  signRrset,
  verifyDs,
  verifyRrsig,
} from "./dnssec.js";

const masterKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

test("generates real ECDSAP256SHA256 KSK/ZSK key pairs and encrypted private keys", () => {
  const ksk = generateDnssecKeyPair("KSK", masterKey, "example.test");
  const zsk = generateDnssecKeyPair("ZSK", masterKey, "example.test");
  assert.equal(ksk.public.flags, 257);
  assert.equal(zsk.public.flags, 256);
  assert.equal(ksk.public.algorithm, 13);
  assert.equal(ksk.public.publicKey.length, 64);
  assert.equal(ksk.public.keyTag > 0, true);
  assert.equal(verifyDs(ksk.public.ds, ksk.public, "example.test"), true);
  assert.equal(verifyDs(ksk.public.ds, ksk.public, "other.test"), false);

  const encrypted = encryptPrivateKey(
    Buffer.from(ksk.privatePem, "utf8"),
    masterKey,
  );
  const decrypted = decryptPrivateKey(
    encrypted.encrypted,
    encrypted.iv,
    encrypted.tag,
    masterKey,
  );
  assert.equal(decrypted.toString("utf8"), ksk.privatePem);
  assert.throws(
    () =>
      decryptPrivateKey(
        encrypted.encrypted,
        encrypted.iv,
        encrypted.tag,
        "f".repeat(64),
      ),
  );
});

test("signs and independently verifies real DNSSEC RRSIG records", () => {
  const key = generateDnssecKeyPair("ZSK", masterKey, "example.test");
  const inception = new Date(Date.now() - 60_000);
  const expiration = new Date(Date.now() + 3_600_000);
  const record = {
    type: "A",
    content: "192.0.2.10",
    priority: 0,
    weight: 0,
    port: 0,
    caaFlags: 0,
    caaTag: "",
  };
  const rrsig = signRrset(
    "www.example.test",
    "A",
    300,
    [record],
    key.privatePem,
    key.public,
    "example.test",
    inception,
    expiration,
  );
  assert.equal(rrsig.signature.length, 64);
  assert.equal(
    verifyRrsig(rrsig, [record], key.public),
    true,
  );
  assert.equal(
    verifyRrsig(
      rrsig,
      [{ ...record, content: "192.0.2.11" }],
      key.public,
    ),
    false,
  );
  assert.equal(
    verifyRrsig(
      rrsig,
      [record],
      generateDnssecKeyPair("ZSK", "e".repeat(64), "example.test").public,
    ),
    false,
  );
  assert.equal(
    verifyRrsig(
      rrsig,
      [record],
      key.public,
      new Date(expiration.getTime() + 1),
    ),
    false,
  );
  assert.equal(
    verifyRrsig(
      rrsig,
      [record],
      key.public,
      new Date(inception.getTime() - 2000),
    ),
    false,
  );
});

test("DS relationship rejects mismatched key material", () => {
  const first = generateDnssecKeyPair("KSK", masterKey, "example.test");
  const second = generateDnssecKeyPair("KSK", "d".repeat(64), "example.test");
  assert.equal(verifyDs(first.public.ds, first.public, "example.test"), true);
  assert.equal(verifyDs(first.public.ds, second.public, "example.test"), false);
});

test("DER ECDSA components are left-padded to the DNSSEC 32-byte width", () => {
  const raw = derSignatureToRaw(
    Buffer.from([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]),
  );
  assert.equal(raw.length, 64);
  assert.equal(raw[31], 1);
  assert.equal(raw[63], 2);
  assert.equal(raw.subarray(0, 31).every((byte) => byte === 0), true);
  assert.equal(raw.subarray(32, 63).every((byte) => byte === 0), true);
});

test("NSEC records cover sorted owner names and RR types", () => {
  const nsec = buildNsec(
    "example.test",
    "www.example.test",
    ["TXT", "A", "A", "SOA"],
  );
  assert.equal(nsec.ownerName, "example.test");
  assert.equal(nsec.nextDomain, "www.example.test");
  assert.deepEqual(nsec.rrtypes, ["A", "SOA", "TXT"]);
});
