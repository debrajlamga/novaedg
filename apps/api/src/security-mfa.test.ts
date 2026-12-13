import assert from "node:assert/strict";
import test from "node:test";
import {
  buildTotpUri,
  createMfaSecret,
  generateRecoveryCodes,
  recoveryCodeHash,
  verifyTotp,
} from "./security-mfa.js";

test("verifies RFC 6238 SHA-1 TOTP values and rejects invalid inputs", () => {
  const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

  assert.equal(verifyTotp(secret, "287082", 59_000, 0), true);
  assert.equal(verifyTotp(secret, "287082", 90_000, 0), false);
  assert.equal(verifyTotp(secret, "28708x", 59_000), false);
  assert.equal(verifyTotp("invalid!", "287082", 59_000), false);
});

test("creates valid authenticator provisioning data", () => {
  const secret = createMfaSecret();
  const uri = new URL(buildTotpUri(secret, "test@example.test"));

  assert.match(secret, /^[A-Z2-7]{32}$/);
  assert.equal(uri.protocol, "otpauth:");
  assert.equal(uri.hostname, "totp");
  assert.equal(uri.searchParams.get("secret"), secret);
  assert.equal(uri.searchParams.get("issuer"), "NOVAEDGE");
  assert.equal(uri.searchParams.get("digits"), "6");
});

test("creates high-entropy one-time recovery codes and normalized hashes", () => {
  const codes = generateRecoveryCodes();

  assert.equal(codes.length, 10);
  assert.equal(new Set(codes).size, codes.length);
  for (const code of codes) assert.match(code, /^[A-Z0-9_-]{7}-[A-Z0-9_-]{7}$/);
  assert.equal(recoveryCodeHash(" abcd-1234 "), recoveryCodeHash("ABCD-1234"));
  assert.notEqual(recoveryCodeHash(codes[0]!), recoveryCodeHash(codes[1]!));
});
