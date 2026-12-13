import assert from "node:assert/strict";
import test from "node:test";
import * as acme from "acme-client";
import {
  createTlsEncryptionKeyProvider,
  decryptTlsSecret,
  encryptTlsSecret,
  tlsCertificateMatchesHostname,
  type ParsedTlsCertificate,
} from "./tls-crypto.js";
import { readConfig } from "./config.js";
import {
  dns01RecordName,
  tlsRenewalRetryDelay,
} from "./tls-certificate-worker.js";
import {
  assertAcmeTransportUrl,
  assertSupportedAcmeDirectoryUrl,
  installAcmeTransportGuard,
  isPublicAcmeAddress,
} from "./acme-client.js";

test("TLS secrets use authenticated encryption and reject tampering", () => {
  const masterKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const encrypted = encryptTlsSecret(Buffer.from("private-key-material"), masterKey);
  const secondEncryption = encryptTlsSecret(Buffer.from("private-key-material"), masterKey);
  assert.equal(encrypted.iv.length, 12);
  assert.equal(encrypted.tag.length, 16);
  assert.notDeepEqual(encrypted.iv, secondEncryption.iv);
  assert.equal(
    decryptTlsSecret(encrypted, masterKey).toString("utf8"),
    "private-key-material",
  );
  encrypted.tag[0]! ^= 1;
  assert.throws(
    () => decryptTlsSecret(encrypted, masterKey),
    /auth/i,
  );
});

test("versioned certificate keyring safely encrypts, decrypts, and validates key versions", () => {
  const oldKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const newKey = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
  const provider = createTlsEncryptionKeyProvider({
    keyringJson: JSON.stringify({ 1: oldKey, 2: newKey }),
    activeKeyVersion: 2,
  });
  assert.ok(provider);
  assert.deepEqual(provider.keyVersions, [1, 2]);
  const encrypted = provider.encrypt(Buffer.from("rotation-test"));
  assert.equal(encrypted.keyVersion, 2);
  assert.equal(
    provider.decrypt(encrypted, encrypted.keyVersion).toString(),
    "rotation-test",
  );
  assert.throws(() => provider.decrypt(encrypted, 3), /version is unavailable/);
  assert.throws(
    () => createTlsEncryptionKeyProvider({
      keyringJson: JSON.stringify({ 1: oldKey }),
      activeKeyVersion: 2,
    }),
    /not present/,
  );
  assert.throws(
    () => createTlsEncryptionKeyProvider({
      keyringJson: JSON.stringify({ 1: oldKey, 2: oldKey }),
      activeKeyVersion: 2,
    }),
    /distinct keys/,
  );
});

test("ACME TLS startup fails closed for missing or invalid encryption keys", () => {
  assert.throws(
    () => readConfig({
      DATABASE_URL: "postgresql://test:test@localhost:5432/novaedge_test",
      JWT_SECRET: "test-only-secret-that-is-at-least-32-bytes",
      TLS_ENABLED: "true",
      TLS_MODE: "acme",
    }),
    /requires a configured certificate encryption key/,
  );
  assert.throws(
    () => readConfig({
      DATABASE_URL: "postgresql://test:test@localhost:5432/novaedge_test",
      JWT_SECRET: "test-only-secret-that-is-at-least-32-bytes",
      TLS_ENABLED: "true",
      TLS_MODE: "acme",
      CERTIFICATE_MASTER_KEY: "not-a-key",
    }),
    /invalid encoding/,
  );
});

test("certificate hostname matching supports exact names and one-label wildcards", () => {
  const certificate: ParsedTlsCertificate = {
    serialNumber: "01",
    fingerprintSha256: "a".repeat(64),
    notBefore: new Date("2026-01-01T00:00:00Z"),
    notAfter: new Date("2027-01-01T00:00:00Z"),
    subjectAltNames: ["example.test", "*.edge.example.test"],
  };
  assert.equal(tlsCertificateMatchesHostname(certificate, "example.test"), true);
  assert.equal(tlsCertificateMatchesHostname(certificate, "api.edge.example.test"), true);
  assert.equal(tlsCertificateMatchesHostname(certificate, "deep.api.edge.example.test"), false);
  assert.equal(tlsCertificateMatchesHostname(certificate, "other.test"), false);
});

test("certificate hostname matching rejects apex, multi-label, and trailing-dot edge cases", () => {
  const certificate: ParsedTlsCertificate = {
    serialNumber: "01",
    fingerprintSha256: "a".repeat(64),
    notBefore: new Date("2026-01-01T00:00:00Z"),
    notAfter: new Date("2027-01-01T00:00:00Z"),
    subjectAltNames: ["*.example.test"],
  };
  assert.equal(tlsCertificateMatchesHostname(certificate, "example.test"), false);
  assert.equal(tlsCertificateMatchesHostname(certificate, "a.b.example.test"), false);
  assert.equal(tlsCertificateMatchesHostname(certificate, "API.EXAMPLE.TEST."), true);
  assert.equal(tlsCertificateMatchesHostname(certificate, "api.example.test."), true);
  assert.equal(tlsCertificateMatchesHostname(certificate, ""), false);
});

test("M9 renewal retry delay is exponential bounded and restart-safe", () => {
  assert.equal(tlsRenewalRetryDelay(0), 15_000);
  assert.equal(tlsRenewalRetryDelay(1), 15_000);
  assert.equal(tlsRenewalRetryDelay(2), 30_000);
  assert.equal(tlsRenewalRetryDelay(20), 24 * 60 * 60 * 1_000);
});

test("TLS certificate master key rejects ordinary plaintext configuration", () => {
  assert.throws(
    () => encryptTlsSecret(Buffer.from("key"), "short-development-secret"),
    /invalid encoding/,
  );
});

test("ACME accounts can only target supported HTTPS provider directories", () => {
  assert.doesNotThrow(() =>
    assertSupportedAcmeDirectoryUrl(
      "https://acme-staging-v02.api.letsencrypt.org/directory",
    ),
  );
  for (const directoryUrl of [
    "http://acme.example.invalid/directory",
    "https://127.0.0.1/acme",
    "https://metadata.google.internal/acme",
    "https://user:pass@acme-staging-v02.api.letsencrypt.org/directory",
    "https://acme-v02.api.letsencrypt.org/directory",
  ]) {
    assert.throws(() => assertSupportedAcmeDirectoryUrl(directoryUrl));
  }
});

test("ACME transport requires pinned HTTPS staging host, system TLS trust, and no redirects", () => {
  const stagingHost = "acme-staging-v02.api.letsencrypt.org";
  assert.equal(
    assertAcmeTransportUrl(
      "/directory",
      `https://${stagingHost}`,
      stagingHost,
    ).hostname,
    stagingHost,
  );
  for (const url of [
    "http://acme-staging-v02.api.letsencrypt.org/directory",
    "https://attacker.example/directory",
    "https://acme-staging-v02.api.letsencrypt.org:8443/directory",
    "https://user@acme-staging-v02.api.letsencrypt.org/directory",
  ]) {
    assert.throws(() => assertAcmeTransportUrl(url, undefined, stagingHost));
  }
  installAcmeTransportGuard(
    "https://acme-staging-v02.api.letsencrypt.org/directory",
  );
  const httpsAgent = acme.axios.defaults.httpsAgent;
  assert.ok(httpsAgent);
  assert.equal(httpsAgent.options.rejectUnauthorized, true);
  assert.equal(httpsAgent.options.minVersion, "TLSv1.2");
  assert.equal(acme.axios.defaults.maxRedirects, 0);
  assert.equal(acme.axios.defaults.proxy, false);
});

test("ACME DNS pinning rejects loopback, private, link-local, and mixed unsafe addresses", () => {
  for (const address of [
    "127.0.0.1",
    "10.1.2.3",
    "169.254.169.254",
    "::1",
    "fd00::1",
    "not-an-address",
  ]) {
    assert.equal(isPublicAcmeAddress(address), false, address);
  }
  assert.equal(isPublicAcmeAddress("8.8.8.8"), true);
  assert.equal(isPublicAcmeAddress("2606:4700:4700::1111"), true);
});

test("DNS-01 record names use the longest matching zone and reject unrelated zones", () => {
  assert.equal(dns01RecordName("example.com", "www.example.com"), "_acme-challenge.www");
  assert.equal(dns01RecordName("www.example.com", "www.example.com"), "_acme-challenge");
  assert.throws(
    () => dns01RecordName("example.com.evil", "www.example.com"),
    /does not own/,
  );
});
