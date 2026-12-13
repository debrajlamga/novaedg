import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";
import {
  deliverAlertWebhook,
  isAlertWebhookAddressAllowed,
  signAlertWebhookPayload,
  validateAlertWebhookTarget,
  validateAlertWebhookUrl,
  verifyAlertWebhookSignature,
  type AlertWebhookPayload,
} from "./alert-webhook.js";
import { readConfig } from "./config.js";

const payload: AlertWebhookPayload = {
  notificationId: "11111111-1111-4111-8111-111111111111",
  incidentId: "22222222-2222-4222-8222-222222222222",
  kind: "FIRING",
  title: "[CRITICAL] Disk full",
  details: "Signal storage_disk_percent observed 99 (threshold GT 90).",
  scope: "PLATFORM",
  organizationId: null,
  severity: "CRITICAL",
  signal: "storage_disk_percent",
  status: "FIRING",
  escalationLevel: 0,
  occurredAt: "2026-12-13T00:00:00.000Z",
};

test("webhook URL validation requires HTTPS outside test mode", () => {
  assert.equal(
    validateAlertWebhookUrl("https://hooks.example.com/alerts", false),
    "https://hooks.example.com/alerts",
  );
  assert.throws(
    () => validateAlertWebhookUrl("http://hooks.example.com/alerts", false),
    /alert_webhook_url_invalid/,
  );
  assert.equal(
    validateAlertWebhookUrl("http://127.0.0.1:9999/alerts", true),
    "http://127.0.0.1:9999/alerts",
  );
  assert.throws(
    () => validateAlertWebhookUrl("https://user:pass@hooks.example.com/alerts", false),
    /alert_webhook_url_invalid/,
  );
  assert.throws(
    () => validateAlertWebhookUrl("not-a-url", false),
    /alert_webhook_url_invalid/,
  );
});

test("webhook address policy blocks private and metadata targets in production", () => {
  assert.equal(isAlertWebhookAddressAllowed("8.8.8.8", false), true);
  assert.equal(isAlertWebhookAddressAllowed("127.0.0.1", false), false);
  assert.equal(isAlertWebhookAddressAllowed("10.0.0.5", false), false);
  assert.equal(isAlertWebhookAddressAllowed("192.168.1.10", false), false);
  assert.equal(isAlertWebhookAddressAllowed("169.254.169.254", false), false);
  assert.equal(isAlertWebhookAddressAllowed("100.100.100.200", false), false);
  assert.equal(isAlertWebhookAddressAllowed("::1", false), false);
  assert.equal(isAlertWebhookAddressAllowed("fd00:ec2::254", false), false);
  assert.equal(isAlertWebhookAddressAllowed("127.0.0.1", true), true);
  assert.equal(isAlertWebhookAddressAllowed("10.0.0.5", true), true);
  assert.equal(isAlertWebhookAddressAllowed("169.254.169.254", true), false);
  assert.equal(isAlertWebhookAddressAllowed("not-an-ip", true), false);
});

test("webhook target validation resolves DNS and rejects blocked answers", async () => {
  const publicResolver = async () => ["93.184.216.34"];
  assert.equal(
    await validateAlertWebhookTarget("https://hooks.example.com/alerts", false, publicResolver),
    "https://hooks.example.com/alerts",
  );
  await assert.rejects(
    validateAlertWebhookTarget("https://hooks.example.com/alerts", false, async () => ["10.1.2.3"]),
    /alert_webhook_target_blocked/,
  );
  await assert.rejects(
    validateAlertWebhookTarget("https://hooks.example.com/alerts", false, async () => {
      throw new Error("ENOTFOUND");
    }),
    /alert_webhook_dns_failed/,
  );
  // IP literal targets skip DNS entirely.
  assert.equal(
    await validateAlertWebhookTarget("https://8.8.8.8/alerts", false, async () => {
      throw new Error("must not be called");
    }),
    "https://8.8.8.8/alerts",
  );
});

test("webhook HMAC signing verifies and rejects tampering", () => {
  const secret = "test-webhook-secret-at-least-32-chars-long";
  const body = JSON.stringify(payload);
  const signature = signAlertWebhookPayload(secret, body);
  assert.equal(verifyAlertWebhookSignature(secret, body, signature), true);
  assert.equal(verifyAlertWebhookSignature(secret, `${body} `, signature), false);
  assert.equal(verifyAlertWebhookSignature("wrong-secret-wrong-secret-123456", body, signature), false);
  assert.equal(verifyAlertWebhookSignature(secret, body, "abcd"), false);
});

test("webhook delivery posts signed JSON to a local receiver in test mode", async () => {
  const received: { headers: Record<string, string | string[] | undefined>; body: string }[] = [];
  const receiver = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      received.push({
        headers: request.headers,
        body: Buffer.concat(chunks).toString("utf8"),
      });
      response.writeHead(204);
      response.end();
    });
  });
  await new Promise<void>((resolvePromise) => receiver.listen(0, "127.0.0.1", resolvePromise));
  try {
    const { port } = receiver.address() as AddressInfo;
    const secret = "test-webhook-secret-at-least-32-chars-long";
    const result = await deliverAlertWebhook(
      { url: `http://127.0.0.1:${port}/alerts`, secret },
      payload,
      { allowLocal: true },
    );
    assert.equal(result.statusCode, 204);
    assert.equal(received.length, 1);
    const body = received[0]!.body;
    const signatureHeader = received[0]!.headers["x-novaedge-alert-signature"];
    assert.equal(typeof signatureHeader, "string");
    assert.ok((signatureHeader as string).startsWith("sha256="));
    assert.equal(
      verifyAlertWebhookSignature(secret, body, (signatureHeader as string).slice("sha256=".length)),
      true,
    );
    const parsed = JSON.parse(body) as AlertWebhookPayload;
    assert.equal(parsed.notificationId, payload.notificationId);
    assert.equal(parsed.kind, "FIRING");
    assert.equal(parsed.severity, "CRITICAL");
  } finally {
    await new Promise<void>((resolvePromise) => receiver.close(() => resolvePromise()));
  }
});

test("readConfig requires webhook URL and secret together with HTTPS", () => {
  const base = {
    DATABASE_URL: "postgresql://test:test@localhost:5432/novaedge_test",
    JWT_SECRET: "test-only-secret-that-is-at-least-32-bytes",
  };
  assert.throws(
    () => readConfig({ ...base, ALERT_WEBHOOK_URL: "https://hooks.example.com/alerts" }),
    /must be configured together/,
  );
  assert.throws(
    () => readConfig({
      ...base,
      ALERT_WEBHOOK_URL: "http://hooks.example.com/alerts",
      ALERT_WEBHOOK_SECRET: "test-webhook-secret-at-least-32-chars-long",
    }),
    /must use HTTPS/,
  );
  const config = readConfig({
    ...base,
    NODE_ENV: "test",
    ALERT_WEBHOOK_URL: "http://127.0.0.1:9999/alerts",
    ALERT_WEBHOOK_SECRET: "test-webhook-secret-at-least-32-chars-long",
  });
  assert.equal(config.alertWebhookUrl, "http://127.0.0.1:9999/alerts");
  assert.equal(config.alertWebhookSecret, "test-webhook-secret-at-least-32-chars-long");
});
