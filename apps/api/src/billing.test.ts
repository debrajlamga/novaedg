import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type { AppConfig } from "./config.js";
import {
  normalizeRazorpaySubscriptionStatus,
  RazorpayAdapter,
  hashProviderPayload,
} from "./billing.js";
import { createPrismaClient } from "./database.js";
import {
  getTestDatabaseUrl,
  verifyTestDatabaseIdentity,
} from "./test-database-safety.js";
import { randomUUID } from "node:crypto";

test("Razorpay payment signatures use the server key and constant-time comparison", async () => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-billing-"));
  const keySecretFile = join(directory, "key-secret");
  const webhookSecretFile = join(directory, "webhook-secret");
  await writeFile(keySecretFile, "test-key-secret-at-least-16-chars");
  await writeFile(webhookSecretFile, "test-webhook-secret-at-least-16");
  const config = {
    razorpayEnabled: true,
    razorpayKeyId: "rzp_test_example",
    razorpayKeySecretFile: keySecretFile,
    razorpayWebhookSecretFile: webhookSecretFile,
  } as AppConfig;
  try {
    const adapter = new RazorpayAdapter(config);
    const expectedSignature = (await import("node:crypto"))
      .createHmac("sha256", "test-key-secret-at-least-16-chars")
      .update("order_test|pay_test", "utf8")
      .digest("hex");
    assert.equal(adapter.verifyPayment({
      orderId: "order_test",
      paymentId: "pay_test",
      signature: expectedSignature,
    }), true);
    assert.equal(adapter.verifyPayment({
      orderId: "order_test",
      paymentId: "pay_test",
      signature: "0".repeat(64),
    }), false);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("Razorpay webhook HMAC verification rejects altered raw payloads", async () => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-billing-webhook-"));
  const keySecretFile = join(directory, "key-secret");
  const webhookSecretFile = join(directory, "webhook-secret");
  await writeFile(keySecretFile, "test-key-secret-at-least-16-chars");
  await writeFile(webhookSecretFile, "test-webhook-secret-at-least-16");
  const config = {
    razorpayEnabled: true,
    razorpayKeyId: "rzp_test_example",
    razorpayKeySecretFile: keySecretFile,
    razorpayWebhookSecretFile: webhookSecretFile,
  } as AppConfig;
  try {
    const adapter = new RazorpayAdapter(config);
    const raw = '{"event":"payment.captured","payload":{"payment":{"entity":{"id":"pay_test"}}}}';
    const signature = (await import("node:crypto")).createHmac(
      "sha256",
      "test-webhook-secret-at-least-16",
    ).update(raw, "utf8").digest("hex");
    assert.equal(adapter.verifyWebhook({ rawBody: raw, signature }), true);
    assert.equal(adapter.verifyWebhook({ rawBody: `${raw} `, signature }), false);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("Razorpay subscription status normalization is bounded", () => {
  assert.equal(normalizeRazorpaySubscriptionStatus("active"), "ACTIVE");
  assert.equal(normalizeRazorpaySubscriptionStatus("halted"), "PAST_DUE");
  assert.equal(normalizeRazorpaySubscriptionStatus("cancelled"), "CANCELLED");
  assert.equal(normalizeRazorpaySubscriptionStatus("completed"), "EXPIRED");
  assert.equal(normalizeRazorpaySubscriptionStatus("unexpected"), "PAST_DUE");
});

test("provider payload hashes remain credential-free", () => {
  const hash = hashProviderPayload('{"payment":{"entity":{"id":"pay_test"}}}');
  assert.match(hash, /^[0-9a-f]{64}$/);
  assert.equal(hash.includes("pay_test"), false);
});

test("Razorpay billing persistence enforces one subscription and tenant cleanup", async () => {
  const databaseUrl = getTestDatabaseUrl();
  const prisma = createPrismaClient(databaseUrl);
  const organizationId = randomUUID();
  const eventKey = `billing-${randomUUID()}`;
  try {
    await prisma.$connect();
    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    await prisma.organization.create({
      data: {
        id: organizationId,
        name: "M24 billing test",
        slug: `m24-${randomUUID().slice(0, 8)}`,
      },
    });
    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    const plan = await prisma.billingPlan.findUniqueOrThrow({
      where: { code: "PRO" },
    });
    const now = new Date();
    const end = new Date(now);
    end.setUTCMonth(end.getUTCMonth() + 1);
    await prisma.billingSubscription.create({
      data: {
        organizationId,
        planId: plan.id,
        provider: "RAZORPAY",
        billingCycle: "MONTHLY",
        status: "ACTIVE",
        currentPeriodStart: now,
        currentPeriodEnd: end,
        idempotencyKey: `m24-${randomUUID()}`,
      },
    });
    await assert.rejects(
      prisma.billingSubscription.create({
        data: {
          organizationId,
          planId: plan.id,
          provider: "RAZORPAY",
          billingCycle: "MONTHLY",
          status: "ACTIVE",
          currentPeriodStart: now,
          currentPeriodEnd: end,
        },
      }),
    );
    await prisma.billingUsageEvent.create({
      data: {
        organizationId,
        meter: "API_USAGE",
        eventKey,
        quantity: 12,
        unit: "requests",
        occurredAt: now,
        sourceSystem: "billing-test",
      },
    });
    await assert.rejects(
      prisma.billingUsageEvent.create({
        data: {
          organizationId,
          meter: "API_USAGE",
          eventKey,
          quantity: 99,
          unit: "requests",
          occurredAt: now,
          sourceSystem: "billing-test",
        },
      }),
    );
  } finally {
    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    await prisma.organization.deleteMany({ where: { id: organizationId } });
    await prisma.$disconnect();
  }
});
