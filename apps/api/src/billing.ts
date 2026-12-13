import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import type { AppConfig } from "./config.js";
import type {
  BillingProvider,
  BillingSubscriptionStatus,
} from "./generated/prisma/client.js";

import Razorpay from "razorpay";

export interface BillingProviderAdapter {
  readonly provider: BillingProvider;
  createOrder(input: {
    readonly amountMinor: number;
    readonly currency: string;
    readonly receipt: string;
  }): Promise<{ readonly providerOrderId: string }>;
  verifyPayment(input: {
    readonly orderId: string;
    readonly paymentId: string;
    readonly signature: string;
  }): boolean;
  verifyWebhook(input: {
    readonly rawBody: string;
    readonly signature: string;
  }): boolean;
  createSubscription(input: {
    readonly providerPlanId: string;
    readonly totalCount: number;
    readonly customerNotify: boolean;
    readonly startAt?: number;
    readonly notes: Record<string, string>;
  }): Promise<{
    readonly providerSubscriptionId: string;
    readonly shortUrl: string | null;
    readonly status: string;
    readonly currentStart: number | null;
    readonly currentEnd: number | null;
    readonly chargeAt: number | null;
  }>;
  cancelSubscription(input: {
    readonly providerSubscriptionId: string;
    readonly cancelAtCycleEnd: boolean;
  }): Promise<{ readonly status: string }>;
  fetchSubscription(providerSubscriptionId: string): Promise<{
    readonly status: string;
    readonly currentStart: number | null;
    readonly currentEnd: number | null;
    readonly chargeAt: number | null;
  }>;
  fetchPayment(providerPaymentId: string): Promise<{
    readonly providerPaymentId: string;
    readonly status: string;
    readonly amountMinor: number;
    readonly currency: string;
  }>;
  refundPayment(input: {
    readonly providerPaymentId: string;
    readonly amountMinor: number;
  }): Promise<{
    readonly providerRefundId: string;
    readonly status: string;
    readonly amountMinor: number;
  }>;
}

function readProtectedSecret(path: string | null, label: string): string {
  if (!path) throw new Error(`${label} is not configured`);
  let secret: string;
  try {
    secret = readFileSync(path, "utf8").trim();
  } catch {
    throw new Error(`${label} could not be read`);
  }
  if (secret.length < 16 || secret.length > 4096) {
    throw new Error(`${label} has an invalid protected value`);
  }
  return secret;
}

export function normalizeRazorpaySubscriptionStatus(status: string): BillingSubscriptionStatus {
  switch (status) {
    case "authenticated":
    case "active":
      return "ACTIVE";
    case "pending":
    case "halted":
      return "PAST_DUE";
    case "cancelled":
      return "CANCELLED";
    case "completed":
    case "expired":
      return "EXPIRED";
    default:
      return "PAST_DUE";
  }
}

export class RazorpayAdapter implements BillingProviderAdapter {
  readonly provider = "RAZORPAY" as const;
  private readonly client: InstanceType<typeof Razorpay>;
  private readonly keySecret: string;
  private readonly webhookSecret: string;

  constructor(private readonly config: AppConfig) {
    if (
      !config.razorpayEnabled ||
      !config.razorpayKeyId
    ) {
      throw new Error("Razorpay is not enabled");
    }
    this.keySecret = readProtectedSecret(
      config.razorpayKeySecretFile,
      "Razorpay key secret",
    );
    this.webhookSecret = readProtectedSecret(
      config.razorpayWebhookSecretFile,
      "Razorpay webhook secret",
    );
    this.client = new Razorpay({
      key_id: config.razorpayKeyId,
      key_secret: this.keySecret,
    });
  }

  async createOrder(input: {
    readonly amountMinor: number;
    readonly currency: string;
    readonly receipt: string;
  }) {
    const order = await this.client.orders.create({
      amount: input.amountMinor,
      currency: input.currency,
      receipt: input.receipt,
      payment_capture: true,
      notes: { novaedge_internal_reference: input.receipt },
    });
    if (!order.id) throw new Error("Razorpay did not return an order ID");
    return { providerOrderId: order.id };
  }

  verifyPayment(input: {
    readonly orderId: string;
    readonly paymentId: string;
    readonly signature: string;
  }): boolean {
    const expected = createHmac("sha256", this.keySecret)
      .update(`${input.orderId}|${input.paymentId}`, "utf8")
      .digest();
    const received = Buffer.from(input.signature, "hex");
    return received.length === expected.length && timingSafeEqual(received, expected);
  }

  verifyWebhook(input: {
    readonly rawBody: string;
    readonly signature: string;
  }): boolean {
    return Razorpay.validateWebhookSignature(
      input.rawBody,
      input.signature,
      this.webhookSecret,
    );
  }

  async createSubscription(input: {
    readonly providerPlanId: string;
    readonly totalCount: number;
    readonly customerNotify: boolean;
    readonly startAt?: number;
    readonly notes: Record<string, string>;
  }) {
    const subscription = await this.client.subscriptions.create({
      plan_id: input.providerPlanId,
      total_count: input.totalCount,
      customer_notify: input.customerNotify ? 1 : 0,
      ...(input.startAt ? { start_at: input.startAt } : {}),
      notes: input.notes,
    });
    void normalizeRazorpaySubscriptionStatus(subscription.status);
    return {
      providerSubscriptionId: subscription.id,
      shortUrl: typeof subscription.short_url === "string"
        ? subscription.short_url
        : null,
      status: subscription.status,
      currentStart: subscription.current_start ?? null,
      currentEnd: subscription.current_end ?? null,
      chargeAt: subscription.charge_at ?? null,
    };
  }

  async cancelSubscription(input: {
    readonly providerSubscriptionId: string;
    readonly cancelAtCycleEnd: boolean;
  }) {
    const subscription = await this.client.subscriptions.cancel(
      input.providerSubscriptionId,
      input.cancelAtCycleEnd,
    );
    return { status: subscription.status };
  }

  async fetchSubscription(providerSubscriptionId: string) {
    const subscription = await this.client.subscriptions.fetch(providerSubscriptionId);
    return {
      status: subscription.status,
      currentStart: subscription.current_start ?? null,
      currentEnd: subscription.current_end ?? null,
      chargeAt: subscription.charge_at ?? null,
    };
  }

  async fetchPayment(providerPaymentId: string) {
    const payment = await this.client.payments.fetch(providerPaymentId);
    return {
      providerPaymentId: payment.id,
      status: payment.status,
      amountMinor: Number(payment.amount),
      currency: payment.currency,
    };
  }

  async refundPayment(input: {
    readonly providerPaymentId: string;
    readonly amountMinor: number;
  }) {
    const refund = await this.client.payments.refund(
      input.providerPaymentId,
      { amount: input.amountMinor },
    );
    return {
      providerRefundId: refund.id,
      status: refund.status,
      amountMinor: Number(refund.amount),
    };
  }
}

export function hashProviderPayload(rawBody: string): string {
  return createHash("sha256").update(rawBody, "utf8").digest("hex");
}

export function createBillingInternalReference(prefix: "intent" | "txn" | "refund" | "invoice"): string {
  const suffix = randomBytes(12).toString("hex");
  return `ne_${prefix}_${suffix}`;
}

export function normalizeRazorpayPaymentStatus(status: string):
  "PENDING" | "SUCCEEDED" | "FAILED" | "REFUND_PENDING" | "REFUNDED" | "RECONCILED" {
  switch (status) {
    case "captured":
    case "authorized":
      return "SUCCEEDED";
    case "failed":
      return "FAILED";
    default:
      return "PENDING";
  }
}
