import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import PDFDocument from "pdfkit";
import { requireSession } from "./auth.js";
import { elevatedOrganizationRoles, requireOrganizationMember } from "./authorization.js";
import {
  createBillingInternalReference,
  hashProviderPayload,
  normalizeRazorpaySubscriptionStatus,
  RazorpayAdapter,
} from "./billing.js";
import { recordAudit, sendApiError } from "./common.js";
import { Prisma, SupportAgentRole } from "./generated/prisma/client.js";

const organizationParams = z.object({ organizationId: z.uuid() });
const planCodeSchema = z.enum(["FREE", "PRO", "BUSINESS", "ENTERPRISE"]);
const billingCycleSchema = z.enum(["MONTHLY", "YEARLY"]);
const idempotencySchema = z.string().trim().min(8).max(128);

const checkoutSchema = z.object({
  planCode: planCodeSchema,
  billingCycle: billingCycleSchema,
  idempotencyKey: idempotencySchema,
}).strict();

const cancelSchema = z.object({
  idempotencyKey: idempotencySchema,
  cancelAtCycleEnd: z.boolean().default(true),
}).strict();

const usageEventSchema = z.object({
  meter: z.enum([
    "CDN_BANDWIDTH",
    "REQUESTS",
    "DNS_QUERIES",
    "PROXY_TRAFFIC",
    "CACHE_USAGE",
    "API_USAGE",
    "DOMAINS",
    "ZONES",
    "STORAGE",
    "OTHER",
  ]),
  eventKey: z.string().trim().min(8).max(128),
  quantity: z.number().finite().positive().max(1e15),
  unit: z.string().trim().min(1).max(32),
  occurredAt: z.iso.datetime().optional(),
  sourceSystem: z.string().trim().min(1).max(80),
  sourceReference: z.string().trim().min(1).max(128).optional(),
}).strict();

const planConfigSchema = z.object({
  active: z.boolean(),
  name: z.string().trim().min(1).max(100).optional(),
  description: z.string().trim().min(1).max(500).optional(),
  currency: z.string().trim().length(3).regex(/^[A-Z]{3}$/).optional(),
  monthlyPriceMinor: z.number().int().nonnegative().max(9_223_372_036_854_775).optional(),
  yearlyPriceMinor: z.number().int().nonnegative().max(9_223_372_036_854_775).optional(),
  trialDays: z.number().int().min(0).max(365).optional(),
  gracePeriodDays: z.number().int().min(0).max(365).optional(),
  entitlements: z.record(z.string(), z.unknown()).optional(),
  limits: z.record(z.string(), z.unknown()).optional(),
  razorpayMonthlyPlanId: z.string().trim().min(1).max(128).nullable().optional(),
  razorpayYearlyPlanId: z.string().trim().min(1).max(128).nullable().optional(),
}).strict();

const refundSchema = z.object({
  transactionId: z.uuid(),
  amountMinor: z.number().int().positive(),
  reasonCode: z.string().trim().min(1).max(80),
}).strict();

async function requireBillingSupportAdmin(
  server: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
) {
  if (request.auth?.kind !== "session") {
    sendApiError(reply, request.id, 401, "session_required", "A user session is required");
    return null;
  }
  const agent = await server.prisma.supportAgent.findUnique({
    where: { userId: request.auth.userId },
    select: { id: true, userId: true, role: true, active: true },
  });
  if (agent?.active && agent.role === SupportAgentRole.ADMIN) return agent;
  const bootstrap = await server.prisma.user.findFirst({
    where: {
      id: request.auth.userId,
      emailVerifiedAt: { not: null },
      email: { in: [...server.appConfig.supportBootstrapAdminEmails] },
    },
    select: { id: true },
  });
  if (bootstrap) return { id: bootstrap.id, userId: bootstrap.id, role: SupportAgentRole.ADMIN };
  sendApiError(reply, request.id, 403, "billing_admin_required", "Billing staff administrator role is required");
  return null;
}

function billingPeriodNow(cycle: "MONTHLY" | "YEARLY", now = new Date()) {
  const end = new Date(now);
  if (cycle === "MONTHLY") end.setUTCMonth(end.getUTCMonth() + 1);
  else end.setUTCFullYear(end.getUTCFullYear() + 1);
  return { start: now, end };
}

export async function registerBillingRoutes(server: FastifyInstance): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.get(
    "/organizations/:organizationId/billing/overview",
    {
      preHandler: requireSession,
      schema: { params: organizationParams, tags: ["Billing"] },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
      );
      if (!member) return;
      const [subscription, plans, intents, invoices, usage] = await Promise.all([
        server.prisma.billingSubscription.findUnique({
          where: { organizationId: request.params.organizationId },
          include: { plan: true },
        }),
        server.prisma.billingPlan.findMany({
          where: { active: true },
          orderBy: { code: "asc" },
          select: {
            code: true,
            name: true,
            description: true,
            currency: true,
            monthlyPriceMinor: true,
            yearlyPriceMinor: true,
            trialDays: true,
            entitlements: true,
            limits: true,
          },
        }),
        server.prisma.billingPaymentIntent.findMany({
          where: { organizationId: request.params.organizationId },
          orderBy: { createdAt: "desc" },
          take: 50,
          select: {
            id: true,
            internalReference: true,
            provider: true,
            amountMinor: true,
            currency: true,
            status: true,
            createdAt: true,
            completedAt: true,
          },
        }),
        server.prisma.billingInvoice.findMany({
          where: { organizationId: request.params.organizationId },
          orderBy: { createdAt: "desc" },
          take: 50,
          select: {
            id: true,
            invoiceNumber: true,
            currency: true,
            subtotalMinor: true,
            taxMinor: true,
            totalMinor: true,
            status: true,
            issuedAt: true,
            dueAt: true,
            paidAt: true,
          },
        }),
        server.prisma.billingUsageAggregate.findMany({
          where: { organizationId: request.params.organizationId },
          orderBy: [{ periodStart: "desc" }, { meter: "asc" }],
          take: 100,
          select: {
            meter: true,
            periodStart: true,
            periodEnd: true,
            quantity: true,
            unit: true,
            finalizedAt: true,
          },
        }),
      ]);
      return reply.send({ subscription, plans, paymentHistory: intents, invoices, usage });
    },
  );

  app.post(
    "/organizations/:organizationId/billing/checkout",
    {
      preHandler: requireSession,
      schema: { params: organizationParams, body: checkoutSchema, tags: ["Billing"] },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      if (!server.appConfig.razorpayEnabled) {
        return sendApiError(reply, request.id, 503, "razorpay_not_configured", "Razorpay is not enabled");
      }
      const plan = await server.prisma.billingPlan.findUnique({
        where: { code: request.body.planCode },
      });
      if (!plan || !plan.active) {
        return sendApiError(reply, request.id, 404, "billing_plan_unavailable", "Billing plan is unavailable");
      }
      if (plan.code === "FREE") {
        return sendApiError(reply, request.id, 400, "free_plan_no_checkout", "Free plan checkout is not required");
      }
      if (plan.currency !== "INR") {
        return sendApiError(reply, request.id, 400, "unsupported_currency", "Razorpay checkout requires the configured INR plan");
      }
      const amountMinor = Number(
        request.body.billingCycle === "MONTHLY"
          ? plan.monthlyPriceMinor
          : plan.yearlyPriceMinor,
      );
      if (!Number.isSafeInteger(amountMinor) || amountMinor <= 0) {
        return sendApiError(reply, request.id, 409, "billing_plan_not_configured", "Paid plan price is not configured");
      }

      let adapter: RazorpayAdapter;
      try {
        adapter = new RazorpayAdapter(server.appConfig);
      } catch (error) {
        return sendApiError(reply, request.id, 503, "razorpay_not_configured",
          error instanceof Error ? error.message : "Razorpay is unavailable");
      }
      const internalReference = createBillingInternalReference("intent");
      const existing = await server.prisma.billingPaymentIntent.findUnique({
        where: {
          organizationId_idempotencyKey: {
            organizationId: request.params.organizationId,
            idempotencyKey: request.body.idempotencyKey,
          },
        },
      });
      if (existing) return reply.send({
        intent: existing,
        checkout: { provider: "RAZORPAY", keyId: server.appConfig.razorpayKeyId },
      });

      let order;
      try {
        order = await adapter.createOrder({
          amountMinor,
          currency: plan.currency,
          receipt: internalReference,
        });
      } catch (error) {
        server.log.warn({
          requestId: request.id,
          errorType: error instanceof Error ? error.name : "UnknownError",
        }, "Razorpay order creation failed");
        return sendApiError(reply, request.id, 502, "billing_provider_unavailable", "Payment provider is unavailable");
      }
      const period = billingPeriodNow(request.body.billingCycle);
      const intent = await server.prisma.$transaction(async (transaction) => {
        const created = await transaction.billingPaymentIntent.create({
          data: {
            organizationId: request.params.organizationId,
            idempotencyKey: request.body.idempotencyKey,
            provider: "RAZORPAY",
            internalReference,
            providerOrderId: order.providerOrderId,
            amountMinor,
            currency: plan.currency,
            expiresAt: new Date(Date.now() + 30 * 60_000),
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.organizationId,
          action: "billing.checkout_created",
          resourceType: "billing_payment_intent",
          resourceId: created.id,
          requestId: request.id,
          metadata: {
            planCode: plan.code,
            billingCycle: request.body.billingCycle,
            provider: "RAZORPAY",
            periodStart: period.start.toISOString(),
          },
        });
        return created;
      });
      return reply.code(201).send({
        intent: {
          id: intent.id,
          internalReference: intent.internalReference,
          providerOrderId: intent.providerOrderId,
          amountMinor: intent.amountMinor,
          currency: intent.currency,
        },
        checkout: {
          provider: "RAZORPAY",
          keyId: server.appConfig.razorpayKeyId,
          orderId: order.providerOrderId,
        },
      });
    },
  );

  app.post(
    "/organizations/:organizationId/billing/subscription/start",
    {
      preHandler: requireSession,
      schema: {
        params: organizationParams,
        body: z.object({
          planCode: planCodeSchema,
          billingCycle: billingCycleSchema,
          idempotencyKey: idempotencySchema,
          totalCount: z.number().int().min(1).max(1200).optional(),
        }).strict(),
        tags: ["Billing"],
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      if (!server.appConfig.razorpayEnabled) {
        return sendApiError(reply, request.id, 503, "razorpay_not_configured", "Razorpay is not enabled");
      }
      const existing = await server.prisma.billingSubscription.findUnique({
        where: { organizationId: request.params.organizationId },
      });
      if (existing) {
        return sendApiError(reply, request.id, 409, "billing_subscription_exists", "A subscription already exists");
      }
      const plan = await server.prisma.billingPlan.findUnique({
        where: { code: request.body.planCode },
      });
      if (!plan || !plan.active || plan.code === "FREE") {
        return sendApiError(reply, request.id, 404, "billing_plan_unavailable", "Paid billing plan is unavailable");
      }
      const providerPlanId = request.body.billingCycle === "MONTHLY"
        ? plan.razorpayMonthlyPlanId
        : plan.razorpayYearlyPlanId;
      if (!providerPlanId) {
        return sendApiError(reply, request.id, 409, "razorpay_plan_not_configured", "Razorpay plan ID is not configured");
      }
      const period = billingPeriodNow(request.body.billingCycle);
      let subscription;
      try {
        subscription = await new RazorpayAdapter(server.appConfig).createSubscription({
          providerPlanId,
          totalCount: request.body.totalCount
            ?? (request.body.billingCycle === "MONTHLY" ? 120 : 10),
          customerNotify: true,
          notes: {
            novaedge_organization_id: request.params.organizationId,
            novaedge_internal_reference: createBillingInternalReference("txn"),
          },
        });
      } catch (error) {
        server.log.warn({
          requestId: request.id,
          errorType: error instanceof Error ? error.name : "UnknownError",
        }, "Razorpay subscription creation failed");
        return sendApiError(reply, request.id, 502, "billing_provider_unavailable", "Payment provider is unavailable");
      }
      const created = await server.prisma.$transaction(async (transaction) => {
        const next = await transaction.billingSubscription.create({
          data: {
            organizationId: request.params.organizationId,
            idempotencyKey: request.body.idempotencyKey,
            planId: plan.id,
            provider: "RAZORPAY",
            billingCycle: request.body.billingCycle,
            status: normalizeRazorpaySubscriptionStatus(subscription.status),
            providerSubscriptionId: subscription.providerSubscriptionId,
            currentPeriodStart: subscription.currentStart
              ? new Date(subscription.currentStart * 1000)
              : period.start,
            currentPeriodEnd: subscription.currentEnd
              ? new Date(subscription.currentEnd * 1000)
              : period.end,
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.organizationId,
          action: "billing.subscription_created",
          resourceType: "billing_subscription",
          resourceId: next.id,
          requestId: request.id,
          metadata: {
            provider: "RAZORPAY",
            billingCycle: request.body.billingCycle,
          },
        });
        return next;
      });
      return reply.code(201).send({
        subscription: created,
        checkoutUrl: subscription.shortUrl,
      });
    },
  );

  app.post(
    "/organizations/:organizationId/billing/verify-payment",
    {
      preHandler: requireSession,
      schema: {
        params: organizationParams,
        body: z.object({
          orderId: z.string().trim().min(1).max(128),
          paymentId: z.string().trim().min(1).max(128),
          signature: z.string().trim().min(1).max(256),
        }).strict(),
        tags: ["Billing"],
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      if (!server.appConfig.razorpayEnabled) {
        return sendApiError(reply, request.id, 503, "razorpay_not_configured", "Razorpay is not enabled");
      }
      const intent = await server.prisma.billingPaymentIntent.findFirst({
        where: {
          organizationId: request.params.organizationId,
          providerOrderId: request.body.orderId,
          status: { in: ["CREATED", "AUTHORIZED", "CAPTURED", "RECONCILED"] },
        },
      });
      if (!intent) return sendApiError(reply, request.id, 404, "billing_intent_not_found", "Billing intent was not found");
      let valid = false;
      try {
        valid = new RazorpayAdapter(server.appConfig).verifyPayment({
          orderId: request.body.orderId,
          paymentId: request.body.paymentId,
          signature: request.body.signature,
        });
      } catch {
        return sendApiError(reply, request.id, 503, "razorpay_not_configured", "Razorpay verification is unavailable");
      }
      if (!valid) return sendApiError(reply, request.id, 400, "invalid_payment_signature", "Payment signature is invalid");

      await server.prisma.$transaction(async (transaction) => {
        await transaction.billingPaymentIntent.updateMany({
          where: { id: intent.id, status: { in: ["CREATED", "AUTHORIZED"] } },
          data: { status: "AUTHORIZED", completedAt: new Date() },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.organizationId,
          action: "billing.payment_signature_verified",
          resourceType: "billing_payment_intent",
          resourceId: intent.id,
          requestId: request.id,
          metadata: { provider: "RAZORPAY" },
        });
      });
      return reply.send({ status: "signature_verified", providerPaymentId: request.body.paymentId });
    },
  );

  app.post(
    "/billing/webhooks/razorpay",
    {
      schema: { tags: ["Billing"] },
    },
    async (request, reply) => {
      const signature = request.headers["x-razorpay-signature"];
      const eventId = request.headers["x-razorpay-event-id"];
      if (typeof signature !== "string" || typeof eventId !== "string" || !request.rawBody) {
        return reply.code(400).send({ error: { code: "invalid_razorpay_webhook" } });
      }
      if (!server.appConfig.razorpayEnabled) {
        return reply.code(503).send({ error: { code: "razorpay_not_configured" } });
      }
      let valid = false;
      try {
        valid = new RazorpayAdapter(server.appConfig).verifyWebhook({
          rawBody: request.rawBody,
          signature,
        });
      } catch {
        return reply.code(503).send({ error: { code: "razorpay_not_configured" } });
      }
      if (!valid) {
        await server.prisma.billingWebhookEvent.upsert({
          where: { provider_eventId: { provider: "RAZORPAY", eventId } },
          create: {
            provider: "RAZORPAY",
            eventId,
            payloadHash: hashProviderPayload(request.rawBody),
            signatureVerified: false,
            status: "REJECTED",
            attemptCount: 1,
          },
          update: {
            attemptCount: { increment: 1 },
            status: "REJECTED",
            signatureVerified: false,
          },
        });
        return reply.code(400).send({ error: { code: "invalid_webhook_signature" } });
      }

      const payloadHash = hashProviderPayload(request.rawBody);
      const existing = await server.prisma.billingWebhookEvent.findUnique({
        where: { provider_eventId: { provider: "RAZORPAY", eventId } },
      });
      if (existing?.status === "PROCESSED") {
        return reply.code(200).send({ status: "already_processed" });
      }
      const received = await server.prisma.billingWebhookEvent.upsert({
        where: { provider_eventId: { provider: "RAZORPAY", eventId } },
        create: {
          provider: "RAZORPAY",
          eventId,
          payloadHash,
          signatureVerified: true,
          status: "VERIFIED",
          attemptCount: 1,
        },
        update: {
          payloadHash,
          signatureVerified: true,
          status: "VERIFIED",
          attemptCount: { increment: 1 },
        },
      });

      let payload: unknown;
      try {
        payload = JSON.parse(request.rawBody);
      } catch {
        await server.prisma.billingWebhookEvent.update({
          where: { id: received.id },
          data: { status: "FAILED", lastErrorCode: "invalid_payload" },
        });
        return reply.code(400).send({ error: { code: "invalid_payload" } });
      }
      const obj = payload as {
        event?: string;
        payload?: {
          payment?: { entity?: {
            id?: string;
            order_id?: string;
            amount?: number;
            currency?: string;
            status?: string;
          } };
          subscription?: { entity?: {
            id?: string;
            status?: string;
            current_start?: number;
            current_end?: number;
          } };
          refund?: { entity?: {
            id?: string;
            payment_id?: string;
            amount?: number;
            currency?: string;
            status?: string;
          } };
        };
      };

      try {
        await server.prisma.$transaction(async (transaction) => {
          const payment = obj.payload?.payment?.entity;
          if (payment?.order_id) {
            const intent = await transaction.billingPaymentIntent.findFirst({
              where: { providerOrderId: payment.order_id },
            });
            if (intent) {
              const captured = obj.event === "payment.captured";
              const failed = obj.event === "payment.failed";
              await transaction.billingPaymentIntent.updateMany({
                where: {
                  id: intent.id,
                  status: captured
                    ? { in: ["CREATED", "AUTHORIZED", "CAPTURED"] }
                    : { in: ["CREATED", "AUTHORIZED"] },
                },
                data: captured
                  ? { status: "CAPTURED", completedAt: new Date() }
                  : failed
                    ? { status: "FAILED", completedAt: new Date() }
                    : {},
              });
              if (payment.id) {
                await transaction.billingTransaction.upsert({
                  where: {
                    provider_providerTransactionId: {
                      provider: "RAZORPAY",
                      providerTransactionId: payment.id,
                    },
                  },
                  create: {
                    organizationId: intent.organizationId,
                    intentId: intent.id,
                    subscriptionId: intent.subscriptionId,
                    provider: "RAZORPAY",
                    providerTransactionId: payment.id,
                    internalReference: createBillingInternalReference("txn"),
                    transactionType: "PAYMENT",
                    status: captured ? "SUCCEEDED" : failed ? "FAILED" : "PENDING",
                    amountMinor: Number.isSafeInteger(payment.amount) ? payment.amount! : Number(intent.amountMinor),
                    currency: payment.currency ?? intent.currency,
                    providerPayloadHash: payloadHash,
                  },
                  update: {
                    status: captured ? "SUCCEEDED" : failed ? "FAILED" : "PENDING",
                    providerPayloadHash: payloadHash,
                  },
                });
              }
            }
          }

          const subscription = obj.payload?.subscription?.entity;
          if (subscription?.id) {
            const local = await transaction.billingSubscription.findFirst({
              where: { providerSubscriptionId: subscription.id },
            });
            if (local) {
              await transaction.billingSubscription.update({
                where: { id: local.id },
                data: {
                  status: normalizeRazorpaySubscriptionStatus(subscription.status ?? ""),
                  currentPeriodStart: subscription.current_start
                    ? new Date(subscription.current_start * 1000)
                    : local.currentPeriodStart,
                  currentPeriodEnd: subscription.current_end
                    ? new Date(subscription.current_end * 1000)
                    : local.currentPeriodEnd,
                },
              });
            }
          }

          const refund = obj.payload?.refund?.entity;
          if (refund?.id) {
            const transactionRow = refund.payment_id
              ? await transaction.billingTransaction.findUnique({
                  where: {
                    provider_providerTransactionId: {
                      provider: "RAZORPAY",
                      providerTransactionId: refund.payment_id,
                    },
                  },
                })
              : null;
            if (transactionRow) {
              await transaction.billingRefund.upsert({
                where: {
                  provider_providerRefundId: {
                    provider: "RAZORPAY",
                    providerRefundId: refund.id,
                  },
                },
                create: {
                  organizationId: transactionRow.organizationId,
                  transactionId: transactionRow.id,
                  subscriptionId: transactionRow.subscriptionId,
                  provider: "RAZORPAY",
                  providerRefundId: refund.id,
                  internalReference: createBillingInternalReference("refund"),
                  amountMinor: Number(refund.amount ?? 0),
                  currency: refund.currency ?? transactionRow.currency,
                  status: refund.status === "processed" ? "SUCCEEDED" : "PROCESSING",
                  reasonCode: "provider_webhook",
                  providerPayloadHash: payloadHash,
                  processedAt: refund.status === "processed" ? new Date() : null,
                },
                update: {
                  status: refund.status === "processed" ? "SUCCEEDED" : "PROCESSING",
                  providerPayloadHash: payloadHash,
                  processedAt: refund.status === "processed" ? new Date() : null,
                },
              });
              if (refund.status === "processed") {
                await transaction.billingTransaction.update({
                  where: { id: transactionRow.id },
                  data: { status: "REFUND_PENDING", reconciledAt: null },
                });
              }
            }
          }
        });
        await server.prisma.billingWebhookEvent.update({
          where: { id: received.id },
          data: { status: "PROCESSED", processedAt: new Date() },
        });
        return reply.code(200).send({ status: "processed" });
      } catch (error) {
        await server.prisma.billingWebhookEvent.update({
          where: { id: received.id },
          data: {
            status: "FAILED",
            lastErrorCode: error instanceof Error ? error.name.slice(0, 80) : "processing_failed",
          },
        });
        return reply.code(500).send({ error: { code: "webhook_processing_failed" } });
      }
    },
  );

  app.post(
    "/organizations/:organizationId/billing/usage-events",
    {
      preHandler: requireSession,
      schema: { params: organizationParams, body: usageEventSchema, tags: ["Billing"] },
    },
    async (request, reply) => {
      const admin = await requireBillingSupportAdmin(server, request, reply);
      if (!admin) return;
      const occurredAt = request.body.occurredAt
        ? new Date(request.body.occurredAt)
        : new Date();
      const event = await server.prisma.$transaction(async (transaction) => {
        const created = await transaction.billingUsageEvent.create({
          data: {
            organizationId: request.params.organizationId,
            meter: request.body.meter,
            eventKey: request.body.eventKey,
            quantity: request.body.quantity,
            unit: request.body.unit,
            occurredAt,
            sourceSystem: request.body.sourceSystem,
            sourceReference: request.body.sourceReference ?? null,
          },
        });
        await recordAudit(transaction, {
          actorId: admin.userId,
          organizationId: request.params.organizationId,
          action: "billing_usage.event_recorded",
          resourceType: "billing_usage_event",
          resourceId: created.id,
          requestId: request.id,
          metadata: { meter: created.meter, sourceSystem: created.sourceSystem },
        });
        return created;
      });
      return reply.code(201).send({ usageEventId: event.id });
    },
  );

  app.post(
    "/organizations/:organizationId/billing/usage-aggregate",
    {
      preHandler: requireSession,
      schema: {
        params: organizationParams,
        body: z.object({
          meter: z.enum([
            "CDN_BANDWIDTH", "REQUESTS", "DNS_QUERIES", "PROXY_TRAFFIC",
            "CACHE_USAGE", "API_USAGE", "DOMAINS", "ZONES", "STORAGE", "OTHER",
          ]),
          periodStart: z.iso.datetime(),
          periodEnd: z.iso.datetime(),
        }).strict(),
        tags: ["Billing"],
      },
    },
    async (request, reply) => {
      const admin = await requireBillingSupportAdmin(server, request, reply);
      if (!admin) return;
      const periodStart = new Date(request.body.periodStart);
      const periodEnd = new Date(request.body.periodEnd);
      if (periodEnd <= periodStart) {
        return sendApiError(reply, request.id, 400, "invalid_usage_period", "Usage period is invalid");
      }
      const events = await server.prisma.billingUsageEvent.findMany({
        where: {
          organizationId: request.params.organizationId,
          meter: request.body.meter,
          occurredAt: { gte: periodStart, lt: periodEnd },
        },
        select: { quantity: true, unit: true },
      });
      if (events.length === 0) {
        return sendApiError(reply, request.id, 404, "usage_events_not_found", "No usage events exist for the period");
      }
      const unit = events.find((event) => event.unit)?.unit ?? "unit";
      const quantity = events.reduce((sum, event) => sum + Number(event.quantity), 0);
      const aggregate = await server.prisma.billingUsageAggregate.upsert({
        where: {
          organizationId_meter_periodStart_periodEnd: {
            organizationId: request.params.organizationId,
            meter: request.body.meter,
            periodStart,
            periodEnd,
          },
        },
        create: {
          organizationId: request.params.organizationId,
          meter: request.body.meter,
          periodStart,
          periodEnd,
          quantity,
          unit,
        },
        update: { quantity, unit },
      });
      await server.prisma.$transaction(async (transaction) => {
        await recordAudit(transaction, {
          actorId: admin.userId,
          organizationId: request.params.organizationId,
          action: "billing_usage.aggregate_created",
          resourceType: "billing_usage_aggregate",
          resourceId: aggregate.id,
          requestId: request.id,
          metadata: { meter: aggregate.meter, periodStart: periodStart.toISOString(), periodEnd: periodEnd.toISOString() },
        });
      });
      return reply.send({ aggregate });
    },
  );

  app.post(
    "/organizations/:organizationId/billing/invoices",
    {
      preHandler: requireSession,
      schema: {
        params: organizationParams,
        body: z.object({
          subtotalMinor: z.number().int().nonnegative(),
          currency: z.string().trim().length(3).regex(/^[A-Z]{3}$/),
          billingName: z.string().trim().min(1).max(200).optional(),
          billingAddress: z.record(z.string(), z.unknown()).optional(),
          taxMinor: z.number().int().nonnegative().default(0),
          taxDetails: z.record(z.string(), z.unknown()).optional(),
          dueAt: z.iso.datetime().optional(),
        }).strict(),
        tags: ["Billing"],
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const totalMinor = request.body.subtotalMinor + request.body.taxMinor;
      const invoiceNumber = `NE-${new Date().getUTCFullYear()}-${createBillingInternalReference("invoice").slice(-12).toUpperCase()}`;
      const invoice = await server.prisma.$transaction(async (transaction) => {
        const created = await transaction.billingInvoice.create({
          data: {
            organizationId: request.params.organizationId,
            invoiceNumber,
            currency: request.body.currency,
            subtotalMinor: request.body.subtotalMinor,
            taxMinor: request.body.taxMinor,
            totalMinor,
            status: "ISSUED",
            issuedAt: new Date(),
            dueAt: request.body.dueAt ? new Date(request.body.dueAt) : null,
            billingName: request.body.billingName ?? null,
            ...(request.body.billingAddress
              ? { billingAddressJson: request.body.billingAddress as Prisma.InputJsonObject }
              : {}),
            ...(request.body.taxDetails
              ? { taxDetailsJson: request.body.taxDetails as Prisma.InputJsonObject }
              : {}),
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.organizationId,
          action: "billing.invoice_generated",
          resourceType: "billing_invoice",
          resourceId: created.id,
          requestId: request.id,
          metadata: { invoiceNumber: created.invoiceNumber, currency: created.currency },
        });
        return created;
      });
      return reply.code(201).send({ invoice });
    },
  );

  app.get(
    "/organizations/:organizationId/billing/invoices/:invoiceId/pdf",
    {
      preHandler: requireSession,
      schema: {
        params: organizationParams.extend({ invoiceId: z.uuid() }),
        tags: ["Billing"],
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const invoice = await server.prisma.billingInvoice.findFirst({
        where: {
          id: request.params.invoiceId,
          organizationId: request.params.organizationId,
        },
      });
      if (!invoice) return sendApiError(reply, request.id, 404, "billing_invoice_not_found", "Invoice was not found");
      const chunks: Buffer[] = [];
      const pdf = new PDFDocument({ size: "A4", margin: 50 });
      pdf.on("data", (chunk: Buffer) => chunks.push(chunk));
      pdf.fontSize(20).text("NOVAEDGE Invoice", { align: "left"});
      pdf.moveDown();
      pdf.fontSize(11).text(`Invoice number: ${invoice.invoiceNumber}`);
      pdf.text(`Status: ${invoice.status}`);
      pdf.text(`Currency: ${invoice.currency}`);
      pdf.text(`Subtotal: ${(Number(invoice.subtotalMinor) / 100).toFixed(2)}`);
      pdf.text(`Tax: ${(Number(invoice.taxMinor) / 100).toFixed(2)}`);
      pdf.text(`Total: ${(Number(invoice.totalMinor) / 100).toFixed(2)}`);
      if (invoice.billingName) pdf.text(`Billing name: ${invoice.billingName}`);
      if (invoice.dueAt) pdf.text(`Due: ${invoice.dueAt.toISOString()}`);
      pdf.end();
      await new Promise<void>((resolve) => pdf.on("end", resolve));
      return reply
        .header("Content-Type", "application/pdf")
        .header("Content-Disposition", `inline; filename="${invoice.invoiceNumber}.pdf"`)
        .send(Buffer.concat(chunks));
    },
  );

  app.post(
    "/organizations/:organizationId/billing/cancel",
    {
      preHandler: requireSession,
      schema: { params: organizationParams, body: cancelSchema, tags: ["Billing"] },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const subscription = await server.prisma.billingSubscription.findUnique({
        where: { organizationId: request.params.organizationId },
      });
      if (!subscription) return sendApiError(reply, request.id, 404, "billing_subscription_not_found", "Subscription was not found");
      if (!server.appConfig.razorpayEnabled) {
        return sendApiError(reply, request.id, 503, "razorpay_not_configured", "Razorpay is not enabled");
      }
      if (!subscription.providerSubscriptionId) {
        return sendApiError(reply, request.id, 409, "provider_subscription_missing", "Razorpay subscription ID is missing");
      }
      let canceled;
      try {
        canceled = await new RazorpayAdapter(server.appConfig).cancelSubscription({
          providerSubscriptionId: subscription.providerSubscriptionId,
          cancelAtCycleEnd: request.body.cancelAtCycleEnd,
        });
      } catch {
        return sendApiError(reply, request.id, 502, "billing_provider_unavailable", "Payment provider is unavailable");
      }
      const updated = await server.prisma.$transaction(async (transaction) => {
        const next = await transaction.billingSubscription.update({
          where: { id: subscription.id },
          data: {
            status: canceled.status === "cancelled" ? "CANCELLED" : "ACTIVE",
            cancelAt: request.body.cancelAtCycleEnd ? subscription.currentPeriodEnd : new Date(),
            cancelledAt: request.body.cancelAtCycleEnd ? null : new Date(),
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.organizationId,
          action: "billing.subscription_cancelled",
          resourceType: "billing_subscription",
          resourceId: subscription.id,
          requestId: request.id,
          metadata: { provider: "RAZORPAY", cancelAtCycleEnd: request.body.cancelAtCycleEnd },
        });
        return next;
      });
      return reply.send({ subscription: updated });
    },
  );

  app.get(
    "/admin/billing/subscriptions",
    { preHandler: requireSession, schema: { tags: ["Billing"] } },
    async (request, reply) => {
      const admin = await requireBillingSupportAdmin(server, request, reply);
      if (!admin) return;
      const subscriptions = await server.prisma.billingSubscription.findMany({
        orderBy: { updatedAt: "desc" },
        take: 200,
        include: { organization: { select: { id: true, name: true, slug: true } }, plan: true },
      });
      return reply.send({ subscriptions });
    },
  );

  app.patch(
    "/admin/billing/subscriptions/:subscriptionId",
    {
      preHandler: requireSession,
      schema: {
        params: z.object({ subscriptionId: z.uuid() }),
        body: z.object({
          action: z.enum(["suspend", "reactivate"]),
          reasonCode: z.string().trim().min(1).max(80),
        }).strict(),
        tags: ["Billing"],
      },
    },
    async (request, reply) => {
      const admin = await requireBillingSupportAdmin(server, request, reply);
      if (!admin) return;
      const subscription = await server.prisma.billingSubscription.findUnique({
        where: { id: request.params.subscriptionId },
      });
      if (!subscription) return sendApiError(reply, request.id, 404, "billing_subscription_not_found", "Subscription was not found");
      const now = new Date();
      const updated = await server.prisma.$transaction(async (transaction) => {
        const next = await transaction.billingSubscription.update({
          where: { id: subscription.id },
          data: request.body.action === "suspend"
            ? { status: "SUSPENDED", suspendedAt: now }
            : { status: "ACTIVE", suspendedAt: null, reactivatedAt: now },
        });
        await recordAudit(transaction, {
          actorId: admin.userId,
          organizationId: subscription.organizationId,
          action: `billing.subscription_${request.body.action}d`,
          resourceType: "billing_subscription",
          resourceId: subscription.id,
          requestId: request.id,
          metadata: { reasonCode: request.body.reasonCode },
        });
        return next;
      });
      return reply.send({ subscription: updated });
    },
  );

  app.put(
    "/admin/billing/plans/:code",
    {
      preHandler: requireSession,
      schema: {
        params: z.object({ code: planCodeSchema }),
        body: planConfigSchema,
        tags: ["Billing"],
      },
    },
    async (request, reply) => {
      const admin = await requireBillingSupportAdmin(server, request, reply);
      if (!admin) return;
      const plan = await server.prisma.billingPlan.findUnique({
        where: { code: request.params.code },
      });
      if (!plan) return sendApiError(reply, request.id, 404, "billing_plan_not_found", "Billing plan was not found");
      const updated = await server.prisma.$transaction(async (transaction) => {
        const next = await transaction.billingPlan.update({
          where: { id: plan.id },
          data: {
            active: request.body.active,
            ...(request.body.name ? { name: request.body.name } : {}),
            ...(request.body.description ? { description: request.body.description } : {}),
            ...(request.body.currency ? { currency: request.body.currency } : {}),
            ...(request.body.monthlyPriceMinor !== undefined ? { monthlyPriceMinor: request.body.monthlyPriceMinor } : {}),
            ...(request.body.yearlyPriceMinor !== undefined ? { yearlyPriceMinor: request.body.yearlyPriceMinor } : {}),
            ...(request.body.trialDays !== undefined ? { trialDays: request.body.trialDays } : {}),
            ...(request.body.gracePeriodDays !== undefined ? { gracePeriodDays: request.body.gracePeriodDays } : {}),
            ...(request.body.entitlements
              ? { entitlements: request.body.entitlements as Prisma.InputJsonObject }
              : {}),
            ...(request.body.limits
              ? { limits: request.body.limits as Prisma.InputJsonObject }
              : {}),
            ...(request.body.razorpayMonthlyPlanId !== undefined ? { razorpayMonthlyPlanId: request.body.razorpayMonthlyPlanId } : {}),
            ...(request.body.razorpayYearlyPlanId !== undefined ? { razorpayYearlyPlanId: request.body.razorpayYearlyPlanId } : {}),
          },
        });
        await recordAudit(transaction, {
          actorId: admin.userId,
          action: "billing.plan_configured",
          resourceType: "billing_plan",
          resourceId: plan.id,
          requestId: request.id,
          metadata: { code: plan.code, active: next.active },
        });
        return next;
      });
      return reply.send({ plan: updated });
    },
  );

  app.post(
    "/admin/billing/refunds",
    {
      preHandler: requireSession,
      schema: { body: refundSchema, tags: ["Billing"] },
    },
    async (request, reply) => {
      const admin = await requireBillingSupportAdmin(server, request, reply);
      if (!admin) return;
      const transactionRow = await server.prisma.billingTransaction.findUnique({
        where: { id: request.body.transactionId },
      });
      if (!transactionRow) return sendApiError(reply, request.id, 404, "billing_transaction_not_found", "Billing transaction was not found");
      if (transactionRow.provider !== "RAZORPAY" || !transactionRow.providerTransactionId) {
        return sendApiError(reply, request.id, 409, "refund_provider_unavailable", "Refund initiation is unavailable for this transaction");
      }
      if (request.body.amountMinor > Number(transactionRow.amountMinor)) {
        return sendApiError(reply, request.id, 400, "refund_amount_exceeds_transaction", "Refund amount exceeds the transaction");
      }
      if (!server.appConfig.razorpayEnabled) {
        return sendApiError(reply, request.id, 503, "razorpay_not_configured", "Razorpay is not enabled");
      }
      let providerRefund;
      try {
        providerRefund = await new RazorpayAdapter(server.appConfig).refundPayment({
          providerPaymentId: transactionRow.providerTransactionId,
          amountMinor: request.body.amountMinor,
        });
      } catch {
        return sendApiError(reply, request.id, 502, "billing_provider_unavailable", "Payment provider is unavailable");
      }
      const refund = await server.prisma.$transaction(async (transaction) => {
        const created = await transaction.billingRefund.create({
          data: {
            organizationId: transactionRow.organizationId,
            transactionId: transactionRow.id,
            subscriptionId: transactionRow.subscriptionId,
            provider: "RAZORPAY",
            providerRefundId: providerRefund.providerRefundId,
            internalReference: createBillingInternalReference("refund"),
            amountMinor: request.body.amountMinor,
            currency: transactionRow.currency,
            status: "PROCESSING",
            reasonCode: request.body.reasonCode,
            requestedById: admin.userId,
          },
        });
        await transaction.billingTransaction.update({
          where: { id: transactionRow.id },
          data: { status: "REFUND_PENDING" },
        });
        await recordAudit(transaction, {
          actorId: admin.userId,
          organizationId: transactionRow.organizationId,
          action: "billing.refund_requested",
          resourceType: "billing_refund",
          resourceId: created.id,
          requestId: request.id,
          metadata: { providerRefundId: providerRefund.providerRefundId, reasonCode: request.body.reasonCode },
        });
        return created;
      });
      return reply.code(201).send({ refund });
    },
  );

}
