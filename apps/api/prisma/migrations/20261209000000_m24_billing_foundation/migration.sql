CREATE TYPE "BillingPlanCode" AS ENUM ('FREE', 'PRO', 'BUSINESS', 'ENTERPRISE');
CREATE TYPE "BillingProvider" AS ENUM ('RAZORPAY');
CREATE TYPE "BillingCycle" AS ENUM ('MONTHLY', 'YEARLY');
CREATE TYPE "BillingSubscriptionStatus" AS ENUM ('TRIALING', 'ACTIVE', 'PAST_DUE', 'GRACE', 'CANCELLED', 'SUSPENDED', 'EXPIRED');
CREATE TYPE "BillingPaymentStatus" AS ENUM ('CREATED', 'AUTHORIZED', 'CAPTURED', 'FAILED', 'CANCELLED', 'EXPIRED', 'RECONCILED');
CREATE TYPE "BillingTransactionStatus" AS ENUM ('PENDING', 'SUCCEEDED', 'FAILED', 'REFUND_PENDING', 'REFUNDED', 'RECONCILED');
CREATE TYPE "BillingRefundStatus" AS ENUM ('REQUESTED', 'PROCESSING', 'SUCCEEDED', 'FAILED', 'REJECTED');
CREATE TYPE "BillingInvoiceStatus" AS ENUM ('DRAFT', 'ISSUED', 'PAID', 'PARTIAL', 'VOID', 'CREDITED');
CREATE TYPE "BillingWebhookStatus" AS ENUM ('RECEIVED', 'VERIFIED', 'PROCESSED', 'IGNORED', 'FAILED', 'REJECTED');
CREATE TYPE "BillingUsageMeter" AS ENUM ('CDN_BANDWIDTH', 'REQUESTS', 'DNS_QUERIES', 'PROXY_TRAFFIC', 'CACHE_USAGE', 'API_USAGE', 'DOMAINS', 'ZONES', 'STORAGE', 'OTHER');

CREATE TABLE "BillingPlan" (
  "id" UUID NOT NULL,
  "code" "BillingPlanCode" NOT NULL,
  "name" VARCHAR(100) NOT NULL,
  "description" VARCHAR(500) NOT NULL,
  "active" BOOLEAN NOT NULL DEFAULT true,
  "currency" CHAR(3) NOT NULL DEFAULT 'INR',
  "monthlyPriceMinor" BIGINT NOT NULL DEFAULT 0,
  "yearlyPriceMinor" BIGINT NOT NULL DEFAULT 0,
  "trialDays" INTEGER NOT NULL DEFAULT 0,
  "gracePeriodDays" INTEGER NOT NULL DEFAULT 7,
  "entitlements" JSONB NOT NULL,
  "limits" JSONB NOT NULL,
  "razorpayMonthlyPlanId" VARCHAR(128),
  "razorpayYearlyPlanId" VARCHAR(128),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "BillingPlan_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "BillingPlan_code_key" ON "BillingPlan"("code");
CREATE INDEX "BillingPlan_active_code_idx" ON "BillingPlan"("active", "code");

CREATE TABLE "BillingSubscription" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "idempotencyKey" VARCHAR(128),
  "planId" UUID NOT NULL,
  "provider" "BillingProvider" NOT NULL,
  "billingCycle" "BillingCycle" NOT NULL,
  "status" "BillingSubscriptionStatus" NOT NULL DEFAULT 'ACTIVE',
  "providerSubscriptionId" VARCHAR(128),
  "providerCustomerId" VARCHAR(128),
  "currentPeriodStart" TIMESTAMPTZ(6) NOT NULL,
  "currentPeriodEnd" TIMESTAMPTZ(6) NOT NULL,
  "trialEndAt" TIMESTAMPTZ(6),
  "graceEndsAt" TIMESTAMPTZ(6),
  "cancelAt" TIMESTAMPTZ(6),
  "cancelledAt" TIMESTAMPTZ(6),
  "suspendedAt" TIMESTAMPTZ(6),
  "reactivatedAt" TIMESTAMPTZ(6),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "BillingSubscription_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "BillingSubscription_organizationId_key" ON "BillingSubscription"("organizationId");
CREATE UNIQUE INDEX "BillingSubscription_organizationId_idempotencyKey_key"
  ON "BillingSubscription"("organizationId", "idempotencyKey");
CREATE INDEX "BillingSubscription_provider_status_idx" ON "BillingSubscription"("provider", "status");
CREATE INDEX "BillingSubscription_status_currentPeriodEnd_idx" ON "BillingSubscription"("status", "currentPeriodEnd");
CREATE INDEX "BillingSubscription_providerSubscriptionId_idx" ON "BillingSubscription"("providerSubscriptionId");
ALTER TABLE "BillingSubscription"
  ADD CONSTRAINT "BillingSubscription_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  ADD CONSTRAINT "BillingSubscription_planId_fkey"
  FOREIGN KEY ("planId") REFERENCES "BillingPlan"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

CREATE TABLE "BillingPaymentIntent" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "subscriptionId" UUID,
  "provider" "BillingProvider" NOT NULL,
  "internalReference" VARCHAR(128) NOT NULL,
  "providerOrderId" VARCHAR(128),
  "providerReference" VARCHAR(128),
  "amountMinor" BIGINT NOT NULL,
  "currency" CHAR(3) NOT NULL,
  "status" "BillingPaymentStatus" NOT NULL DEFAULT 'CREATED',
  "expiresAt" TIMESTAMPTZ(6) NOT NULL,
  "completedAt" TIMESTAMPTZ(6),
  "idempotencyKey" VARCHAR(128) NOT NULL,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "BillingPaymentIntent_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "BillingPaymentIntent_internalReference_key" ON "BillingPaymentIntent"("internalReference");
CREATE UNIQUE INDEX "BillingPaymentIntent_organizationId_idempotencyKey_key" ON "BillingPaymentIntent"("organizationId", "idempotencyKey");
CREATE INDEX "BillingPaymentIntent_provider_providerOrderId_idx" ON "BillingPaymentIntent"("provider", "providerOrderId");
CREATE INDEX "BillingPaymentIntent_organizationId_status_createdAt_idx" ON "BillingPaymentIntent"("organizationId", "status", "createdAt");
ALTER TABLE "BillingPaymentIntent"
  ADD CONSTRAINT "BillingPaymentIntent_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  ADD CONSTRAINT "BillingPaymentIntent_subscriptionId_fkey"
  FOREIGN KEY ("subscriptionId") REFERENCES "BillingSubscription"("id") ON DELETE SET NULL ON UPDATE CASCADE;

CREATE TABLE "BillingTransaction" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "intentId" UUID,
  "subscriptionId" UUID,
  "provider" "BillingProvider" NOT NULL,
  "providerTransactionId" VARCHAR(128),
  "internalReference" VARCHAR(128) NOT NULL,
  "transactionType" VARCHAR(32) NOT NULL,
  "status" "BillingTransactionStatus" NOT NULL DEFAULT 'PENDING',
  "amountMinor" BIGINT NOT NULL,
  "currency" CHAR(3) NOT NULL,
  "feeMinor" BIGINT NOT NULL DEFAULT 0,
  "settlementCurrency" CHAR(3),
  "settlementMinor" BIGINT,
  "exchangeRate" DECIMAL(20,8),
  "reconciledAt" TIMESTAMPTZ(6),
  "providerPayloadHash" CHAR(64),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "BillingTransaction_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "BillingTransaction_internalReference_key" ON "BillingTransaction"("internalReference");
CREATE UNIQUE INDEX "BillingTransaction_provider_providerTransactionId_key" ON "BillingTransaction"("provider", "providerTransactionId");
CREATE INDEX "BillingTransaction_organizationId_status_createdAt_idx" ON "BillingTransaction"("organizationId", "status", "createdAt");
CREATE INDEX "BillingTransaction_provider_status_reconciledAt_idx" ON "BillingTransaction"("provider", "status", "reconciledAt");
ALTER TABLE "BillingTransaction"
  ADD CONSTRAINT "BillingTransaction_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  ADD CONSTRAINT "BillingTransaction_intentId_fkey"
  FOREIGN KEY ("intentId") REFERENCES "BillingPaymentIntent"("id") ON DELETE SET NULL ON UPDATE CASCADE,
  ADD CONSTRAINT "BillingTransaction_subscriptionId_fkey"
  FOREIGN KEY ("subscriptionId") REFERENCES "BillingSubscription"("id") ON DELETE SET NULL ON UPDATE CASCADE;

CREATE TABLE "BillingRefund" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "transactionId" UUID NOT NULL,
  "subscriptionId" UUID,
  "provider" "BillingProvider" NOT NULL,
  "providerRefundId" VARCHAR(128),
  "internalReference" VARCHAR(128) NOT NULL,
  "amountMinor" BIGINT NOT NULL,
  "currency" CHAR(3) NOT NULL,
  "status" "BillingRefundStatus" NOT NULL DEFAULT 'REQUESTED',
  "reasonCode" VARCHAR(80) NOT NULL,
  "requestedById" UUID,
  "providerPayloadHash" CHAR(64),
  "processedAt" TIMESTAMPTZ(6),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "BillingRefund_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "BillingRefund_internalReference_key" ON "BillingRefund"("internalReference");
CREATE UNIQUE INDEX "BillingRefund_provider_providerRefundId_key" ON "BillingRefund"("provider", "providerRefundId");
CREATE INDEX "BillingRefund_organizationId_status_createdAt_idx" ON "BillingRefund"("organizationId", "status", "createdAt");
CREATE INDEX "BillingRefund_provider_status_idx" ON "BillingRefund"("provider", "status");
ALTER TABLE "BillingRefund"
  ADD CONSTRAINT "BillingRefund_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  ADD CONSTRAINT "BillingRefund_transactionId_fkey"
  FOREIGN KEY ("transactionId") REFERENCES "BillingTransaction"("id") ON DELETE RESTRICT ON UPDATE CASCADE,
  ADD CONSTRAINT "BillingRefund_subscriptionId_fkey"
  FOREIGN KEY ("subscriptionId") REFERENCES "BillingSubscription"("id") ON DELETE SET NULL ON UPDATE CASCADE;

CREATE TABLE "BillingInvoice" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "subscriptionId" UUID,
  "invoiceNumber" VARCHAR(64) NOT NULL,
  "currency" CHAR(3) NOT NULL,
  "subtotalMinor" BIGINT NOT NULL,
  "taxMinor" BIGINT NOT NULL DEFAULT 0,
  "totalMinor" BIGINT NOT NULL,
  "status" "BillingInvoiceStatus" NOT NULL DEFAULT 'DRAFT',
  "issuedAt" TIMESTAMPTZ(6),
  "dueAt" TIMESTAMPTZ(6),
  "paidAt" TIMESTAMPTZ(6),
  "voidedAt" TIMESTAMPTZ(6),
  "pdfObjectKey" VARCHAR(512),
  "billingName" VARCHAR(200),
  "billingAddressJson" JSONB,
  "taxDetailsJson" JSONB,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "BillingInvoice_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "BillingInvoice_invoiceNumber_key" ON "BillingInvoice"("invoiceNumber");
CREATE INDEX "BillingInvoice_organizationId_status_issuedAt_idx" ON "BillingInvoice"("organizationId", "status", "issuedAt");
CREATE INDEX "BillingInvoice_organizationId_invoiceNumber_idx" ON "BillingInvoice"("organizationId", "invoiceNumber");
ALTER TABLE "BillingInvoice"
  ADD CONSTRAINT "BillingInvoice_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  ADD CONSTRAINT "BillingInvoice_subscriptionId_fkey"
  FOREIGN KEY ("subscriptionId") REFERENCES "BillingSubscription"("id") ON DELETE SET NULL ON UPDATE CASCADE;

CREATE TABLE "BillingInvoiceLine" (
  "id" UUID NOT NULL,
  "invoiceId" UUID NOT NULL,
  "description" VARCHAR(500) NOT NULL,
  "quantity" DECIMAL(20,6) NOT NULL,
  "unitMinor" BIGINT NOT NULL,
  "subtotalMinor" BIGINT NOT NULL,
  "taxMinor" BIGINT NOT NULL DEFAULT 0,
  "totalMinor" BIGINT NOT NULL,
  "taxCode" VARCHAR(64),
  CONSTRAINT "BillingInvoiceLine_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "BillingInvoiceLine_invoiceId_idx" ON "BillingInvoiceLine"("invoiceId");
ALTER TABLE "BillingInvoiceLine"
  ADD CONSTRAINT "BillingInvoiceLine_invoiceId_fkey"
  FOREIGN KEY ("invoiceId") REFERENCES "BillingInvoice"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "BillingUsageEvent" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "meter" "BillingUsageMeter" NOT NULL,
  "eventKey" VARCHAR(128) NOT NULL,
  "quantity" DECIMAL(20,6) NOT NULL,
  "unit" VARCHAR(32) NOT NULL,
  "occurredAt" TIMESTAMPTZ(6) NOT NULL,
  "sourceSystem" VARCHAR(80) NOT NULL,
  "sourceReference" VARCHAR(128),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "BillingUsageEvent_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "BillingUsageEvent_organizationId_eventKey_key"
  ON "BillingUsageEvent"("organizationId", "eventKey");
CREATE INDEX "BillingUsageEvent_organizationId_meter_occurredAt_idx"
  ON "BillingUsageEvent"("organizationId", "meter", "occurredAt");
CREATE INDEX "BillingUsageEvent_occurredAt_idx" ON "BillingUsageEvent"("occurredAt");
ALTER TABLE "BillingUsageEvent"
  ADD CONSTRAINT "BillingUsageEvent_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "BillingUsageAggregate" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "meter" "BillingUsageMeter" NOT NULL,
  "periodStart" TIMESTAMPTZ(6) NOT NULL,
  "periodEnd" TIMESTAMPTZ(6) NOT NULL,
  "quantity" DECIMAL(20,6) NOT NULL,
  "unit" VARCHAR(32) NOT NULL,
  "finalizedAt" TIMESTAMPTZ(6),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "BillingUsageAggregate_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "BillingUsageAggregate_org_meter_period_key"
  ON "BillingUsageAggregate"("organizationId", "meter", "periodStart", "periodEnd");
CREATE INDEX "BillingUsageAggregate_organizationId_periodStart_periodEnd_idx"
  ON "BillingUsageAggregate"("organizationId", "periodStart", "periodEnd");
ALTER TABLE "BillingUsageAggregate"
  ADD CONSTRAINT "BillingUsageAggregate_organizationId_fkey"
  FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

CREATE TABLE "BillingWebhookEvent" (
  "id" UUID NOT NULL,
  "provider" "BillingProvider" NOT NULL,
  "eventId" VARCHAR(128) NOT NULL,
  "payloadHash" CHAR(64) NOT NULL,
  "signatureVerified" BOOLEAN NOT NULL DEFAULT false,
  "status" "BillingWebhookStatus" NOT NULL DEFAULT 'RECEIVED',
  "attemptCount" INTEGER NOT NULL DEFAULT 0,
  "lastErrorCode" VARCHAR(80),
  "receivedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "processedAt" TIMESTAMPTZ(6),
  CONSTRAINT "BillingWebhookEvent_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "BillingWebhookEvent_provider_eventId_key"
  ON "BillingWebhookEvent"("provider", "eventId");
CREATE INDEX "BillingWebhookEvent_provider_status_receivedAt_idx"
  ON "BillingWebhookEvent"("provider", "status", "receivedAt");

-- Catalog entries exist with no production prices or limits. Operators must
-- configure a real plan before a paid subscription is enabled.
INSERT INTO "BillingPlan"
  ("id", "code", "name", "description", "active", "currency",
   "monthlyPriceMinor", "yearlyPriceMinor", "trialDays", "gracePeriodDays",
   "entitlements", "limits", "updatedAt")
VALUES
  ('10000000-0000-4000-8000-000000000001', 'FREE', 'Free',
   'Free plan; prices, limits and entitlements require operator configuration.',
   true, 'INR', 0, 0, 0, 7,
   '{}'::jsonb, '{}'::jsonb, CURRENT_TIMESTAMP),
  ('10000000-0000-4000-8000-000000000002', 'PRO', 'Pro',
   'Pro plan; prices, limits and entitlements require operator configuration.',
   false, 'INR', 0, 0, 0, 7,
   '{}'::jsonb, '{}'::jsonb, CURRENT_TIMESTAMP),
  ('10000000-0000-4000-8000-000000000003', 'BUSINESS', 'Business',
   'Business plan; prices, limits and entitlements require operator configuration.',
   false, 'INR', 0, 0, 0, 7,
   '{}'::jsonb, '{}'::jsonb, CURRENT_TIMESTAMP),
  ('10000000-0000-4000-8000-000000000004', 'ENTERPRISE', 'Enterprise',
   'Enterprise plan; prices, limits and entitlements require operator configuration.',
   false, 'INR', 0, 0, 0, 7,
   '{}'::jsonb, '{}'::jsonb, CURRENT_TIMESTAMP);
