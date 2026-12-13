# Prompt 33 — Razorpay live verification (sandbox → live) 🔒 BLOCKED (owner credentials)

## Context

M24: Razorpay-only billing core is locally verified (orders, checkout
verification, HMAC webhooks, subscriptions, refunds, invoices, usage
metering; API 275/275 at gate time). "Real Razorpay sandbox credentials,
public webhook delivery, sandbox settlement/refund execution and public
deployment remain externally unverified."

Read first: `docs/M24_BILLING_architecture.md`, `apps/api/src/billing.ts`,
`apps/api/src/billing-routes.ts` (webhook handler), `apps/api/src/billing.test.ts`.

## Owner provides

- Razorpay sandbox keys first (live later, separate approval), webhook
  secret files via `RAZORPAY_KEY_SECRET_FILE` / `RAZORPAY_WEBHOOK_SECRET_FILE`.
- A publicly reachable HTTPS endpoint for webhook delivery (prompt 32 cert).

## Task

1. Sandbox end-to-end: create plan/subscription → checkout (test card) →
   server-side verification → webhook received + signature verified →
   invoice PDF generated → usage meter reconciles (prompt 09 interplay).
2. Refund flow in sandbox: partial + full; ledger states verified in DB.
3. Webhook abuse drills: bad signature rejected, replayed event idempotent,
   out-of-order events handled (existing tests must cover; add live proof).
4. Live keys: repeat smoke with smallest real transaction only if owner
   explicitly approves; otherwise stop at sandbox + documented live checklist.
5. Evidence report (redacted: no keys, no card data, no customer PII);
   update M24 status + WORKLOG. Tax/GST invoice compliance is legal review,
   not engineering — flag, don't fake.

## Acceptance criteria

- Sandbox payment→webhook→invoice→refund proven with evidence.
- Idempotency/replay drills pass against the real endpoint.
- Live go/no-go recorded as owner decision (not assumed).

## Out of scope

- Other payment providers (M24 removed them deliberately — do not re-add).
- Pricing decisions (marketing pages still say "coming soon" — honest).
