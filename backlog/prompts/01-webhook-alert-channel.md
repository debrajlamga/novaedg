# Prompt 01 — Alert webhook notification channel (L3-03) ✅ DONE 2026-12-13

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

> Status: implemented. This file is kept as the record of what was built and
> how to verify/repair it. For resume context see `../worklog.md`.

## Original task

Add an operator webhook channel to Phase 6 Step 3 alerting so notifications
are not email-only. Reference: `NOVAEDGE_PHASE6_STEP3_REMAINING_LIMITATIONS.md`
item L3-03 and `NOVAEDGE_PHASE6_IMPLEMENTATION_PLAN.md` §D.3.

## What was implemented

- `apps/api/src/alert-webhook.ts` — delivery module:
  - HTTPS required; HTTP allowed only when `NODE_ENV=test` (loopback tests).
  - SSRF policy mirrors proxy origins: DNS resolved first, **every** answer
    must be public unicast in production; loopback/private/uniqueLocal only
    in test mode; cloud metadata IPs (`100.100.100.200`, `168.63.129.16`,
    `fd00:ec2::254`) always blocked; max 16 answers.
  - Redirects refused (`redirect: "error"`), 10s timeout, body drained.
  - HMAC-SHA256 over raw JSON body, header
    `x-novaedge-alert-signature: sha256=<hex>` + `x-novaedge-alert-notification`.
  - `verifyAlertWebhookSignature()` (timing-safe) for receivers/tests.
- Config (`apps/api/src/config.ts`): `ALERT_WEBHOOK_URL` +
  `ALERT_WEBHOOK_SECRET` (≥32 chars, must be configured together; URL scheme
  validated at startup). Documented in `.env.example`.
- Wiring (`apps/api/src/alerting.ts`): `queueAlertNotification` also creates
  a `channel=WEBHOOK` `AlertNotification` row (recipient = URL) and delivers;
  2xx → `QUEUED`, non-2xx/transport error → `FAILED` with `lastErrorCode`.
  `retryAlertNotification` handles WEBHOOK rows; unconfigured endpoint →
  `UNAVAILABLE` (never faked).
- Tests: `apps/api/src/alert-webhook.test.ts` (6 tests incl. live local
  receiver). Combined unit run 24/24 PASS at implementation time.

## Verify / repair

```sh
cd apps/api
npx tsc -p tsconfig.test.json
node --test --test-concurrency=1 .test-dist/alert-webhook.test.js .test-dist/config.test.js .test-dist/alerting.test.js
npm run typecheck && npm run lint   # from repo root: npm run typecheck / lint
```

DB-backed proof is prompt 03. If webhook delivery misbehaves, check in order:
config pair present → DNS answers public → receiver verifies HMAC over the
exact raw body → `AlertNotification.lastErrorCode` for the failure class.
