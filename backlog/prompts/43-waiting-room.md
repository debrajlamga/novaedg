# Prompt 43 — Waiting room / virtual queue ⏸ DEFERRED (expansion)

## Context

Registry NE-0036 (Expansion, Not Started): virtual waiting room, templates/
branding, queue page, queue size/estimated wait, admission/release rates,
schedules/event mode, bypass tokens/cookies, queue limits, mobile UI,
analytics. Enforcement point would be the proxy (existing policy chain) —
no such mechanism exists today.

Read first: `apps/api/src/proxy-runtime.ts` (request pipeline order),
`apps/api/src/rate-limit-engine.ts` (closest existing mechanism — waiting
room is admission control, not rate limiting; keep semantics distinct).

## Preconditions

- Proxy production-live with prompt 34 (HTTP/3) decision taken — queue
  cookies/tokens must work identically on all protocols served.

## Task outline (when unblocked)

1. Design doc: queue state model (per-application queue, FIFO fairness,
   admission rate vs concurrency cap), cookie/token design (signed,
   short-lived, replay-safe — reuse HMAC patterns from prompt 01/shield),
   estimated-wait honesty (show range + methodology, never fake precision),
   bypass for health checks/search bots decision.
2. MVP: per-proxy-application waiting room toggle, branded queue page
   (customer template + logo), admission by rate, bypass token for
   support/press, analytics (queued/admitted/abandoned).
3. Abuse/fairness tests: multi-tab fairness, token replay rejected,
   queue-jumping impossible, origin protected during spike (M16 harness).
4. Dashboard: enable/configure/monitor; event-mode scheduling phase 2.
5. Registry NE-0036 + WORKLOG per chunk.

## Acceptance criteria (MVP)

- Spike traffic held in queue while origin stays within configured
  concurrency; admitted users reach origin without errors; metrics honest.

## Out of scope

- Ticket-sale style fairness guarantees (legal review if ever claimed).
- CAPTCHA challenges (separate bot-management extension).
