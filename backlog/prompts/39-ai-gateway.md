# Prompt 39 — AI gateway / inference ⏸ DEFERRED (expansion)

## Context

Registry NE-0048/0049 (Expansion, Not Started): AI gateway/proxy, providers/
models, routing/fallback, request logs; inference/edge AI, embeddings, RAG,
agents. Marketing `ai-gateway` product is Planned/Early concept. No provider
keys, no inference code exists. Deferred until core platform is live.

## Preconditions

- Owner selects provider(s) + commercial terms (keys server-side only,
  encrypted at rest, rotatable — follow `tls-crypto.ts` keyring pattern).
- Privacy decision (registry NE-0103): prompt/data retention, redaction,
  training-use prohibitions per provider contract. Legal review checkpoint.

## Task outline (when unblocked)

1. Design doc: gateway API (OpenAI-compatible surface decision), provider
   abstraction, model routing/fallback rules, per-org budgets/rate limits
   (reuse rate-limit engine), streaming response handling through proxy.
2. MVP: single provider, chat completions proxy with usage metering
   (tokens → billing meters, prompt 09 patterns), request logs with
   redaction, dashboard usage views.
3. Safety: abuse controls (key leakage, cost runaway kill-switch per org),
   content policy ownership documented (provider vs NOVAEDGE).
4. Tests: mocked provider in test only (clearly labeled fixture), real
   sandbox-key smoke by owner; fallback behavior; budget exhaustion.
5. Registry NE-0048 + WORKLOG per chunk. NE-0049 (embeddings/RAG/agents)
   only after gateway MVP proves out.

## Acceptance criteria (MVP)

- Tenant calls gateway with scoped key; usage metered and billed; budgets
  enforced; no prompt content in logs beyond decided retention.

## Out of scope

- Hosting models. Fine-tuning. Agent framework (separate product decision).
