# Prompt 36 — Workers / edge compute ⏸ DEFERRED (expansion)

## Context

Registry NE-0040/NE-0041 (Expansion, Not Started): worker create/deploy/
preview, versions/rollback, routes, cron, queues/consumers, workflows.
Marketing product `workers` exists as "Planned/Early concept" — honest.
This is a new product line (sandboxed code execution), not an extension of
the internal job queue. Deferred until after production launch of core
platform (prompts 25–30).

## Preconditions (all must hold before starting)

- Core platform production-live (Batch 8 complete).
- Sandbox threat model written (registry NE-0101): isolation tech choice
  (V8 isolates / containers / WASM), resource quotas, egress policy,
  secret handling. No design = no code.
- Owner approves scope: language(s), deploy model (git vs API vs dashboard),
  pricing/metering tie-in (prompt 09/10 analytics patterns).

## Task outline (when unblocked)

1. Design doc `docs/WORKERS_architecture.md`: runtime, isolation, routing
   integration with proxy (route precedence vs proxy applications),
   versioning/rollback, logs/analytics, abuse controls.
2. MVP: single-language worker, deploy via API, route binding on a proxy
   hostname path, invocation counters, kill switch per worker.
3. Security review checkpoint before any public beta: escape attempts,
   SSRF from worker context, resource exhaustion, tenant isolation tests.
4. Dashboard: create/edit/deploy/versions/logs (real data only).
5. Update registry NE-0040/0041 + WORKLOG per chunk.

## Acceptance criteria (MVP)

- Tenant deploys a worker, binds a route, receives real invocations with
  metering; rollback works; abuse limits enforced and tested.

## Out of scope until MVP proves out

- Cron/workflows/queues productization, containers, streaming responses.
