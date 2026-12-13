# Prompt 37 — Pages / static hosting + Git builds ⏸ DEFERRED (expansion)

## Context

Registry NE-0042 (Expansion, Not Started): static/frontend hosting, Git
integrations, build settings/commands/env. Depends on object storage
(Phase 5, done locally) + proxy routing (done locally) + a build system
(none exists). Deferred until core platform is production-live.

## Preconditions

- Production object storage + proxy live (Batch 8).
- Build isolation decision: build containers per deployment (resource
  quotas, network egress off by default, secret injection model) — write
  the threat note first (reuse prompt 36 sandbox thinking).
- Git provider scope decided (GitHub only v1 recommended).

## Task outline (when unblocked)

1. Design doc: deployment model (git push → build → immutable artifact in
   customer bucket → proxy origin binding), preview deployments per branch/
   PR, env vars per environment, rollback = repoint to previous artifact.
2. MVP: connect GitHub repo, framework presets (Next.js/Vite/plain static),
   build logs streamed to dashboard, custom domain via existing domain/DNS
   flows, automatic HTTPS via prompt-32 pipeline.
3. Metering: build minutes + bandwidth via existing analytics/billing.
4. Tests: deploy → served via proxy with cache rules; failed build keeps
   previous deployment live; secret env never in build logs/artifacts.
5. Registry NE-0042 + WORKLOG updates per chunk.

## Acceptance criteria (MVP)

- Push-to-deploy works end-to-end for a sample Next.js site on a custom
  domain with valid TLS; rollback proven.

## Out of scope

- Server-side rendering functions (that's prompt 36), monorepo multi-app
  builds, build cache sharing across tenants (isolation risk).
