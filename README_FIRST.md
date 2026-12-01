# NOVAEDGE — Final Cloudflare-Style AI Build Kit

This kit is the **product blueprint, broad feature inventory, architecture and AI-agent workflow** for building an original cloud infrastructure SaaS with a Cloudflare-style breadth of capabilities. It is instructions and planning files, not a finished platform.

## Start here
1. Extract this ZIP into a new project folder.
2. Open that folder in a coding agent that can inspect/edit files and run terminal commands (Codex, Cursor agent, Claude Code, Windsurf, etc.).
3. Give the agent `MASTER_AGENT_PROMPT.md` as its initial instructions.
4. Require it to inspect the repo and plan **Milestone 0 only**. Do not ask it to build the entire product in one prompt.
5. Review and test each milestone; only then approve the next.

## What is included
- `MASTER_FEATURE_INVENTORY.md`: extensive product inventory from small UX details through DNS/CDN/security/network/compute/storage/AI/Zero Trust/analytics/billing/admin/operations.
- `FEATURE_REGISTRY.csv`: individually tracked checklist items with IDs, module, priority, milestone, dependencies, acceptance baseline, and status. Keep it updated as work proceeds.
- `MASTER_AGENT_PROMPT.md`: operating rules for the coding agent, scope control, verification and milestone stopping rules.
- Architecture, requirements, security, roadmap, design and release/testing docs from the earlier kit, revised where needed.
- `PROMPTS/`: prompts for starting a milestone, implementing, reviewing, fixing and production auditing.

## Honest scope and infrastructure warning
Cloudflare-level CDN, Anycast, global edge capacity and large DDoS mitigation require physical/virtual edge locations, routing/peering/upstream capacity, operational monitoring, partnerships and ongoing costs. The agent may implement software, adapters, control plane and deployable edge nodes, but must not represent unavailable network scale as real. Provider-dependent features must be clearly marked and enabled only after real integration/testing.

## Milestone discipline
M0 foundation -> M1 public brand/site -> M2 auth/org -> M3 dashboard -> M4 domain onboarding -> M5 DNS -> M6 TLS -> M7 proxy/CDN edge MVP -> M8 cache/performance -> M9 security -> M10 analytics/logs -> M11 billing -> M12 developer APIs/support/admin -> M13 production hardening -> expansion tracks (Zero Trust, Workers, hosting, storage, media, AI, network products).

## Registry status meanings
- Not Started: no implementation begun.
- In Progress: work is underway.
- Implemented: code exists; testing/evidence incomplete.
- Tested: tests/manual checks passed for documented scope.
- Verified: implementation + tests + integration evidence + review complete.
- Blocked: external dependency/decision prevents progress.
- Deferred: intentionally scheduled later with rationale.

## Important
Never mark all inventory as done just because a dashboard or mock page exists. Verify real behavior, backend, integrations, tests and limitations. Keep registry and docs in sync.
