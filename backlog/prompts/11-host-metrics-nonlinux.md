# Prompt 11 — Non-Linux host-metric collectors (L4-03) — LOW PRIORITY

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

`NOVAEDGE_PHASE6_STEP4_REMAINING_LIMITATIONS.md` L4-03: "Linux-only deep
telemetry. `/proc` and cgroup collectors are Linux-specific; other platforms
get os-fallback memory + recorded failures." Production hosts are Linux, so
this is completeness work, not a launch blocker. Do it only if a non-Linux
deployment target appears.

Read first: `apps/api/src/host-metrics.ts` (collectors + parsers),
`apps/api/src/host-metrics.test.ts`.

## Task

1. Add platform collectors behind the existing collector interface:
   - macOS: `vm_stat`/`top` parsing or `os` module counters (document limits).
   - Windows: performance counters via `os` module + `wmic`/PowerShell only
     if already an accepted dependency pattern in this repo (it is not —
     prefer Node built-ins; if insufficient, stop and record why).
2. Keep fail-soft contract: unavailable metrics recorded as failures with
   health gauge 0, never fabricated, never crash the collector.
3. Parser unit tests with fixture outputs (same style as Linux parsers).
4. Record the outcome in `../worklog.md`.

## Acceptance criteria

- Linux behavior byte-identical (existing tests untouched and passing).
- New platform parsers covered by fixture tests.
- Typecheck/lint PASS.

## Out of scope

- SMART disk health (L4-06, needs host tooling decision).
- Cross-process scraping (L4-05) unless a deployment needs it.
