# Prompt 34 — HTTP/3 (QUIC) runtime verification 🔒 BLOCKED (runtime decision)

## Context

M27: "HTTP/3/QUIC is BLOCKED: the selected Node/Caddy runtime is not verified
with real QUIC integration." The TypeScript proxy speaks HTTP/1.1+2;
whether Caddy terminates QUIC in the production topology is unverified.

Read first: `docs/M27_ADVANCED_CDN_architecture.md` (HTTP/3 section),
`Caddyfile.production`, `apps/api/src/proxy-runtime.ts` (listener setup).

## Decision needed

- Terminate QUIC at Caddy (edge) vs native proxy: pick based on a spike
  (below), considering cache/WAF enforcement must still apply to QUIC
  traffic — **no enforcement bypass**: if QUIC can't pass the same policy
  chain, it stays disabled.

## Task

1. Spike (timeboxed): enable HTTP/3 in Caddy staging; verify with
   `curl --http3`, browser devtools (Alt-Svc), and packet capture that
   traffic really flows over QUIC/UDP 443.
2. Policy parity check: WAF/rate-limit/cache rules apply identically to
   QUIC-originated requests (test each engine once over QUIC).
3. Fallback correctness: UDP blocked → graceful HTTP/2 fallback, no errors
   surfaced to clients; Alt-Svc advertisement only when QUIC healthy.
4. Benchmark vs HTTP/2 on loopback + one WAN-ish path (netem) using M16
   harness patterns; record numbers honestly (no capacity claims).
5. If parity fails: keep HTTP/3 disabled, document why, close prompt as
   "evaluated — not adopted" with evidence. Update M27 status + WORKLOG.

## Acceptance criteria

- Either QUIC proven with full policy parity, or a documented rejection
  with measurements. No silent half-enforcement.
- Firewall/UDP exposure documented in runbook if adopted.

## Out of scope

- QUIC in the native TS proxy (only if Caddy path is rejected and owner
  still wants it — separate design).
