# Prompt 44 — TCP/UDP application proxy ⏸ DEFERRED (expansion)

## Context

Registry NE-0038 (Expansion, Not Started): TCP/UDP proxy, custom ports/
protocols, connection stats; gaming/SSH/RDP/Minecraft specializations only
after validated infrastructure. Current proxy is HTTP/HTTPS only
(`proxy-runtime.ts`). L4 proxying changes the security model fundamentally
(no HTTP semantics to inspect) — design + threat review first.

## Preconditions

- HTTP proxy production-live; L3/L4 DDoS posture understood (prompt 35) —
  an L4 proxy without scrubbing story is an amplifier risk. Owner accepts
  the abuse/egress policy (open-proxy prevention is mandatory).

## Task outline (when unblocked)

1. Design doc: listener model (dedicated ports per application vs multiplexed),
   connection tracking/stats, idle timeouts, per-tenant connection caps,
   egress allowlist (reuse proxy origin SSRF policy concepts for TCP;
   UDP needs response-source pinning), TLS passthrough vs termination
   statement (honest: L4 passthrough cannot inspect payloads).
2. MVP: TCP proxy for one application type with connection metering +
   kill switch; UDP only if design proves response pinning safe.
3. Tests: throughput/latency vs direct (M16 patterns), connection-cap
   enforcement, idle-timeout cleanup, cross-tenant isolation, abuse drills
   (port-scan/reflection attempts rejected).
4. Dashboard/API: create listener, view live connections/stats, stop.
5. Registry NE-0038 + WORKLOG per chunk. Game-protocol specializations
   (Minecraft etc.) only after generic L4 proves out.

## Acceptance criteria (MVP)

- TCP application proxied with metering, caps, and kill switch proven;
  no open-relay behavior in abuse tests.

## Out of scope

- UDP until separately proven. Private networking/WAN (NE-0039, separate).
