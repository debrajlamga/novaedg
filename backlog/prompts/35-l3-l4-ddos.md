# Prompt 35 — L3/L4 DDoS scrubbing capacity 🔒 BLOCKED (network capacity)

## Context

M12/M12.1: HTTP/L7 detection + mitigation locally accepted; policy
activation and external infrastructure outstanding. Registry NE-0028:
"L3/L4/L7 protections... Not Started" for network layers. Software on one
host cannot absorb volumetric attacks — this prompt is about proving what
the deployment actually withstands, not writing more detection code.

Read first: `docs/M12_DDOS_PROTECTION.md`, `apps/api/src/ddos-protection.ts`,
`docs/M16_LOAD_STRESS_SOAK.md` (local harness limits).

## Owner provides / decides

- Upstream/scrubbing arrangement (provider RTBH, scrubbing center, or
  documented acceptance of residual risk).
- Test window + target scope for controlled load tests (legal/safe harbor).

## Task

1. Baseline: measure current single-host ceilings honestly (M16 harness:
   HTTP flood rates where L7 detection engages; connection exhaustion
   behavior). Publish numbers as *local ceilings*, not capacity claims.
2. Design upstream integration: BGP FlowSpec/RTBH or provider API hooks
   behind the existing `ddos-network-provider.ts` abstraction (inspect it
   first — extend, don't fork).
3. Controlled tests in staging only: SYN/UDP/ICMP floods against staging
   IPs with provider scrubbing on/off; measure goodput for legitimate
   traffic during attack; verify alerting (prompts 01/21) fires.
4. Runbook: attack response procedure, escalation contacts, false-positive
   rollback. Tabletop exercise recorded.
5. Update M12 status + WORKLOG with measured scope and explicit non-claims.

## Acceptance criteria

- Measured staging evidence for each attack class in scope.
- No public claim beyond tested scope (docs updated accordingly).
- Rollback of any mitigation proven.

## Out of scope

- Production attack testing. Bot/CAPTCHA challenges (separate product).
