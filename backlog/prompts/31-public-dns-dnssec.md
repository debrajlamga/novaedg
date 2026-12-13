# Prompt 31 — Public DNS delegation + public DNSSEC validation 🔒 BLOCKED (needs domain/server)

## Context

M5/M6/M7 are LOCAL PASS / PUBLIC BLOCKED: authoritative UDP/TCP answers,
zone reload/serial, AXFR/IXFR simulation, real P-256 KSK/ZSK signing and
`delv` validation all work on loopback. No public nameservers exist, so no
real delegation or public DNSSEC chain can be proven.

Read first: `docs/M5_architecture.md`, `docs/M7_FINAL_REPORT.md`,
`docs/DNSSEC_INDEPENDENT_VALIDATION.md`, `apps/api/src/authoritative-dns.ts`.

## Owner provides

- A registrable domain + registrar access for NS delegation.
- A publicly reachable host (UDP/TCP 53) with firewall control.

## Task

1. Deploy authoritative DNS (production profile, prompt 25 digests) on the
   public host; configure `AUTHORITATIVE_NAMESERVER_*` envs; open 53/udp+tcp.
2. Delegate a test zone (glue records if in-bailiwick), publish signed zone
   (DNSSEC via existing signing jobs), wait propagation.
3. Independent validation from outside: `delv @<ns> <zone>`, public resolver
   checks (1.1.1.1/8.8.8.8), DNSViz-style chain verification; AXFR refused
   to unauthorized; rate-limit behavior under query load spot-checked.
4. Failure drill: bad signature rollout → validation fails closed (SERVFAIL,
   never unsigned answers) — proven from external resolver.
5. Evidence report in `docs/evidence/`; update M5/M6/M7 public statuses +
   WORKLOG. Known defect to re-check: work-tree NXDOMAIN proof issue noted
   in M30 P1.1 reports.

## Acceptance criteria

- External resolvers validate the public zone's DNSSEC chain.
- Unsigned/fail-closed behavior proven externally.
- No claim of production DNS service beyond the test zone proven.

## Out of scope

- Anycast/multi-region DNS (needs network capacity). Registrar product
  (prompt 41).
