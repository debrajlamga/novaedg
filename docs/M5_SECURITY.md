# M5 Authoritative DNS Security

- Loopback binding is the default.
- UDP/TCP packet length and rate limits are enforced.
- Unknown question types and malformed packets are safely rejected.
- Zone snapshots are replaced atomically.
- Records reuse the M3 server-side validation model.
- Organization ownership remains database/API scoped.
- AXFR/IXFR is authorization-gated.
- No signing private keys are generated or exposed.
- Public authoritative status is explicitly false.
