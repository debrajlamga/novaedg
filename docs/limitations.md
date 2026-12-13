# Known Limitations

Last synced: 2026-12-13 (final-product completion pass). This file replaces
the M0-era text, which claimed no database/auth/queue existed. The platform
now has local implementations for those areas; the limitations below are the
current honest boundaries. See [status.md](status.md)
for milestone evidence and
NOVAEDGE_FUNCTIONAL_COMPLETION_ROADMAP.md
for the completion sequence.

## Production boundaries (still true)

- NOVAEDGE is **not production-ready** and operates no live public DNS, CDN,
  TLS issuance, SMTP delivery, or payment service. All acceptance evidence is
  local (single host, disposable PostgreSQL, loopback/containers).
- No production deployment, external integration, security certification, or
  network capacity (including the 50–70M customer target) is claimed.
- Public site has no configured production domain. Canonical URLs and sitemap
  entries are emitted only when `NEXT_PUBLIC_SITE_URL` is configured; it is
  intentionally blank in the example environment.
- CI is configured (`.github/workflows/ci.yml`) but a successful remote
  GitHub Actions run is not yet evidenced in this repository.
- Deployment is native-only (systemd units in `deploy/systemd/`, system
  PostgreSQL/ClamAV, native Caddy). Container tooling was removed entirely
  on 2026-12-13 at owner direction. A full native production start/inspect
  drill with real secret files and resource budgets remains outstanding
  (M30 Phase 1: `PARTIAL_IMPLEMENTATION_ACCEPTANCE_BLOCKED`).

## Implemented locally, with stated gaps

- `/health/ready` checks PostgreSQL (`SELECT 1`) and ClamAV attachment-scanner
  readiness and fails closed with 503; it does not check every external
  provider (email delivery, ACME, Razorpay, S3 endpoints).
- The web app sets `X-Content-Type-Options`, `X-Frame-Options`,
  `Referrer-Policy` and a restrictive `Permissions-Policy`. A Content Security
  Policy is not yet enabled: a nonce-based Next.js policy requires a
  per-response nonce and request-time rendering, while M1 routes are statically
  generated. Review the hosting/asset policy before choosing that trade-off;
  do not substitute a permissive inline-script policy. HSTS is deferred until
  a production HTTPS domain and deployment are configured. Do not treat the
  development preview as production-hardened.
- Contact and sales forms validate locally but do not transmit or store
  submissions. No published inquiry email or delivery backend exists.
- Privacy and terms pages are explicit placeholders requiring qualified legal
  review before launch.
- Product and solution pages describe planned capabilities; marketing copy
  must not be read as live-service availability.

## Open product/operations gaps

- No platform Owner/Super Admin role, dashboard, or global admin API
  (roadmap Phase 8, not implemented).
- Customer object storage has no envelope encryption (R-02) and no malware
  scanning (R-03); lifecycle expiration is stored but not enforced (R-04).
- Alerting is email-only until a webhook channel is added; no default alert
  rules are seeded (L3-04); escalation is single-level (L3-06).
- Storage replication is single-source only; multipart parts are not
  replicated incrementally (L6-04); multi-machine validation is blocked
  pending three physical hosts (Step 9).
- DDoS protection is HTTP/L7 detection only; L3/L4 scrubbing, GeoDNS/Anycast,
  and HTTP/3 remain external blockers.
- Expansion surfaces (Workers/compute, Pages hosting, KV/SQL product, AI,
  Zero Trust, Registrar, video) are not implemented.
