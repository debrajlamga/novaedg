# Known Limitations

- This repository began as planning documentation; M0 is the first application
  code. There is no Git repository metadata available in the workspace.
- The API has no database, authentication, tenant model, queue, email provider,
  DNS adapter, TLS issuance, reverse proxy, analytics pipeline or billing.
- `/health/ready` reports process readiness only; it does not check external
  dependencies.
- Docker and Compose configuration is present and `docker compose config`
  passes, but the Docker daemon socket denies access, so a container build and
  runtime smoke test have not yet been evidenced.
- CI is configured but has not run in GitHub Actions.
- Public site has no configured production domain. Canonical URLs and sitemap
  entries are emitted only when `NEXT_PUBLIC_SITE_URL` is configured; it is
  intentionally blank in the example environment.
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
- Product and solution pages describe planned capabilities; no customer
  traffic, accounts, DNS, CDN, security, compute, storage, media, AI, billing
  or network services are available.
- No production deployment, external integration, security certification or
  network capacity is claimed.
