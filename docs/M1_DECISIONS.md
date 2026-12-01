# M1 Design and Technical Decisions

## 2026-11-27 — Next.js App Router in the existing npm workspace

- **Decision:** Add `apps/web` with Next.js, React and TypeScript while retaining
  npm workspaces and the existing API. Keep route content and page layouts
  server-rendered; isolate interaction in small client components.
- **Reason:** The architecture recommends Next.js and TypeScript for the web
  product; M0 already provides a working npm workspace and CI.
- **Consequences:** No replacement package manager, API framework, database or
  authentication service is introduced. Root validation covers both apps.

## 2026-11-27 — Planned/integration-dependent capabilities are explicit

- **Decision:** Label infrastructure products as planned until implemented
  and evidence exists. Show no customer logos, testimonials, provider status,
  network footprint, benchmark, published price or compliance certification.
- **Reason:** Product and security requirements prohibit unsupported claims.

## 2026-11-27 — Contact forms do not imply delivery

- **Decision:** Validate fields in the browser, then explain that no request is
  transmitted or stored because a form backend/email destination is not
  configured. Preserve entered values and show direct next-step instructions.
- **Reason:** Avoid losing user input or implying delivery without an actual
  service.

## 2026-11-27 — Pricing is unapproved

- **Decision:** Show Free, Pro, Business and Enterprise as planned tiers, with
  “Pricing coming soon”; the monthly/annual selector changes the displayed
  billing-period context but does not calculate or charge a price.
- **Reason:** No approved pricing schedule or billing integration exists.

## 2026-11-27 — Canonical URLs and sitemap require an explicit origin

- **Decision:** Emit canonical URLs and sitemap locations only when
  `NEXT_PUBLIC_SITE_URL` is a validated HTTPS origin. Exclude account and
  placeholder legal/blog routes from the sitemap.
- **Reason:** No production domain is configured; inventing one would create
  misleading SEO metadata.

## 2026-11-27 — Security headers without an unreviewed CSP

- **Decision:** Add content-type, framing, referrer and permissions headers.
  Defer CSP until the deployment's per-response nonce, request-time rendering
  and asset-source requirements are designed. Defer HSTS until production
  HTTPS hosting is configured.
- **Reason:** M1 pages are statically generated. A nonce-based Next.js CSP
  changes that rendering model, while a permissive inline-script policy would
  not improve safety.
