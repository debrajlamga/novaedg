# M1 Tasks — Public Website, Branding & Design System

## Scope and implementation plan

- Add `apps/web` as a Next.js App Router workspace using the existing npm,
  TypeScript, lint, test, build and CI foundation.
- Create an original NOVAEDGE brand system, custom SVG logo/favicon, responsive
  navigation, product mega-menu, footer, reusable content sections, cards,
  FAQ accordions, pricing-period tabs and client-side route search.
- Implement all required public, product, solution and nested developer routes
  with route-specific content and metadata.
- Clearly mark future products and unconfigured operations as planned;
  published pricing, customer logos, live network status and form delivery are
  not available.
- Add sitemap/robots metadata, route/content tests, manual browser/responsive
  instructions, route inventory and project progress records.
- Preserve `apps/api`, Docker/Compose and existing CI; extend rather than
  replace their scripts/workflow.

## Acceptance criteria

- Every route in `docs/WEBSITE_ROUTES.md` resolves to a purpose-specific page.
- Each product and solution route has distinct title, copy, capability status,
  benefits, use cases, FAQ and a functional internal CTA.
- No invented pricing, customer evidence, certifications, network reach,
  uptime, backend service or successful form delivery is represented.
- Navigation, mobile menu, site search, disclosure/FAQ and pricing period
  controls work with keyboard and touch, with visible focus and labels.
- Layout adapts to 360, 390, 768, 1024, 1440 and 1920 CSS-pixel viewport widths.
- `npm run check`, full frontend build, HTTP route smoke checks and accessible
  browser checks pass; remaining manual/provider evidence is recorded.

## Task tracking

| Task | Status | Evidence |
|---|---|---|
| Inspect M0 implementation and all blueprints/project documentation | Verified | M1 plan and decisions recorded without replacing M0 |
| Record M1 routes, stack, content and risk decisions | Verified | `docs/M1_DECISIONS.md` |
| Implement the Next.js workspace, brand and shared design system | Tested | Workspace typecheck, lint and production build |
| Implement the public, product, solution and developer route inventory | Verified | 64 routes returned HTTP 200 with exactly one H1 each |
| Implement company, trust, legal, pricing, status and honest inquiry pages | Verified | Browser validation, pricing/FAQ interaction and 404 smoke checks |
| Implement responsive, accessible interactions and SEO metadata | Verified | Six requested widths on homepage and four representative pages; keyboard/menu/search/reduced-motion checks |
| Run automated tests, production builds and browser checks | Verified | `npm run check`; configured-origin build, canonical, sitemap and headers verified |
| Update routes, registry, roadmap, changelog and progress records | Verified | M1 docs and registry entries updated with evidence |
| Review M1 scope and record blockers/limitations before stopping | Verified | No M2 work; CSP/HSTS and M0 Docker/remote CI limits disclosed |

**M1 task completion: 9/9 (100%).** This is a marketing-site milestone
completion, not production-service readiness; see
[`docs/KNOWN_LIMITATIONS.md`](KNOWN_LIMITATIONS.md).
