# Public Website Testing

## Automated

```sh
npm ci
npm run check
```

The check runs API and web typechecks, lint, unit/content tests and production
builds. The Next.js build statically generates the listed product and solution
routes.

## Local visual and interaction checks

```sh
npm run dev
```

Open `http://localhost:3000` and check these viewport widths: 360, 390, 768,
1024, 1440 and 1920 CSS pixels. Verify no horizontal overflow, responsive
header/mobile menu, product mega-menu, site search, FAQ keyboard interaction,
pricing-period selector, form validation and explicit no-delivery message.

Inspect the home page and at least one route each from Products, Solutions,
Developers, Trust and Company. Confirm unknown routes show the branded 404.
Use keyboard-only navigation, check visible focus, labels, heading order,
reduced-motion preference, and browser console/network errors.

The site has no authentication, billing, form submission backend, live service
status feed, analytics data, or production integrations.

## M1 verification results — 2026-11-27

- `npm run check`: passed for API and web typechecks, lint, tests and production
  builds.
- Configured-origin web production build (`NEXT_PUBLIC_SITE_URL` set to the
  reserved `.example` HTTPS domain): passed; 69 Next.js static/internal routes
  generated.
- Route smoke: all 64 public routes returned HTTP 200 and exactly one H1;
  an unknown route returned the branded 404.
- Browser interaction checks: 32 product-menu destinations, solution/resource
  menus, Escape behavior, search-result navigation, mobile menu, keyboard
  navigation, pricing period, FAQ disclosure and inquiry validation/no-send
  message all behaved as intended.
- Responsive checks: homepage plus representative product, solution, pricing
  and contact pages had no horizontal overflow at 360, 390, 768, 1024, 1440
  and 1920 CSS pixels.
- Reduced-motion preference reduced transition/animation duration to `0.01ms`.
  No browser console warnings/errors remained on the final homepage load.
- Production HTTP smoke confirmed canonical metadata, 59 sitemap entries,
  robots sitemap location and the four configured security headers.
- No accessibility-tree audit or full screen-reader test was run. Privacy and
  terms content still require legal review; see
  [`KNOWN_LIMITATIONS.md`](KNOWN_LIMITATIONS.md).
