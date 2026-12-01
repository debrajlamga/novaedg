# Public Website Route Inventory

All routes below are public, static marketing/documentation pages. A route
being present does not mean the underlying infrastructure product, API,
support workflow or account system is operational.

## Core

`/`, `/products`, `/solutions`, `/pricing`, `/network`, `/developers`, `/docs`,
`/resources`, `/blog`, `/about`, `/contact`, `/sales`, `/trust`, `/security`,
`/status`, `/login`, `/signup`, `/privacy`, `/terms`, `/changelog`

## Products

`/products/dns`, `/products/cdn`, `/products/application-security`,
`/products/ddos-protection`, `/products/waf`, `/products/bot-protection`,
`/products/rate-limiting`, `/products/zero-trust`, `/products/tunnels`,
`/products/workers`, `/products/edge-computing`, `/products/pages`,
`/products/hosting`, `/products/object-storage`, `/products/database`,
`/products/ai-gateway`, `/products/ai-platform`,
`/products/load-balancing`, `/products/email-security`,
`/products/email-routing`, `/products/image-optimization`,
`/products/video-streaming`, `/products/browser-rendering`,
`/products/waiting-room`, `/products/api-security`

Additional product concepts linked by the product mega-menu:
`/products/cache`, `/products/network`, `/products/firewall`,
`/products/access`, `/products/identity`, `/products/device-security`,
`/products/vector-search`.

## Solutions

`/solutions/startups`, `/solutions/enterprise`, `/solutions/ecommerce`,
`/solutions/developers`, `/solutions/saas`, `/solutions/security`,
`/solutions/performance`

## Developer resources

`/developers/api`, `/developers/getting-started`, `/developers/tools`,
`/developers/sdks`, `/developers/integrations`

## Total

64 explicit routes: 20 core pages, 32 product pages, 7 solution pages and
5 nested developer guides. Product, solution and developer route parameters
are statically generated from typed, tested content records.

If `NEXT_PUBLIC_SITE_URL` is unset, canonical metadata is omitted and the
sitemap contains no absolute URLs. Configure an HTTPS origin (not a path) to
enable page canonical URLs and a complete sitemap.

## M2 application routes

These authenticated application routes are additional to the 64 public
marketing routes above:

- `/dashboard` — organization and project overview.
- `/dashboard/api-keys` — organization-scoped API-key lifecycle.
- `/dashboard/settings` — current account profile and security availability.

The login and signup pages are public entry points at `/login` and `/signup`.
Dashboard data is fetched from the local `/api/v1` API; account recovery,
MFA and cloud infrastructure services are not available.

## M3 DNS application routes

- `/dashboard/dns` — organization-scoped DNS overview, filters and zone creation.
- `/dashboard/dns/zones/:zoneId` — DNS record management, zone settings,
  BIND import/export, change history and recursive DNS diagnostics.

These pages use the authenticated `/api/v1/dns/*` API. A zone remains Pending
until authoritative provider activation is implemented; the pages do not imply
that NOVAEDGE serves public authoritative DNS.

## M4 domain application routes

- `/dashboard/domains` — organization-scoped managed-domain overview and creation.
- `/dashboard/domains/:domainId` — ownership verification, nameserver diagnostics,
  settings, DNS-zone association and retained activity.

These routes use real `/api/v1/domains/*` APIs. They do not register domains,
provide registrar services or activate authoritative DNS.

## M4.4 infrastructure application routes

- `/dashboard/infrastructure` — authenticated infrastructure configuration
  presence and honest readiness states.

The page uses `/api/v1/infrastructure/readiness` and does not expose credential
values or claim external infrastructure is operational.
