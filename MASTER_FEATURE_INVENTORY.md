# Master Feature Inventory — Cloudflare-style Platform (scope baseline)

**Purpose:** This is a deliberately broad product inventory. It is not a claim that all capabilities are implemented, nor that the initial launch has Cloudflare-scale infrastructure. Each item must be tracked independently in `FEATURE_REGISTRY.csv` with evidence before it is marked verified.

## Product principle
Build an original product and brand inspired by the breadth of cloud infrastructure services—not a copy of Cloudflare's branding, UI, proprietary code, or marketing. Use integrations/providers where needed. Clearly distinguish **implemented**, **provider-integrated**, **simulated**, **planned**, and **infrastructure-limited** capabilities.

## Launch scope and long-term scope
- **MVP / initial production:** identity/organizations, site onboarding/ownership verification, authoritative DNS (via provider/own service), DNS records and APIs, proxy/origin routing, TLS automation, CDN caching at deployed edge locations, cache rules/purge, basic analytics/logs, firewall/rate limits, operational admin, billing groundwork, docs/support, monitoring and backup.
- **Expansion:** advanced WAF, bot controls, load balancing, tunnels, Zero Trust, Workers/edge compute, hosting/pages, object storage, image/media, AI services, developer APIs/CLI/integrations.
- **Network-scale long-term:** multi-region edge fleet, Anycast/BGP, high-capacity DDoS scrubbing, enterprise private networking/interconnect, specialized TCP/UDP proxy, large-scale global network. These require network capacity, locations, partnerships, operational capability and sometimes licensing—not code alone.

## 1. Public site, account and onboarding
- Marketing homepage, product pages, feature pages, pricing, plan comparison, documentation, API docs, status page, changelog, announcements, contact/support, legal/privacy/terms/cookies.
- Sign up, login, logout, email verification, password reset, social login (optional), MFA/2FA, recovery codes, session/device management, login history, trusted devices, security notifications.
- User profile, avatar, language, timezone, theme, accessibility preferences, notification preferences, account export/deletion.
- Organization/workspace creation and switcher, invitations, member management, roles, permissions, ownership transfer, multiple organizations, organization settings.
- Onboarding wizard, checklist, domain setup guidance, verification, DNS/nameserver instructions, setup progress, help widget, empty/loading/error/permission states.

## 2. Dashboard navigation and UX
- Global overview, per-site overview, quick actions, recent activity, favorites, recently viewed, search/command palette, domain switcher, breadcrumbs, notifications/alerts inbox, announcements.
- Reusable table controls: search, filters, sorting, pagination, selection, bulk actions, export, refresh, inline edit, copy, tooltips, help links, keyboard shortcuts, confirmation dialogs, undo where safe, toast messages, skeletons, retry, validation, unsaved-change guard, responsive and accessible layouts.
- Settings areas: account, organization, site, DNS, SSL/TLS, security, cache/performance, analytics/logs, API, billing, team, privacy, notifications, regional defaults, reset-to-defaults.

## 3. Domain onboarding and portfolio
- Add/remove/transfer website to workspace, domain ownership verification, verification methods, activation status, nameserver change detection, domain diagnostics, import/export, bulk import, tags, notes, search/filter/sort/group, ownership transfer, activity/history, expiry monitoring, registrar integration, registration/renewal/transfer/lock/WHOIS privacy (subject to registrar availability), RDAP/WHOIS lookup, hijack/expiry notifications.

## 4. DNS platform
- Records: A, AAAA, CNAME, MX, TXT, NS, SRV, CAA, SOA, PTR where supported; record CRUD, comments, TTL, proxy toggle where applicable, bulk operations, search/filter, duplicate/conflict validation, templates, import/export zone files, history, rollback.
- Propagation checker, DNS lookup, diagnostics, DNS analytics/query logs, health monitoring, API, automation, DNSSEC, secondary DNS, hidden primary, failover, DNS-based steering/load balance, DNS firewall/filtering, DoH/DoT where product supports it.

## 5. CDN, edge fleet and cache
- Edge inventory/regions, node registration, health/capacity, CPU/RAM/disk/network metrics, maintenance/drain, software update, deployment/rollback, config sync, traffic routing, regional routing, failover, latency checks, network map, edge service status. Anycast/BGP only when network supports it.
- Cache content types: static assets, images, fonts, CSS, JS, HTML, selected APIs, media. Cache states HIT/MISS/BYPASS/EXPIRED/STALE; TTL/browser TTL/edge TTL; custom rules by URL/path/extension/query/header/cookie/status/country/device/language; exclusions and bypass; custom cache key; query normalization; selected header/cookie keying; cache revalidation, ETag, Last-Modified, stale-while-revalidate, stale-if-error; cache lock/stampede controls; warming/prefetch; origin shield/tiered cache; cache reserve/persistent cache (future).
- Purge by URL, prefix, hostname, tag and all; purge API, history, job status; analytics cache ratio, hits/misses, cached bytes, origin bytes saved, cache diagnostics. Compression Gzip/Brotli (and other codecs only when supported), HTTP/2, HTTP/3, QUIC, TLS and connection reuse, keepalive, early hints where supported, minification where safe, performance profiles, CDN speed/diagnostic tools.

## 6. Proxy, origins and traffic delivery
- Reverse proxy HTTP/HTTPS; TCP/UDP only in supported product; host/path routing, custom ports, WebSockets, redirects, URL rewrites, request/response header modifications, custom error pages, maintenance mode, development mode, pause proxy/protection.
- Origin hostname/IP, port, protocol, SNI, Host header, TLS verification, certificate options, custom headers, multiple origins/pools, timeouts, retries, connection pooling/keepalive, health checks, failover/failback, latency/error/bandwidth reporting, config history.
- Safety: SSRF and DNS rebinding prevention, block private/loopback/link-local/metadata targets unless explicitly authorized by safe product design, resolve and revalidate at connection time, IPv4+IPv6 validation, avoid shell interpolation, protect secrets, safe config validation and rollback.

## 7. Performance, RUM and optimization
- Site speed, DNS/TLS/connect/TTFB/download timing, origin latency, network latency, synthetic monitoring, real-user monitoring, Web Vitals LCP/CLS/INP, device/browser/region breakdown, trends and comparisons, budgets, alerts, third-party script impact, recommendations and clearly explained scoring methodology.
- Compression, asset optimization, cache presets, browser TTL, connection optimization, script loading controls where safe, performance profiles, WordPress/CMS integrations where planned, diagnostics and test tools.

## 8. Image and media
- Image CDN/transforms: resize, crop, fit, quality, format WebP/AVIF, responsive variants, DPR, metadata removal, presets, URL/API, cache, validation against abuse, library/upload, usage analytics.
- Video/media: upload, storage, encoding/transcoding, adaptive bitrate, HLS and other supported streaming formats, thumbnails, player, playback analytics, signed URLs/access control, live streaming/recording as later scope.

## 9. Firewall, WAF, IP controls and security events
- Visual rule builder and expression editor; validation, preview/test/simulation, priorities, enable/disable, comments, clone, templates, import/export, versions/rollback, dry-run, matching logs, analytics, exceptions, quotas.
- Match IP/CIDR/IPv4/IPv6/country/region/ASN/host/path/query/method/HTTP version/headers/cookies/UA/referer/content type/request size/status/TLS signals/rate/bot signals when available.
- Actions allow/block/challenge/managed challenge/CAPTCHA/log/skip selected controls/rate limit/redirect/rewrite/custom response/temp block.
- Managed rules: OWASP baseline, SQLi, XSS, path traversal, command injection/RCE patterns, known exploits, CMS/WordPress rules, updates, false-positive exceptions, event detail/search/export/retention.
- IP allow/block lists, CIDR, country, ASN, reputation feeds, temporary/automatic bans, named reusable lists, account/site scope, expiry, import/export.
- Security levels/presets, emergency modes, event timeline, threat analytics, notifications.

## 10. DDoS, bots, challenges and rate limiting
- L3/L4/L7 protections, HTTP/SYN/UDP/ICMP/connection flood detection/mitigation where infrastructure supports, anomalies, adaptive mitigation, attack timeline/source distribution/reports, alerts, emergency mode, capacity monitoring, upstream integration.
- Bot categories, verified/good bots, bad bots, scraping, credential stuffing, login abuse, detection confidence/score only if validated, allow/block/challenge rules, analytics, logs, trends, API bot protection.
- CAPTCHA/challenge widget: managed/invisible/non-interactive modes as supported, keys, domains, token validation/expiry/replay defense, preview, analytics, diagnostics.
- Rate limiting: IP/URL/API/login/signup/password-reset keys, burst, fixed/sliding windows or token bucket, custom counting key, threshold/period, response action, Retry-After, exceptions, logs, analytics, test mode.

## 11. API protection and client-side security
- API inventory/discovery, OpenAPI upload/schema validation, endpoint monitoring, JWT/auth checks, API rate limits, abuse/anomaly detection, version/deprecation, sensitive-data checks, security logs, test console, GraphQL controls where supported.
- Client-side script inventory, change/integrity monitoring, third-party domains, suspicious script alerts, payment/form page monitoring, CSP management/reporting, allow/block controls, client security history.

## 12. SSL/TLS and certificate lifecycle
- Automated ACME issuance/renewal, DNS/HTTP validation, Let's Encrypt or other issuer integration, wildcard/multi-host where supported, custom/dedicated cert upload, origin cert, client cert/mTLS, chain/status/expiry, CT monitoring, TLS 1.2/1.3 and minimum-version controls, supported ciphers, HTTPS redirects, HSTS, mixed-content diagnostics, SSL modes, end-to-end origin TLS, private-key protection/rotation, deployment/rollback status, SaaS/custom-hostname TLS, keyless TLS only with suitable infrastructure.

## 13. Load balancing, failover and waiting room
- Load balancers, pools/members, weights, round-robin and supported algorithms, geo/proximity steering, failover, active/passive health checks (HTTP/HTTPS/TCP), intervals/timeouts/thresholds/path/headers/status codes, history, healthy/unhealthy state, auto failover/recovery, logs, metrics, alerts, API.
- Virtual waiting room, templates/branding, queue page, queue size/estimated wait, admission rate, release rate, schedules/event mode, bypass tokens, cookies, queue limits, mobile UI, analytics, alerts, origin overload controls.

## 14. Network and specialized proxy services
- IPv4/IPv6, IP allocation/reputation/geolocation/reverse DNS, static/dedicated/shared IP options, route monitoring; BYOIP/BGP/Anycast only if operationally available.
- TCP/UDP application proxy, supported custom ports/protocols, connection stats, gaming/SSH/RDP/Minecraft specialized protections only after validated infrastructure.
- Advanced: network firewall, private routing, site-to-site, WAN, interconnect/peering, flow analytics, topology, traffic steering, Magic Transit/WAN-style services, regional partner networks.

## 15. Edge compute, workers, containers and workflows
- Worker/project create/edit/deploy/preview, versions/rollback, routes/custom domains, env vars/secrets, dev/stage/prod, CPU/memory/time limits, logs/metrics/traces/errors/usage, templates, Git/CI/CD, CLI/API, pause/delete, traffic rollout.
- Cron/scheduled tasks, event-driven workers, queues/consumers, workflows/steps/retries/history, WebSockets/stateful objects, sandboxed multi-tenant execution, isolation and quotas. Containers/sandboxes as later expansion with secure runtime.

## 16. Pages / frontend hosting and browser products
- Static/frontend hosting, Git integrations, build settings/commands/env, build logs, framework presets, branches/preview URLs, production branch, custom domains, deployment history/rollback, build cache, site analytics, pause/delete.
- Browser automation/headless browser sessions, screenshot/PDF/rendering tasks, sandboxing, session quotas/logs/usage, API (only after secure isolation).

## 17. Storage and databases
- Object storage buckets, objects CRUD, upload/download/multipart, metadata, search/list, quotas, public/private, signed URLs, policies, CORS, credentials, lifecycle, versioning/retention, backup/restore, S3-compatible API, CDN integration, egress/usage tracking.
- KV namespaces/keys CRUD, TTL, bulk ops, listing/API/quotas/analytics.
- SQL DB create/delete, schema/query tools, migrations, backups/restore, metrics/logs, connection pool, credentials/access/quotas.
- Later: vector store/search, durable state, queues/pubsub/event stream, data ingestion/pipelines/query/artifact storage.

## 18. AI platform
- AI gateway/proxy, providers/models, routing/fallback, request logs with privacy controls, token/cost/latency/usage, limits, cache, errors, privacy/retention, keys, analytics.
- Inference/edge AI, embeddings/vector search, RAG, AI Search, agents/state/workflows, web search integration, abuse controls, billing/quotas, AI security.

## 19. Zero Trust / SASE
- App access, identity integrations (SSO/IdPs), MFA, groups, device posture, IP/country conditions, sessions, revoke, policies, audit/access logs.
- Tunnel creation/tokens/agent downloads/install docs, connection health, routes, private apps/network, replicas, disconnect alerts, lifecycle.
- Secure web gateway: DNS/web/URL filtering, category, malware/phishing controls, user/device/network policies, logs/block page/exceptions.
- Browser isolation, download/upload/clipboard controls, sessions, policies.
- CASB/SaaS discovery/shadow IT, DLP/sensitive data detection, endpoint/experience monitoring and private network mesh (later).

## 20. Email and messaging
- Email routing aliases/forwarding destinations verification/rules/catch-all, spam handling, logs/delivery status/errors/analytics.
- SPF/DKIM/DMARC tools and reports, spoof/phishing/malware/domain impersonation, quarantine/logs/alerts.
- Sending API/SMTP, templates/variables, sender verification, delivery/bounce/complaint, suppression lists, retries, webhooks, rate limits.

## 21. Registrar and domain lifecycle (partner-dependent)
- Search/availability, register/renew/transfer, portfolio, nameservers, lock, privacy, payment, expiration alerts, DNS linkage, hijack prevention, access restrictions, RDAP/WHOIS, audit trail. Must be provider/registrar-integrated and compliant.

## 22. Analytics, logs, monitoring, observability
- Requests, visitors (methodology disclosed), bandwidth/cache/origin, status/errors, response/latency percentiles, URLs, countries, IP/UA/device/browser/referrer, date range/time comparisons, exports/reporting.
- Logs for CDN/DNS/WAF/DDoS/bots/origin/SSL/API/workers/tunnels/auth/audit; search/filter/time/IP/request-ID, export, retention, streaming, delivery retry, SIEM integrations.
- Uptime HTTP/HTTPS/TCP/DNS/SSL/origin/API; probes/regions if available, intervals, alerts, recovery, incident history, maintenance, status page.
- Internal monitoring: node/service CPU/RAM/disk/network, queues/jobs, deploys, dependencies, traces/metrics/errors, alert routing, incident timeline, postmortems.

## 23. Billing, usage and entitlement
- Plans/free/trial/monthly/annual/custom, plan comparison, upgrade/downgrade/cancel/resume, feature entitlements, payment methods, history, invoices, GST/tax, refunds, failed-payment retries/dunning, credit, coupons/promos/discounts, billing addresses, usage metering/limits/overages/alerts.
- Limits by plan: sites/domains/records/requests/bandwidth/storage/workers/API/team/log retention; usage history and enforcement.

## 24. Developer ecosystem
- REST API, OpenAPI docs, tokens with scopes/expiry/revoke/last-used, rate limits/logs/errors, SDKs, CLI, Terraform provider (later), integrations, webhooks with secrets/signatures/events/retries/delivery logs/test/replay, automation triggers, playground/snippets, marketplace later.

## 25. Support and customer success
- Help center/search, guides/tutorials/videos/FAQ/troubleshooting, changelog/release notes, support tickets/priorities/status/attachments/history, email/live chat later, community, feedback/feature requests/bug reports, onboarding and enterprise support.

## 26. Super-admin control plane
- User/org/site search and details, status/suspend/reactivate, roles/owners/members, subscriptions/limits/usage, abuse/risk flags, activity/login history.
- Feature flags, plans/pricing/entitlements, global limits/settings, announcements/notifications/templates, maintenance mode, global kill switches.
- Node/region inventory and lifecycle, health/capacity/metrics, proxy/DNS/cache/TLS services, workers/queues/jobs/retries/dead-letter, deploy history, restarts, config rollout/rollback, maintenance, alerts, network map/dependencies, capacity planning.
- Admin MFA/RBAC/IP restrictions/session controls, privileged-action confirmation, audit log, break-glass process, emergency controls.

## 27. Security, reliability, compliance and operations
- Authn/authz, RBAC, tenant isolation, MFA, CSRF/CORS/CSP, secure cookies, session expiry/revoke, rate limits/brute-force, validation/encoding, SQLi/XSS/SSRF/DNS rebinding protections, private/metadata address protections, secret vault, encryption transit/at-rest, key rotation, audit, scans (dependency/container/code), security headers, incident alerts, pentest.
- Backups, restore verification, database/service failover, health/dependency checks, queue retry/dead-letter/recovery, DR, RTO/RPO, graceful degradation, maintenance windows, staged/canary rollout, rollback, feature flags, zero-downtime migration where possible, capacity alerts.
- Privacy policy/terms/cookies/DPA, data retention/deletion/export/consent, regional residency/key controls later, compliance readiness (SOC2/ISO/GDPR/PCI applicability reviewed by professionals), enterprise audit exports.

## 28. Small but critical polish across all screens
- Search/filter/sort/pagination, selection/bulk operations, refresh/export/copy, confirmations, undo, success/error/warning notifications, tooltips/help, save/cancel, unsaved-change warning, validation, required markers, inline edit, shortcuts, accessible labels/focus, mobile/tablet, skeleton/empty/error/permission states, retry, reset defaults, version/history, audit trail, status indicator, last updated timestamp.

## Definition of Done (feature-level)
1. Feature entry has ID, owner/module, scope/priority/dependency/status.
2. UI states and permissions are implemented, not just happy-path screen.
3. API and server-side authorization exist for backend features; tenant isolation verified.
4. Data model/migration and rollback considerations documented.
5. Provider/infrastructure integration is real, or explicitly marked as stub/demo/not enabled.
6. Unit + integration + e2e tests appropriate to risk pass; test output is recorded.
7. Security/abuse cases and failure handling tested.
8. Documentation, user guidance, admin operations and limitations updated.
9. Feature is not marked **Verified** without evidence; no fake live status or invented metrics.
