# Product Requirements — NOVAEDGE

## 1. Product vision
Create an original cloud/network services SaaS that gives website owners one place to connect and manage domains, DNS, SSL, proxy/performance, security controls, analytics, plans, and support. Inspired by the breadth of Cloudflare, but independently branded and implemented.

## 2. Users and roles
- Visitor: marketing pages, docs, pricing, status.
- Individual customer: own workspace and sites.
- Organization owner: workspace, members, billing, security.
- Organization admin: site and member administration subject to permissions.
- Editor/technical operator: manage approved website settings.
- Read-only analyst: analytics and status access.
- Platform support: limited support access, logged and controlled.
- Platform admin: platform operations; MFA and audited privileged access required.

Role/permission decisions must be server-side. Support/admin access must not silently bypass audit or tenant privacy.

## 3. Main product modules
### Public website
- Home, product features, use cases, pricing, documentation, FAQ, contact, status page, legal/privacy/terms.
- SEO metadata, sitemap, robots policy, accessible responsive layouts.
- No misleading claims of global CDN/DDoS capability.

### Authentication & account
- Signup, login, logout, email verification, password reset.
- Secure sessions, revocation, optional/required MFA policy.
- Profile, notification preferences.
- Organization/workspace creation and invitations.
- Membership roles and permission enforcement.

### Website/domain onboarding
- Add a domain/subdomain; canonicalize and validate input.
- Domain ownership challenge (DNS TXT or supported safe challenge).
- Display required nameserver/DNS instructions.
- Lifecycle states: pending, verifying, active, error, disabled.
- Delete/disable with confirmation and audit.
- Prevent unauthorized domain claims and duplicate ownership.

### DNS management
- Records: A, AAAA, CNAME, MX, TXT, SRV, NS as provider supports.
- CRUD, TTL validation, record conflict validation, bulk import/export if safely supported.
- Provider adapter abstraction; provider credentials never returned to browser.
- Sync status, last sync, errors, retry with backoff, idempotency.
- Propagation checker must show sampled resolver results and timestamps, not promise instant global propagation.
- DNSSEC status only if provider supports and data is actually checked.

### SSL/TLS
- Certificate metadata/status, issue and renewal jobs where provider/infrastructure supports.
- ACME integration with documented challenge method and prerequisites.
- Expiry alerts; safe key handling; no private key in logs/client.
- TLS settings only where technically applied and tested.
- Distinguish configured, pending, failed, and not supported.

### Reverse proxy and cache (controlled initial scope)
- Website origin setup with validation and SSRF safeguards.
- Proxy health checks and connection status.
- Cache policy configuration, cache purge, cache status metrics if instrumented.
- Restrict origin resolution and re-resolution; block private, loopback, link-local, multicast, reserved, and cloud metadata ranges by default. Validate IPv4 and IPv6. Re-check resolved addresses at connection time. Avoid unsafe redirects.
- Configuration change must validate and use safe reload/rollback.
- Initial implementation can use Nginx/HAProxy or a managed proxy service; document actual architecture.
- Do not promise distributed CDN or high-capacity DDoS protection in MVP.

### Security controls
- Basic WAF/security rules only within actual proxy capabilities.
- IP allow/block controls, rate limiting, rule enable/disable, preview/test mode if feasible.
- Audit changes and show active/unsupported controls.
- No claims of blocking all attacks. Include limits and emergency bypass/rollback procedures.

### Analytics
- Request counts, bandwidth, status codes, cache metrics, security events, time series.
- Event ingestion pipeline and retention policy.
- Aggregated usage tables for efficient dashboard.
- Analytics values must originate from instrumented traffic or documented source; sample data is clearly marked.
- Respect privacy; avoid unnecessary personal data and IP retention; disclose retention.

### Billing and quotas
- Plans (configurable), quotas, usage display, subscription state, invoices, payment-provider integration.
- Provider adapter abstraction. Never store card data.
- Webhook signature verification, idempotency, reconciliation.
- Entitlements enforced on backend, not just UI.
- No live payments without test/production credentials and verified provider configuration.

### API & developer experience
- Versioned REST API, OpenAPI docs, consistent error schema.
- API keys with scopes, expiry/rotation/revocation, hashed at rest where feasible.
- Rate limits, audit events, tenant access.
- SDK only after API stable.

### Admin console
- Overview metrics, user/org/site management, plans, support tickets, platform status, jobs, nodes/integrations, logs, security events, feature flags.
- Admin role separation, MFA, audit trails, least privilege.
- Sensitive support access requires reason and logged workflow.

### Support and notifications
- Support tickets, status and priority.
- Email notifications for verification, SSL expiry, security alerts, billing, invitation.
- Notification delivery status, retry, preference controls.

## 4. Core customer journeys
1. Register → verify email → create workspace → onboarding checklist.
2. Add domain → verify ownership → configure provider → check DNS → active.
3. Create/update DNS record → validation → provider API → sync → display result and audit.
4. Configure origin → safe validation → proxy config generated → test → deploy/reload → health status.
5. SSL setup → challenge → issue → deploy → renewal monitoring → expiry notification.
6. Security rule → validate → preview if available → apply → audit → rollback.
7. Analytics dashboard → date range → metrics from actual telemetry.
8. Select plan → payment provider checkout → webhook verification → entitlement update.
9. Admin action → authorization → reason where sensitive → audit → alert as appropriate.

## 5. Dashboard pages
- Overview
- Websites list and website overview
- DNS
- SSL/TLS
- Security
- Firewall/rate limiting
- Performance/cache
- Analytics
- Settings (origin, domain, notifications, advanced)
- API tokens
- Members
- Billing
- Support
- Profile

## 6. MVP acceptance criteria
- User can create account, verify and log in securely.
- Workspace/organization membership is enforced.
- User can add website/domain and verify ownership through a real challenge.
- DNS management operates against a real configured provider, or is clearly marked unavailable with a test adapter isolated to non-production.
- DNS changes have validation, audit and status feedback.
- SSL status is based on actual certificate/integration checks; automatic issuance is only claimed when configured and tested.
- Reverse proxy/origin feature has SSRF safeguards and safe config deployment, or is not exposed as enabled.
- Security controls are only exposed if implemented at the traffic layer and tested.
- Analytics are based on actual telemetry; no fake numbers presented as live.
- Admin functions are protected, role-limited and audited.
- Billing integration uses verified webhooks and backend entitlements.
- Automated tests, operational docs, backups and restore plan exist.
- Product is deployable to a documented staging environment.

## 7. Out of scope for initial MVP unless approved
- Global edge network/CDN
- Enterprise-scale DDoS mitigation
- Anycast network
- Global load balancing
- Advanced bot detection/AI threat intelligence
- Edge compute marketplace
- Guarantee of uptime or attack absorption without service contracts and capacity testing
- Automatic handling of arbitrary customer origins without safety controls

## 8. Product metrics
Track: signup conversion, verified accounts, domains added, domain verification success, DNS operation success, SSL success, active sites, request/bandwidth totals, cache hit ratio where measured, security rules active, job failure rate, API latency, error rate, churn and support resolution.


## Expanded Scope Reference
The broad product inventory is maintained in `MASTER_FEATURE_INVENTORY.md`; the feature-level tracking ledger is `FEATURE_REGISTRY.csv`. Roadmap milestones and verification gates are in `DEVELOPMENT_ROADMAP.md`. Do not treat the PRD or any dashboard-only implementation as evidence that infrastructure capabilities are live.
