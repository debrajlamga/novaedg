# Design System and UX Requirements

## Visual direction
Original, premium infrastructure SaaS. Clear, calm, trustworthy. Use a light neutral dashboard by default with optional dark mode only after baseline polish. Avoid copying Cloudflare's exact layout, brand, orange usage, typography or iconography. Choose an original brand palette and logo.

## Layout
- Desktop: fixed/compact sidebar, top bar with workspace, breadcrumbs, search/help, notifications and profile.
- Mobile: responsive sidebar drawer, touch-friendly controls, simplified tables/cards.
- Marketing: spacious hero, concise value proposition, product illustration/diagram, feature sections, pricing, FAQ and CTA.
- Dashboard: consistent page header, status cards, charts, tables and action panels.

## Navigation
Customer:
Overview
Websites
  website selector
  Overview
  DNS
  SSL/TLS
  Security
  Firewall
  Performance/Cache
  Analytics
  Settings
Account:
Members
API tokens
Billing
Notifications
Support
Profile

Admin:
Overview
Users
Organizations
Websites
Plans/Billing
Support
Integrations/Nodes
Jobs/Queues
System health
Security/Audit
Settings

## UI behavior
Every interactive control must work or be explicitly disabled with reason. All pages need loading, empty, error, success states. Destructive actions require confirmation and clear scope. DNS changes show validation and status. High-impact security/proxy actions include preview where feasible and rollback details.

## Component baseline
Buttons, form fields, selects, modal/dialog, toast, badges, cards, tables, pagination, tabs, breadcrumbs, charts, status indicator, empty state, skeleton, error boundary, confirmation dialog, date range selector, mobile nav.

## Accessibility
Semantic headings, keyboard operation, focus visibility, form labels/errors, contrast, reduced motion, accessible charts/tables, no color-only status.

## Responsive QA
Check widths around 360px, 768px, 1024px, 1440px. Avoid horizontal overflow. Tables have mobile adaptation. Dashboard charts readable on small screens.

## Content tone
Plain, helpful, honest. Explain DNS propagation, SSL status, provider configuration and feature limitations. Never show fabricated traffic, security or uptime values as live data.

## M1 implementation

The public website's implemented color, typography, spacing, logo, icon and
component tokens are documented in
[docs/M1_DESIGN_SYSTEM.md](docs/M1_DESIGN_SYSTEM.md). Its SVG architecture
illustrations are conceptual and are labeled as non-operational. No external
brand assets, customer logos or fake service data are used.
