# Prompt 40 — Zero Trust (SSO, tunnels, SWG, browser isolation) ⏸ DEFERRED (expansion)

## Context

Registry NE-0050–0054 (Expansion, Not Started): app access + IdP integrations,
tunnel agent, secure web gateway, browser isolation, CASB/DLP. Marketing
products `zero-trust`, `tunnels`, `identity` are Planned with honest FAQs
(local auth exists; Zero Trust access does not). This is several products —
sequence them; do not start all at once.

Read first: `feature-inventory.md` §16–17, marketing entries for
zero-trust/tunnels/identity in `apps/web/src/content/marketing.ts`.

## Preconditions

- Core platform production-live (Batch 8).
- Identity foundation decision: build IdP integrations (OIDC/SAML) against
  existing local auth (`auth.ts`, MFA in `security-mfa.ts`) — design doc
  first, including group mapping and deprovisioning semantics.

## Suggested sequence (one chunk each)

1. **Identity integrations (NE-0050 part)**: OIDC provider support for
   customer orgs (login with external IdP), group→role mapping, SCIM-lite
   or manual provisioning decision. Tests: login, deprovision kills
   sessions, group change propagates.
2. **App access policies**: per-application access rules evaluated at proxy
   (identity-aware allow/deny) — reuse proxy policy chain; audit every
   decision. No tunnel agent yet (browser-to-edge only).
3. **Tunnels (NE-0051)**: connector agent (separate repo/binary decision),
   outbound-only connection, token rotation, health visibility. Security
   review checkpoint mandatory before beta.
4. **SWG / browser isolation / CASB (NE-0052–0054)**: each is its own
   design + legal/privacy review. Do not bundle.

## Acceptance criteria (per chunk)

- Real IdP login + policy enforcement proven in staging; revocation proven.
- Marketing copy updated only when the chunk is live (keep FAQs honest).

## Out of scope

- Endpoint/device posture agents until chunk 1–2 prove out.
- Replacing local auth (integrations sit alongside it).
