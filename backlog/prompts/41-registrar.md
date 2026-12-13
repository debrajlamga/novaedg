# Prompt 41 — Registrar (search/register/renew/transfer) ⏸ DEFERRED (expansion)

## Context

Registry NE-0058 (Expansion, Not Started) + NE-0104 (partner/compliance
checklist). Domain *management* for customer-owned domains exists (M4);
domain *registration* does not. Registrar status brings ICANN/registry
compliance, escrow, and abuse obligations — a business/legal decision
before any code.

## Preconditions

- Owner selects accredited registrar partner/reseller program; compliance
  checklist (NE-0104) completed with qualified advice.
- Pricing/markup + renewal policy decided (ties to billing, prompt 33).

## Task outline (when unblocked)

1. Design doc: partner API abstraction (capabilities: search, register,
   renew, transfer, WHOIS privacy, DNSSEC DS upload into existing DNSSEC
   flows), failure/edge cases (pendingDelete, redemption, transfer locks).
2. MVP: search + register + renew for one TLD set; domains land in existing
   ManagedDomain model with verification flow unchanged; DNS zone creation
   offered inline.
3. Billing integration: registration fees via Razorpay (prompt 33), renewal
   dunning emails via native email (prompt 23 domain).
4. Abuse/compliance ops: verification of registrant data, dispute intake
   runbook, audit trail.
5. Tests: partner sandbox end-to-end; transfer-in/out drills; expiry grace
   behavior. Registry NE-0058 + WORKLOG per chunk.

## Acceptance criteria (MVP)

- Real (sandbox-partner) registration → DNS live → renewal charged →
  transfer-out possible. Compliance checklist signed off.

## Out of scope

- Auction/marketplace. Bulk portfolio tools (phase 2).
