# NOVAEDGE — Development Backlog (Remaining Work)

**Created:** 2026-12-13 · **Purpose:** every remaining development item, broken
into small, independently executable chunks with a ready-to-use prompt per
chunk, plus a worklog so work can resume exactly where it stopped.

## How to use this folder

1. Open [worklog.md](worklog.md) — it records what is done, what is in
   progress, and the exact next step. **Always start there.**
2. Pick the next pending item from the index below (respect dependencies).
3. Open its prompt file in `prompts/` and give that prompt to the coding
   agent (or follow it manually). Each prompt is self-contained: context,
   scope, files, steps, acceptance criteria, and verification commands.
4. After finishing, update [worklog.md](worklog.md) (status, date, evidence)
   and tick the item in the index below. One item = one commit-sized change.

## Rules (from coding-rules.md / agent-prompt.md)

- No fake data, no simulated success, no dead buttons. Honest statuses only.
- Backend is the source of truth for auth/tenant isolation; never trust
  client-supplied organization IDs.
- Run typecheck + lint + relevant tests after every chunk; report real output.
- No commit/push/deploy/DNS/payment changes without explicit owner approval.
- Never weaken security to make tests pass. Never claim production readiness
  from local evidence.

## Index — Batch 1: Documentation & hygiene sync ✅ DONE (2026-12-13)

| # | Item | Prompt | Status |
|---|---|---|---|
| B1-01 | Baseline verification (typecheck/lint/tests/build) | — (done inline) | ✅ Done |
| B1-02 | Remove stray artifacts (`reading`, `resolve`, `transferring`, stale `.next-p*`) | — (done inline) | ✅ Done |
| B1-03 | Rewrite `docs/limitations.md` (was M0-era stale) | — (done inline) | ✅ Done |
| B1-04 | Update `docs/status.md` (Phase 5/6 + continuous summary) | — (done inline) | ✅ Done |
| B1-05 | Sync `FEATURE_REGISTRY.csv` (21 rows → Implemented locally/Partially) | — (done inline) | ✅ Done |
| B1-06 | Correct `architecture.md` stack (Fastify/npm/PostgreSQL, not NestJS/pnpm/Redis) | — (done inline) | ✅ Done |
| B1-07 | Fix false marketing claims (auth/MFA/DNS "not implemented") | — (done inline) | ✅ Done |

## Index — Batch 2: Alerting completion

| # | Item | Prompt | Status |
|---|---|---|---|
| B2-01 | Webhook notification channel (L3-03) | [01-webhook-alert-channel.md](prompts/01-webhook-alert-channel.md) | ✅ Done 2026-12-13 |
| B2-02 | Multi-level escalation tiers (L3-06) | [02-multi-level-escalation.md](prompts/02-multi-level-escalation.md) | ✅ Done 2026-12-13 |
| B2-03 | Re-run DB-backed alerting integration suite on disposable PostgreSQL | [03-alerting-integration-rerun.md](prompts/03-alerting-integration-rerun.md) | ⏳ Pending (needs test DB) |

## Index — Batch 3: Storage hardening

| # | Item | Prompt | Status |
|---|---|---|---|
| B3-01 | Verify superseded generations in integrity scans (L5-03) | [04-storage-superseded-generations.md](prompts/04-storage-superseded-generations.md) | ✅ Code done 2026-12-13; DB test pending (B2-03 pattern) |
| B3-02 | Replica orphan/drift reconciliation (L6-03) | [05-replica-orphan-reconciliation.md](prompts/05-replica-orphan-reconciliation.md) | ⏳ Pending |
| B3-03 | Periodic replica verification sweep (L6-07) | [06-replica-verification-sweep.md](prompts/06-replica-verification-sweep.md) | ⏳ Pending |
| B3-04 | Scheduled rebalance planner (L7-05) | [07-storage-rebalance-planner.md](prompts/07-storage-rebalance-planner.md) | ⏳ Pending |
| B3-05 | Multipart part-level replication design + implementation (L6-04) | [08-multipart-replication.md](prompts/08-multipart-replication.md) | ⏳ Pending (design first) |

## Index — Batch 4: Analytics & metrics completion

| # | Item | Prompt | Status |
|---|---|---|---|
| B4-01 | Hourly→daily rollup compaction + retention (L-05) | [09-rollup-retention-compaction.md](prompts/09-rollup-retention-compaction.md) | ⏳ Pending |
| B4-02 | Percentile histograms for analytics APIs (L-04) | [10-analytics-percentiles.md](prompts/10-analytics-percentiles.md) | ⏳ Pending |
| B4-03 | Non-Linux host-metric collectors (L4-03) | [11-host-metrics-nonlinux.md](prompts/11-host-metrics-nonlinux.md) | ⏳ Pending (low priority) |

## Index — Batch 5: Verification & acceptance

| # | Item | Prompt | Status |
|---|---|---|---|
| B5-01 | Browser acceptance: storage + replication + Phase 6 dashboards (R-05) | [12-browser-acceptance.md](prompts/12-browser-acceptance.md) | ⏳ Pending |
| B5-02 | Full `npm run check` gate on fresh disposable DBs | [13-full-check-gate.md](prompts/13-full-check-gate.md) | ⏳ Pending |
| B5-03 | Remote CI evidence (GitHub Actions green run) | [14-remote-ci-evidence.md](prompts/14-remote-ci-evidence.md) | ⏳ Pending (needs push approval) |

## Index — Batch 6: Owner / Super Admin control center (Roadmap Phase 8)

| # | Item | Prompt | Status |
|---|---|---|---|
| B6-01 | Platform role model + global admin API (design + schema) | [15-owner-admin-foundation.md](prompts/15-owner-admin-foundation.md) | ⏳ Pending (design approval first) |
| B6-02 | Owner dashboard UI (customers, fleet, billing, audit, emergency controls) | [16-owner-dashboard-ui.md](prompts/16-owner-dashboard-ui.md) | ⏳ Pending (after B6-01) |

## Index — Batch 7: Owner decisions required (OD-1…OD-8) — BLOCKED on owner

| # | Item | Prompt | Status |
|---|---|---|---|
| B7-01 | OD-1: Three physical machines for Step 9 validation | [17-step9-physical-machines.md](prompts/17-step9-physical-machines.md) | 🔒 Blocked — owner to provide hardware |
| B7-02 | OD-2: Envelope encryption for customer objects (R-02) | [18-envelope-encryption.md](prompts/18-envelope-encryption.md) | 🔒 Blocked — owner decision |
| B7-03 | OD-3: Malware scanning for customer objects (R-03) | [19-malware-scanning.md](prompts/19-malware-scanning.md) | 🔒 Blocked — owner decision |
| B7-04 | OD-4: S3-compatible endpoint policy (R-07) | [20-s3-endpoint-policy.md](prompts/20-s3-endpoint-policy.md) | 🔒 Blocked — owner decision |
| B7-05 | OD-5: Seed default platform alert rules (L3-04) | [21-default-alert-rules.md](prompts/21-default-alert-rules.md) | 🔒 Blocked — owner thresholds |
| B7-06 | OD-6: Lifecycle expiration enforcement semantics (R-04) | [22-lifecycle-expiration.md](prompts/22-lifecycle-expiration.md) | 🔒 Blocked — owner decision |
| B7-07 | OD-7: Verified sender domain + email encryption key | [23-sender-domain-email-key.md](prompts/23-sender-domain-email-key.md) | 🔒 Blocked — owner provisioning |
| B7-08 | OD-8: Multi-source storage topology (F-01/F-02) | [24-multi-source-topology.md](prompts/24-multi-source-topology.md) | 🔒 Blocked — design milestone |

## Index — Batch 8: External infrastructure (M30) — BLOCKED on environment

| # | Item | Prompt | Status |
|---|---|---|---|
| B8-01 | M30 Phase 1 acceptance drill (digests, budgets, secret files, start/inspect) | [25-m30-phase1-drill.md](prompts/25-m30-phase1-drill.md) | 🔒 Blocked — owner inputs |
| B8-02 | M30 Phase 2: email/monitoring/backup production wiring | [26-m30-phase2-wiring.md](prompts/26-m30-phase2-wiring.md) | 🔒 Blocked — after B8-01 |
| B8-03 | M30 Phase 3: PostgreSQL HA (standby/fencing/promotion drill) | [27-m30-postgres-ha.md](prompts/27-m30-postgres-ha.md) | 🔒 Blocked — after B8-01 |
| B8-04 | M30 Phase 4: Alertmanager delivery + centralized logs | [28-m30-alerts-central-logs.md](prompts/28-m30-alerts-central-logs.md) | 🔒 Blocked — after B8-02 |
| B8-05 | M30 Phase 5: Off-site backup/restore proof | [29-m30-offsite-backup.md](prompts/29-m30-offsite-backup.md) | 🔒 Blocked — after B8-01 |
| B8-06 | M30 Phase 6: Deployment rehearsal + rollback drill | [30-m30-deployment-rehearsal.md](prompts/30-m30-deployment-rehearsal.md) | 🔒 Blocked — after B8-02…05 |
| B8-07 | Public DNS delegation + public DNSSEC validation | [31-public-dns-dnssec.md](prompts/31-public-dns-dnssec.md) | 🔒 Blocked — needs domain/server |
| B8-08 | Public ACME issuance (Let's Encrypt staging → production) | [32-public-acme.md](prompts/32-public-acme.md) | 🔒 Blocked — needs public domain |
| B8-09 | Razorpay live credentials + webhook/settlement verification | [33-razorpay-live.md](prompts/33-razorpay-live.md) | 🔒 Blocked — owner credentials |
| B8-10 | HTTP/3 (QUIC) runtime verification | [34-http3-quic.md](prompts/34-http3-quic.md) | 🔒 Blocked — runtime decision |
| B8-11 | L3/L4 DDoS scrubbing capacity | [35-l3-l4-ddos.md](prompts/35-l3-l4-ddos.md) | 🔒 Blocked — network capacity |

## Index — Batch 9: Expansion features — DEFERRED (not started, by design)

| # | Item | Prompt | Status |
|---|---|---|---|
| B9-01 | Workers / edge compute | [36-workers-edge-compute.md](prompts/36-workers-edge-compute.md) | ⏸ Deferred |
| B9-02 | Pages / static hosting + Git builds | [37-pages-hosting.md](prompts/37-pages-hosting.md) | ⏸ Deferred |
| B9-03 | KV / SQL database product | [38-kv-sql-product.md](prompts/38-kv-sql-product.md) | ⏸ Deferred |
| B9-04 | AI gateway / inference | [39-ai-gateway.md](prompts/39-ai-gateway.md) | ⏸ Deferred |
| B9-05 | Zero Trust (SSO, tunnels, SWG, browser isolation) | [40-zero-trust.md](prompts/40-zero-trust.md) | ⏸ Deferred |
| B9-06 | Registrar (search/register/renew/transfer) | [41-registrar.md](prompts/41-registrar.md) | ⏸ Deferred |
| B9-07 | Video/media transcoding + streaming | [42-video-media.md](prompts/42-video-media.md) | ⏸ Deferred |
| B9-08 | Waiting room / virtual queue | [43-waiting-room.md](prompts/43-waiting-room.md) | ⏸ Deferred |
| B9-09 | TCP/UDP application proxy | [44-tcp-udp-proxy.md](prompts/44-tcp-udp-proxy.md) | ⏸ Deferred |
| B9-10 | Client-side script security monitoring | [45-client-script-security.md](prompts/45-client-script-security.md) | ⏸ Deferred |

## Suggested execution order

1. **B2-03** (alerting DB re-run) + **B3-01 DB verification** — prove today's
   code on a real disposable PostgreSQL before building more on it.
2. **B5-02** full check gate, then **B5-01** browser acceptance.
3. **B3-02 → B3-03 → B4-01** storage/analytics hardening (small, safe).
4. **B6-01/B6-02** Owner center (needs design approval checkpoint).
5. **Batch 7** as owner decisions arrive; **Batch 8** when real
   server/domain/credentials exist; **Batch 9** only after production launch.
