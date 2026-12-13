# Prompt 18 — OD-2: Envelope encryption for customer objects (R-02) 🔒 BLOCKED (owner decision)

> **Note (2026-12-13 cleanup):** the historical milestone report files referenced below were deleted as redundant (owner direction: keep only essential docs). Their content is summarized in `docs/status.md` and `../worklog.md`. Treat references to deleted files as historical context, not live links.

## Context

`NOVAEDGE_PHASE6_RISK_REGISTER.md` R-02 (High, OPEN): "No envelope encryption
for customer objects (filesystem permissions only; no key rotation)."
Customer storage (`apps/api/src/customer-storage.ts`,
`apps/api/src/native-object-store.ts`) stores bodies plaintext at rest.
This is an architecture/key-management decision — do not implement ad hoc.

## Decision needed from owner

- KMS choice: local keyring (existing pattern: `CERTIFICATE_KEYRING_JSON` /
  `EMAIL_ENCRYPTION_KEYRING_JSON` in `tls-crypto.ts` providers) vs external KMS.
- Per-object DEK + KEK hierarchy vs per-bucket keys; rotation cadence;
  re-encryption strategy for existing objects (lazy on write vs background job).
- Performance budget: encryption on hot PUT/GET paths (streaming AES-GCM).

## Task (after decision)

1. Design note in `docs/` (key hierarchy, rotation, failure modes, backup
   interaction — encrypted backups must remain restorable).
2. Implement in native object store write/read paths (streaming, bounded
   memory — reuse `writeBodyStream` patterns); metadata records key version.
3. Migration/backfill job for existing objects (bounded batches, resumable,
   verifiable counts; never delete plaintext until ciphertext verified).
4. Key rotation CLI mirroring `tls-key-rotation.ts` discipline.
5. Tests: round-trip, tamper detection (GCM tag), wrong-key failure,
   rotation mid-flight, replication of ciphertext bodies (prompts 05/06
   interplay), backup/restore with encrypted objects.
6. Update R-02 status + `../worklog.md`.

## Acceptance criteria

- All customer bodies encrypted at rest; keys never in DB/logs/repo.
- Rotation proven by test; restore-from-backup proven with new keys.
- Typecheck/lint PASS; storage suites PASS on disposable DBs.

## Out of scope

- Client-side encryption. Cache-tier encryption (separate R-07 decision).
