# M9 — TLS, ACME and Certificate Lifecycle

## Status

**INCOMPLETE — local implementation and acceptance gates passed; external ACME
staging verification remains blocked.** The repository has ACME account and
certificate lifecycle APIs, an encrypted certificate store, a leased worker,
proxy runtime delivery/activation, and an API-backed dashboard. Do not infer
public issuance, production availability or CA validation from local database
state. The external prerequisite check and exact outcome are recorded in
[M9A_EXTERNAL_ACME_VERIFICATION.md](M9A_EXTERNAL_ACME_VERIFICATION.md).

## API

All routes use `/api/v1` and browser session authentication. Organization
membership is checked for reads; writes require Developer/Admin/Owner as
appropriate, while account registration, revocation and deletion require
Owner/Admin. Unknown cross-organization resources return 404. Request bodies
are strictly validated and responses omit all key/certificate PEM and
ciphertext.

| Method | Path | Purpose |
|---|---|---|
| POST | `/tls/acme/accounts` | Queue an organization ACME account registration. |
| GET | `/tls/acme/accounts?organizationId=...` | List accounts and persisted status. |
| GET | `/tls/acme/accounts/:id` | Read a tenant-authorized account status. |
| POST | `/tls/certificates` | Request issuance for enabled, verified organization hostnames. |
| GET | `/tls/certificates?organizationId=...` | List persisted lifecycle and activation status. |
| GET | `/tls/certificates/:id` | Read certificate, challenge, order, renewal and runtime state. |
| GET | `/tls/certificates/:id/history` | Read bounded lifecycle events. |
| POST | `/tls/certificates/:id/renew` | Queue renewal. |
| PATCH | `/tls/certificates/:id/renewal` | Configure the renewal lead time (7–60 days). |
| POST | `/tls/certificates/:id/replace` | Queue a separate successor certificate. |
| POST | `/tls/certificates/:id/revoke` | Revoke with the issuing CA; persist revocation only after CA confirmation. |
| DELETE | `/tls/certificates/:id` | Soft-delete and clear encrypted key/certificate material. |
| GET | `/.well-known/acme-challenge/:token` | Serve only a pending, unexpired encrypted HTTP-01 challenge. |

The certificate endpoint validates hostnames against enabled and verified
organization hostnames. DNS-01 selects the longest active NOVAEDGE DNS zone and
persists the TXT record in the local DNS database; no external DNS provider
adapter is implemented. HTTP-01 tokens are rate-limited, expire, and return
no-store responses. Expired DNS-01 challenge records are deleted by the worker.

## Key storage and runtime activation

ACME account keys, challenge secrets, issued certificate PEM and private keys
use AES-256-GCM with 12-byte random nonces and authentication tags. The
database stores ciphertext, IV, tag and an encryption key version. `CERTIFICATE_MASTER_KEY`
is a legacy version-1 input; versioned keyrings use
`CERTIFICATE_KEYRING_JSON` and `CERTIFICATE_ACTIVE_KEY_VERSION`. The provider
interface is independent of a future KMS/HSM implementation, but no KMS/HSM
provider is currently integrated. Plaintext key material is never part of API
DTOs, runtime manifests, acknowledgements or logs.

The authenticated TLS operations API reports real configuration and persisted
state, including key versions, rotation progress, renewal-worker heartbeat,
tenant-scoped certificate failures and the ACME trust policy. It reports ACME
provider connectivity as `NOT_VERIFIED` until a real provider connection has
been verified.

The proxy process is the trusted TLS runtime boundary. It loads encrypted
material by tenant-scoped certificate ID and fingerprint, decrypts to temporary
Buffers in memory, validates validity dates, each certificate signature,
hostname SAN coverage, private-key matching and anchoring in the maintained
Node.js trusted-root set, constructs OpenSSL secure contexts, then zeroes the
temporary Buffers. It builds the complete next SNI context map before atomically
swapping the runtime snapshot. Failed validation leaves the previous in-memory
contexts active. This is best-effort Buffer clearing, not a claim of guaranteed
runtime memory erasure.

The control plane marks a certificate `ACTIVE` only after a recent runtime
acknowledgement matches the desired generation/hash and confirms the same
tenant, certificate ID and fingerprint as active. A database `ISSUED` state is
not runtime activation evidence. Stale/missing acknowledgements do not activate
records. The runtime keeps its prior snapshot on failed reload; scheduled and
manual replacements use separate linked records, so the prior encrypted key
remains available until acknowledgement.

The ACME client accepts only approved HTTPS staging directories, uses Node's
trusted CA set with hostname verification and TLS 1.2 minimum, disables
redirects and environment proxy routing, and rejects DNS answers that include
non-public addresses. Tenant-controlled directories and production ACME are
rejected. The proxy HTTPS listener requires TLS 1.2+, uses a bounded handshake
timeout and negotiates HTTP/1.1 only; HTTP/2 and HTTP/3 are not claimed.

Public CA issuance, public hostname ownership and client handshake verification
remain blocked by M9A's missing external domain/challenge infrastructure. Public
proxy listeners, distributed runtime control, HSM/KMS custody and multi-instance
acknowledgement are not claimed.

## Email and support compatibility

Lifecycle email delivery uses SMTP only when a host, port and sender are
configured and a real SMTP server accepts the message. Persisted delivery
history distinguishes `DELIVERED`, `DELIVERY_FAILED` and `SKIPPED`; an
unconfigured provider is not represented as delivered. Key material is never
included in notifications.

History metadata includes compatibility fields for NOVAEDGE's
staff-operated support workflow (`internal_staff_only`,
`supportSystemImplemented: false`, and ticket-compatible certificate context).
No ticketing or customer-support system is implemented.

## Verification and outstanding work

M9B verification is recorded in
[M9B_TLS_PRODUCTION_SECURITY.md](M9B_TLS_PRODUCTION_SECURITY.md). The latest
focused TLS/proxy suite passed 92/92; the full API suite passed 170/170 and
the Web suite passed 10/10, with zero skipped tests. API/Web typecheck and lint,
Prisma validation, Compose validation and dependency audit passed. Both
disposable PostgreSQL databases applied all 23 migrations and reported the
schema up to date. Gate #1 and Gate #2 each passed consecutively with no source
changes between them; each built all 78 Web routes, passed the explicit
Proxy/TLS/ACME suite 92/92 and reported zero dependency vulnerabilities. See
the [M9B verification report](M9B_TLS_PRODUCTION_SECURITY.md) for exact scope
and limitations.

Authenticated browser verification created a local development user and
organization, loaded real TLS operations/account data from the API, and queued
a persisted ACME account in the isolated test database. It displayed the
account as `PENDING`, key version 1, and provider connection `NOT_VERIFIED`;
no live ACME registration was performed. The TLS dashboard had no horizontal
overflow at 360, 390, 768, 1024, 1440 and 1920 px. Browser testing did not
exercise issuance, replacement or revocation; focused API integration tests
cover authorization, persistence and lifecycle failure behavior.

The public Let's Encrypt staging directory returned HTTP 200, but an issuance
order was not created. M9A found no certificate master key, ACME contact email,
DNS provider credential reference or proxy synchronization directory. The
configured API hostname resolved only to non-public addresses, and public
hostname ownership/delegation could not be established. The current DNS-01
worker writes challenge records into NOVAEDGE-managed database zones; it is not
an external DNS-provider integration. No HTTP-01/DNS-01 validation, issuance,
certificate fingerprint, runtime activation or public TLS handshake is
claimed. See the [M9A external verification record](M9A_EXTERNAL_ACME_VERIFICATION.md)
for exact checks and blockers.
