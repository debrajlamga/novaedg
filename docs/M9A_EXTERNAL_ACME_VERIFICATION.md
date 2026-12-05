# M9A — External ACME & TLS Verification

## Result

**INCOMPLETE — external infrastructure and verification are unavailable.**
This check did not register an ACME account, create an order, change DNS, issue
a certificate, or activate TLS. M9 remains locally implemented; no production
issuance or readiness is claimed.

Checked on 2026-12-03. No code or runtime configuration was changed.

## Prerequisite checks

| Requirement | Observation |
|---|---|
| Official staging directory | `https://acme-staging-v02.api.letsencrypt.org/directory` returned HTTP 200. This is directory reachability only, not account registration or issuance. |
| ACME contact | `TLS_CERTIFICATE_EMAIL` is empty. |
| Certificate encryption key | `CERTIFICATE_MASTER_KEY` is absent. No key was generated or written. |
| ACME directory configuration | Neither `ACME_DIRECTORY_URL` nor `ACME_STAGING_DIRECTORY_URL` is configured. The existing code defaults to the supported Let's Encrypt staging directory. |
| DNS provider | A provider setting exists, but `DNS_PROVIDER_CREDENTIAL_REF` is empty. No provider credentials were found or used. The current worker has no external provider API adapter; it writes TXT rows only to the local NOVAEDGE DNS database. |
| Public domain/ownership | A configured API hostname resolved to two non-global addresses. Public ownership, public delegation and an externally controlled challenge hostname could not be verified. No domain value or address is reproduced here. |
| Public HTTP-01 endpoint | Not tested: there is no publicly routable API/challenge address or runtime endpoint configured. |
| Runtime synchronization | `PROXY_SYNC_DIR` is absent; no external proxy runtime is configured for this verification. |

The existing DNS-01 worker creates TXT records in an active NOVAEDGE database
zone. It does not call an external DNS provider API. With no credential
reference, public delegation evidence or public authoritative endpoint, that
path cannot establish a public ACME challenge. No challenge record was created.

## ACME and certificate evidence

- **Account:** No M9A staging account was registered. The configured contact
  and certificate master key required by the account-creation path are absent.
- **Order/authorization:** No order or authorization was created; there is no
  order URL or successful challenge status to report.
- **Certificate:** No certificate was issued or retrieved. There is no
  fingerprint, SAN, expiry, chain-validation or encrypted-storage result from a
  real staging certificate.
- **Runtime activation:** No certificate was delivered to a live proxy. No
  real acknowledgement, `ACTIVE` database transition or restart recovery was
  observed.
- **TLS handshake:** No handshake against a controlled public hostname was
  attempted or claimed.
- **Dashboard:** Prior authenticated local browser acceptance verified the
  dashboard's real-API empty state only. It did not exercise a live ACME
  account, challenge, issued certificate, replacement or revocation.

The local implementation continues to restrict ACME directory URLs to
supported provider endpoints, enforce HTTPS with redirects disabled, encrypt
secrets at rest, validate certificate hostname/key/validity and supplied-chain
signatures, and activate only on matching runtime acknowledgement. Those
controls are covered by local tests, not by external issuance evidence.

## Regression and safety evidence

The focused TLS/ACME/proxy synchronization regression run passed **88/88**
with zero failures or skips. This includes ACME directory/key handling,
certificate validation, atomic SNI replacement rollback and proxy
synchronization. The immediately preceding M9 Gate #1 and Gate #2 each passed
the database-backed API suite **165/165** (including lifecycle, tenant and
authorization coverage) and Web suite **10/10**; no source code changed after
those gates. Gates were not rerun because this M9A work made no code changes.

No database was accessed during this M9A check. The prior M9 disposable test
database/container had been stopped; `novaedge_m2_dev` was not contacted or
modified. No secrets or private-key material were printed or recorded.

## Unblocking requirements

An operator must provide, through the approved secrets mechanism:

1. A verified, externally controlled hostname with publicly routable DNS and
   either an implemented/supported external DNS-01 provider adapter and
   securely provisioned credential reference, or a reachable HTTP-01 endpoint.
2. A valid ACME contact email.
3. A secure 32-byte `CERTIFICATE_MASTER_KEY`.
4. A private `PROXY_SYNC_DIR` shared only with the intended trusted runtime.
5. Explicit staging-only ACME configuration; production ACME remains out of
   scope.

After those prerequisites are independently confirmed, repeat public DNS or
HTTP challenge verification, issue a real staging certificate, verify its
chain/hostname/fingerprint and encrypted storage, then prove runtime
acknowledgement and a real TLS handshake. Do not infer any of these results
from local tests or database state.

**Final verdict: INCOMPLETE — External infrastructure or verification
unavailable.**
