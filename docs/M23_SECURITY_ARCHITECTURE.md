# M23 — Production Security Hardening & Zero Trust Foundation

## Status

**PARTIAL — one verified medium-severity tenant data exposure was fixed and
the complete local acceptance gates passed. M23 is not complete.** Production
deployment, independent penetration testing, external identity/provider
verification and broad production security assurance remain outstanding. The
50–70 million customer figure is an architectural target, not a capacity claim.

## Existing controls reused

- **Authentication and sessions:** signed access sessions are checked against
  active, unexpired, unrevoked refresh-token families; refresh rotation detects
  reuse and revokes the family. Email verification remains email-only.
- **Authorization and tenant context:** organization endpoints require a user
  session and membership in the path organization. Queue job counts and job
  records are queried with that organization ID. Existing role checks govern
  mutations.
- **Service identities:** queue workers use independent high-entropy
  credentials, digest-only storage, expiry, rotation/revocation and audited
  lifecycle operations. Worker API authentication fails closed.
- **Application/network controls:** Fastify disables `trustProxy`, applies a
  bounded request body limit, uses Helmet and explicit CORS. Existing reverse
  proxy controls include address validation, DNS pinning/revalidation,
  request-framing checks, conservative retry behavior, bounded cache keys,
  tenant-scoped policies and redacted events.
- **Operational security:** M21 provides protected, bounded security metrics
  and alerts. M22 provides age-encrypted PostgreSQL backups and isolated local
  restore/PITR evidence. These controls have not been independently reviewed
  or externally deployed by M23.

## M23 change: queue-worker telemetry

The organization jobs overview previously combined tenant-filtered job counts
with a global `QueueWorkerHeartbeat` query. That model has no tenant key, so a
member of any organization could see worker identifiers, status, concurrency,
active job counts and heartbeat times.

The overview now returns only job counts scoped to the authorized organization
and its update timestamp. The worker-heartbeat query and worker telemetry UI
were removed; no global or cross-tenant worker data is returned to customers.
Operational worker health remains available through the existing protected
operator metrics rather than this customer organization endpoint.

The regression test creates a global heartbeat with a distinctive test-only
identifier in the guarded disposable database, requests the overview as an
organization member and verifies that the response has no `workers` field and
does not contain that identifier. It also retains existing cross-organization
404 and role-denial assertions.

## Trust boundaries and default-deny expectations

1. Authenticate each request with a currently active user session or a
   purpose-built scoped API key; endpoints that require user identity reject
   API keys.
2. Derive tenant access from persisted membership and validate every referenced
   tenant-owned object against the selected organization.
3. Keep service-worker credentials separate from customer sessions and do not
   expose worker identities or fleet health through tenant APIs.
4. Do not trust caller-supplied forwarding headers as a network identity.
5. Fail closed when required authentication, authorization, security policy,
   attachment scanning or worker credential checks fail.
6. Exclude credentials, private keys, raw customer identifiers and unbounded
   user-controlled labels from logs and metrics.

These are implementation expectations and locally tested paths, not a claim
that every route or deployment has been independently certified.

## Remaining gaps and boundaries

- Customer and support-staff MFA, recovery codes, social login and trusted
  device management are not implemented. Email verification remains email
  only; no SMS/phone OTP was added.
- No HSM/KMS integration is configured or claimed. Secret rotation and
  production key custody remain operator responsibilities.
- Production TLS, secret distribution, database encryption configuration,
  ACME/DKIM custody and remote key-access auditing require external
  configuration and verification.
- M22 S3/off-site storage was not configured or tested. No production recovery
  objective or off-site protection is claimed.
- WAF, firewall, DDoS and bot protections are application-level controls.
  L3/L4 filtering, upstream scrubbing and public provider effectiveness are
  not implemented or externally verified.
- Production image immutability/signing, CI provenance/SBOM policy and
  independent supply-chain attestation remain incomplete. The current lockfile
  audit reported no known npm vulnerabilities at review time; that is not a
  lasting guarantee.
- Local gates do not constitute an independent penetration test, public
  deployment review or high-scale capacity test.

The historical M14 database incident remains **UNKNOWN / INSUFFICIENT
EVIDENCE**. M23 did not contact, migrate, recover, modify or clean up
`novaedge_m2_dev`.
