# M3 DNSSEC Design — Planned

DNSSEC signing is not implemented. NOVAEDGE has no authoritative DNS
deployment, signing pipeline, HSM/KMS integration, or production key custody.
No DNSSEC private keys are created or stored by the M3 control plane.

## Record and signing model

A future implementation will need to serve DNSKEY records, calculate DS
digests for parent delegation, sign authoritative RRsets with RRSIG, and
maintain denial-of-existence records using NSEC or NSEC3. These are
provider/signing outputs, not ordinary user-editable record content. The
current generic record API does not claim DNSSEC validation or signing.

## Key management requirements

- Generate keys inside an approved KMS/HSM or isolated signer; private key
  material must never be returned through the dashboard, API, logs, backups,
  or general application database.
- Separate KSK/ZSK roles where the selected signing architecture requires
  them; define algorithm/key-size policy, parent DS submission, rollover
  timing, overlap and emergency revocation before enabling zones.
- Sign and publish atomically with serial management, TTL/propagation
  planning, replay protection, audit records, and rollback to a known
  consistent signed zone.
- Restrict signing authority to a narrowly scoped service identity; rotate
  credentials and keys through a rehearsed, monitored procedure.
- Test online signing, offline signing and provider-managed signing options
  against the chosen authoritative DNS architecture before choosing one.

## Gate

DNSSEC remains **Planned** until provider selection, key custody threat model,
rotation/restore drill, resolver validation tests, deployment monitoring and
independent security review are complete.
