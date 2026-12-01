# M7 DNSSEC Security Review

## Implemented protections

- Signed snapshots are checked for matching zone/key identity and SOA serial
  before activation. Incomplete or invalid snapshots do not replace the active
  signed snapshot.
- DNSSEC-enabled DO queries fail closed when signatures are expired, not yet
  valid or missing from a returned RRset/proof.
- Responses contain public DNSKEY material only. Private signing keys are
  encrypted using the existing M6 AES-256-GCM storage model and are not returned
  by APIs or included in audit metadata.
- DNSSEC key/signing/rollover mutations retain the existing organization and
  elevated-role authorization checks.
- DNS packet parsing is bounded, malformed EDNS is rejected, and UDP replies
  have a 1232-byte ceiling with truncation signaling for TCP retry.
- The DNSSEC status API and dashboard explicitly deny public-operation claims.

## Limits and production requirements

- AES-GCM application-level encryption does not provide HSM-grade custody.
  Production use requires an approved KMS/HSM-backed key strategy, access
  separation, rotation, backup and recovery procedures.
- The signer currently requires an authorized manual sign operation after
  changes; automatic update-triggered signing is not implemented.
- There is no durable per-zone independent validator result. The local `delv`
  fixture test is independent evidence for that fixture only.
- NSEC3, public delegation, parent DS changes, public validation, multi-server
  replication and comprehensive key-rollover orchestration are not implemented.
- No production threat-model review, external penetration test or HSM/KMS audit
  is claimed.
