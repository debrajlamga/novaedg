# M4.1 DNS Security Testing

## Implemented protections

- Unique, operator-configured resolver IPs.
- Public IPv4/IPv6 filtering.
- Loopback, private, link-local, multicast and metadata range rejection.
- DNS answer pinning for HTTP verification.
- Re-resolution and intersection of destination IP answers.
- HTTPS with certificate verification enabled.
- Redirects are not followed.
- Request timeout and response-size limits.
- Challenge tokens are digest-only and never logged.
- Expiration and attempt limits prevent replay.

## Automated tests

The test suite covers independent resolver agreement, mismatched resolver
answers, private and link-local addresses, IPv6 private ranges, rebinding
answer changes and exact HTTP body matching.

Additional API tests cover challenge expiry, failed retries and organization
isolation.

## Remaining security limitations

- Real public DNS rebinding and HTTP redirect behavior are not evidenced
  because no controlled public endpoint exists.
- DNSSEC validation of recursive answers is not implemented.
- `resolvePublicDomainAddresses` is pinned against a re-resolution result,
  but deployment-level DNS transport and egress monitoring remain operational
  controls.
- HTTP challenge deployment must use valid publicly trusted TLS.
