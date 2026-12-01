# M4 Domain Security

- Organization membership and role checks protect every domain operation.
- Project and DNS-zone links are constrained by organization in the database.
- Domain names, nameservers and project relationships are server-validated.
- Verification tokens are random and digest-only; public APIs do not return
  stale secret values.
- Challenges expire, attempts are capped and verification routes are
  rate-limited.
- HTTP verification resolves addresses and rejects loopback, private,
  link-local, multicast and metadata ranges. It pins resolved public IPv4/IPv6
  addresses, disables redirects, limits response size and uses a short timeout.
- DNS rebinding and DNS-answer/private-address restrictions are treated as
  challenge failures.
- Domain history is append-only through public APIs and retains only IDs,
  snapshots and request IDs.

No domain registrar, WHOIS, authoritative provider or persistent monitoring
worker is exposed as operational in M4.
