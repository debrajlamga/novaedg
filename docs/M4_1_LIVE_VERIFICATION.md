# M4.1 Live Domain Verification

## Status

Live TXT, CNAME and HTTP verification evidence is **BLOCKED**. The local
environment has no controlled public DNS zone or public HTTPS challenge
endpoint, so it is not possible to publish and independently resolve a real
challenge without fabricating evidence.

## Implemented

- Cryptographically random 256-bit verification tokens.
- Exact TXT and CNAME instructions.
- Exact HTTPS challenge URL and response body instructions.
- Independent public resolver agreement for DNS TXT/CNAME checks.
- Configurable resolver list using `DOMAIN_VERIFICATION_RESOLVERS`.
- Challenge expiry, retry invalidation and replay protection.
- NXDOMAIN, no-data, SERVFAIL and timeout handling.
- Bounded DNS and HTTP checks.

## Independent resolver behavior

The verification service queries each configured public resolver separately.
For two configured resolvers, TXT/CNAME verification requires matching evidence
from at least two independent answers. One resolver is accepted only for
deployment configurations that intentionally provide one resolver.

## Actual live evidence

- No controlled public domain is available.
- No public TXT record was published.
- No public CNAME target was published.
- No public HTTPS challenge endpoint was deployed.
- Therefore no successful TXT, CNAME or HTTP public verification is claimed.

The browser UI did generate real local challenge data for TXT, CNAME and HTTP
and generated exact instruction values. That evidence proves UI/API behavior,
not public DNS or HTTP ownership.
