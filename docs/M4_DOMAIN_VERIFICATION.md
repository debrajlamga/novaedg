# M4 Domain Ownership Verification

Ownership challenges use a cryptographically random 256-bit token. Only a
SHA-256 digest is stored. TXT/CNAME/HTTP instructions are delivered once at
challenge creation.

- TXT: publish the token at `_novaedge-verification.<domain>`.
- CNAME: publish the split token hash under the verification name.
- HTTP: serve the exact token body over HTTP at
  `/.well-known/novaedge-domain-verification`.

Challenges expire after the configured TTL, default 24 hours. Retry replaces
the old challenge and increases replay protection. Attempts are bounded and
rate-limited. A successful check sets `VERIFIED`; a failed check sets `FAILED`
and requires retry. Verification never activates DNS.
