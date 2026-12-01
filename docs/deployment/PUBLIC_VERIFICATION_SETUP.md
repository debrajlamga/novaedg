# Public Verification Environment Setup

No public domain, DNS provider account or TLS certificate is assumed.

## User-provided inputs

Do not send credentials to chat. Configure them in an environment file,
deployment secret store or GitHub Secrets.

Provide:

- A controlled test domain or subdomain.
- DNS-provider console/API access owned by the domain owner.
- A public API or reverse proxy hostname.
- A valid publicly trusted TLS certificate.
- Database and deployment credentials.
- DNS resolver choices, defaulting to independent public IP resolvers.

## TXT test

Create `_novaedge-verification.<domain>` as TXT with the exact issued token.
Resolve through at least two independent configured public resolvers.

## CNAME test

Create `_novaedge-verification.<domain>` as CNAME to the exact issued target.
Record resolver answers and timestamps. Remove test records after testing.

## HTTP/HTTPS test

Serve the exact token as the body of:

`/.well-known/novaedge-domain-verification`

Use HTTPS for the production challenge and a certificate valid for the domain.
Never disable TLS certificate verification.

## External evidence required

Return sanitized evidence containing resolver IP, timestamp, response status,
matched record/target and HTTP status/certificate result. Never include private
tokens beyond the challenge record being intentionally published.
