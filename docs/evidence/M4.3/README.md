# M4.3 Evidence Directory

This directory contains sanitized evidence for M4.3. It must not contain:

- passwords
- private keys
- API or refresh tokens
- database credentials
- cloud credentials
- personal or secret environment values

Public evidence should record method, timestamp, resolver or endpoint,
sanitized response status and outcome. Mock or synthetic DNS/HTTP tests must
never be placed in this directory as live public evidence.
