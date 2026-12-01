# M4 Domain API Reference

Base path: `/api/v1`. Authentication and organization membership remain
mandatory. Mutations require applicable Owner/Admin/Developer roles.

| Method | Path | Purpose |
|---|---|---|
| POST | `/domains` | Add a normalized managed domain. |
| GET | `/domains` | List organization domains with cursor pagination and filters. |
| GET | `/domains/overview` | Database-backed domain totals. |
| GET | `/domains/:id` | Read domain details. |
| PATCH | `/domains/:id` | Update project, label, notes and expected nameservers. |
| DELETE | `/domains/:id` | Remove domain configuration. |
| POST | `/domains/:id/verify` | Start or check TXT, CNAME or HTTP ownership. |
| GET | `/domains/:id/verification` | Read latest verification state and instructions metadata. |
| POST | `/domains/:id/verification/retry` | Invalidate active challenge and issue a fresh one. |
| GET | `/domains/:id/nameservers` | Read expected/observed nameservers. |
| POST | `/domains/:id/nameservers/check` | Query NS and SOA records. |
| GET | `/domains/:id/dns` | Read DNS-zone linkage and records. |
| POST | `/domains/:id/dns/associate` | Associate/disassociate an existing same-organization zone. |
| GET | `/domains/:id/status` | Read server-derived domain status. |
| GET | `/domains/:id/history` | Read retained domain events. |

Raw verification tokens are not persisted or returned after the issuing
response. Registration and authoritative DNS activation are explicitly absent.
