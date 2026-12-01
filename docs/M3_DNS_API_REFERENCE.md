# M3 DNS API Reference

Base path: `/api/v1`. Requests use JSON except zone-file export, which is
downloadable text. Authentication uses the existing session cookie. Errors use
the shared `{ "error": { "code": "...", "message": "...", "requestId": "..." } }`
shape. The generated document is available at `/api/v1/openapi.json`.

## Zones

| Method | Path | Access / behavior |
|---|---|---|
| POST | `/dns/zones` | Owner/Admin; create a normalized, unique `PENDING` zone; optional project must belong to the same organization. |
| GET | `/dns/zones?organizationId=&status=&search=&limit=&cursor=` | Organization member; paginated, searchable inventory. |
| GET | `/dns/overview?organizationId=` | Organization member; database-backed totals by status and record count. |
| GET | `/dns/zones/:id` | Organization member; includes SOA and apex NS data, if present. |
| PATCH | `/dns/zones/:id` | Owner/Admin; update project association and/or default TTL. |
| DELETE | `/dns/zones/:id` | Owner/Admin; delete zone configuration; retained history remains accessible to organization members. |
| POST | `/dns/zones/:id/activate` | Owner/Admin; returns `503 dns_provider_unavailable` and leaves status unchanged until provider activation is implemented. |
| POST | `/dns/zones/:id/pause` | Owner/Admin; records a control-plane pause, not a change to an external nameserver. |
| GET | `/dns/zones/:id/history?limit=&cursor=` | Organization member; paginated history. |

## Records

| Method | Path | Access / behavior |
|---|---|---|
| POST | `/dns/zones/:id/records` | Developer/Admin/Owner; validate and create one record. |
| GET | `/dns/zones/:id/records?type=&search=&limit=&cursor=` | Organization member; paginated filter/search. |
| GET | `/dns/records/:id` | Organization member; read one record. |
| PATCH | `/dns/records/:id` | Developer/Admin/Owner; validate and update one record. |
| DELETE | `/dns/records/:id` | Developer/Admin/Owner; delete one record. |

## Import, export and diagnostics

| Method | Path | Access / behavior |
|---|---|---|
| POST | `/dns/zones/:id/import` | Developer/Admin/Owner; body `{ "zoneFile": "...", "apply": false }` previews by default. `apply: true` commits all validated records and SOA atomically. Input is limited to 1 MiB and 1000 records. |
| GET | `/dns/zones/:id/export` | Organization member; exports BIND-style text when an SOA is configured; does not fabricate SOA data. |
| GET | `/dns/diagnostics/lookup?domain=&type=` | Authenticated session; supports A, AAAA, CNAME, MX, TXT, NS, SOA and CAA via configured recursive resolvers. Resolver selection is server-side. |

All list/history endpoints use bounded cursor pagination. Mutating endpoints
are rate-limited and validated. Zone-file preview does not apply changes;
conflicts discovered at apply time reject the entire transaction.

The diagnostics response reports `domain`, `type`, `records`,
`responseStatus`, `durationMs`, and `resolverUsed`. A recursive answer is not
proof that NOVAEDGE is authoritative for the domain.
