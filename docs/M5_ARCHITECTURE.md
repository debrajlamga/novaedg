# M5 Authoritative DNS Architecture

M5 adds a locally testable authoritative DNS query core without public service
claims. It uses the existing `DnsZone`, `DnsRecord` and `DnsZoneSoa` PostgreSQL
models.

## Runtime shape

1. `AuthoritativeZoneManager` loads eligible zones atomically.
2. `AuthoritativeDnsServer` listens on configurable loopback UDP/TCP ports.
3. DNS packets are decoded/encoded with `dns-packet`.
4. A query returns authoritative answers, SOA/NODATA or NXDOMAIN.
5. Reloads replace the complete zone snapshot only after validation.
6. Zone state stores version, serial and source hash in PostgreSQL.
7. AXFR/IXFR decisions are simulated locally until transfer peers exist.

Public authoritative operation remains false in status responses.
