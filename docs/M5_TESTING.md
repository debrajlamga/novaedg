# M5 Authoritative DNS Testing

Unit/integration coverage includes:

- A, AAAA, CNAME, MX, TXT, NS, SOA, SRV, CAA and PTR responses.
- NXDOMAIN and NODATA behavior.
- UDP loopback DNS query.
- TCP loopback DNS query.
- Malformed packet accounting.
- Atomic snapshot reload.
- AXFR/IXFR authorization simulation.
- Zone serial and role state persistence.
- Existing M3/M4 API authorization and tenant isolation.

Public DNS, internet replication and DNSSEC tests remain blocked.
