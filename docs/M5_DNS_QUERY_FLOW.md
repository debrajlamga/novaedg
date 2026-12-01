# M5 DNS Query Flow

1. UDP or TCP packet arrives on loopback.
2. The packet is bounded by the per-IP in-memory rate bucket.
3. `dns-packet` decodes the question.
4. The authoritative zone manager finds the longest matching configured zone.
5. Exact owner/type records are encoded.
6. SOA is returned for SOA queries.
7. An apex SOA authority is returned for NODATA.
8. NXDOMAIN is returned outside configured zones.
9. Responses set authoritative-answer and never set recursion-available.
