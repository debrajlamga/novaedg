# M4 Nameserver Design

Nameserver checking is diagnostic only. The API reads NS and SOA records through
configured recursive resolvers and compares observed records against explicitly
entered expected nameservers.

NOVAEDGE nameservers are never invented. Customers are not told to delegate
until a real authoritative provider and independent delegation test exist.

The delegated, mismatch, unavailable and not-found states are derived from
resolver responses. A persistent 24/7 monitor is not implemented; dashboard
and API checks are manual at present.
