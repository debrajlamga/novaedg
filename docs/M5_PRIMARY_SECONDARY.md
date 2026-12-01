# M5 Primary/Secondary Architecture

The primary/secondary foundation is database-backed and simulated locally.

- Primary and secondary roles are stored by authoritative zone state.
- Serial and source hash determine whether a reload is needed.
- AXFR represents a full zone transfer.
- IXFR represents an incremental transfer only if the secondary serial is lower.
- Unauthorized transfers are rejected in the simulation API.
- Real network replication, peer authentication and transfer endpoints remain
  deferred until external infrastructure is authorized.
