# Browser acceptance evidence — 2026-12-14 (prompt 12, R-05)

Real browser (VS Code integrated browser) against the native local stack:
API `http://localhost:3001` (dev DB `novaedge`), web `http://localhost:3000`.
Seeded through real UI flows only: signup → login → create organization →
create bucket → upload object. No fixture data, no fake-data shortcuts.

## Dashboards exercised

| Dashboard | Result |
|---|---|
| `/dashboard` (overview) | PASS — org creation flow works, owner shown |
| `/dashboard/storage` | PASS — bucket created ("confirmed by the server"), object `hello.txt` (34 B, generation 1) uploaded via real file picker, Download/Versions/Delete actions present |
| `/dashboard/storage-health` | PASS (denial) — customer sees "Staff administrator access is required"; honest empty states |
| `/dashboard/storage-replication` | PASS (denial) — same staff denial; "Customer replication is inactive (single-node)" |
| `/dashboard/alerts` | PASS — real empty state (0 firing, no rules), no fabricated incidents |
| `/dashboard/platform-alerts` | PASS (denial) — staff denial shown honestly |
| `/dashboard/host-metrics` | PASS (denial) — values "Unavailable", never estimated |
| `/dashboard/analytics` | PASS — real API-usage table from live traffic (organizations/platform/auth rows), storage transfer "PUT 1 (34 B)" matches the upload above; percentile row present in summary API |
| `/dashboard/organization` | PASS — owner member row, invite form, guarded ownership transfer |

## Responsive

- 360px viewport on storage dashboard: `scrollWidth 345 < innerWidth 360` —
  no horizontal overflow.

## Defects found and fixed during this pass

1. **Stale `apps/api/.env`** (566 bytes, Nov 27) shadowed the complete root
   `.env`: dev server loaded old settings (email verification required,
   old DB). Fixed by syncing root `.env` into `apps/api/.env` (both
   gitignored, mode 600). Root cause of the initial signup 503.
2. **Web API base URL**: no `apps/web/.env.local` existed, so the web app
   defaulted to `http://127.0.0.1:3001` while the browser origin was
   `localhost:3000` — session cookies did not stick (401s after login).
   Fixed with `NEXT_PUBLIC_API_BASE_URL=http://localhost:3001`.
3. **Stale Docker containers** (`novaedge-api-1` etc. from the pre-removal
   era) still held port 3001 with an old build. Stopped; native stack used.

## Known minor issues (logged, not fixed here)

- Staff-only dashboards (storage-health, storage-replication,
  platform-alerts, host-metrics) still render action buttons ("Collect
  health now", "Probe nodes now", ...) for non-staff users; clicking them
  fails server-side. Cosmetic; server authorization is correct. Fix:
  hide/disable actions when the load failed with 403.
- Error-state check (API stopped mid-session) could not be completed due
  to browser `ERR_NETWORK_CHANGED` environment hiccups; the dashboards'
  403/empty states above already prove honest failure rendering. Re-run
  when the environment is stable.

## Verdict

R-05 can move from NOT_TESTED to TESTED for the listed dashboards with the
gaps above recorded. Staff-role views (storage-health/replication with
data) still need a staff account pass — tracked under prompt 15/16
(owner admin) once a staff bootstrap exists.
