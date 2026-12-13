# NOVAEDGE

NOVAEDGE is an early-stage, independent cloud infrastructure project. The
public website describes a product blueprint; it does not provide live DNS,
CDN, TLS, firewall, analytics, billing or other cloud services. See
[development status](docs/status.md) for progress and limitations.

## Local development

Requirements: Node.js 22 and npm 10 or later.

```sh
npm ci
npm run dev
```

The public website runs at `http://localhost:3000`. To run the API separately:

```sh
npm run dev:api
```

The API listens on `http://127.0.0.1:3001` by default. Check process-level
health with:

```sh
curl http://127.0.0.1:3001/health/live
curl http://127.0.0.1:3001/health/ready
```

Readiness currently checks only that the API process responds; it does not
check databases, queues or external providers. `.env.example` documents the
supported environment variables; the dev script does not automatically load a
local `.env` file. Set overrides in the shell when needed, for example
`PORT=3301 npm run dev`.

The separate local HTTP proxy is an M8.1 development runtime, not a public
CDN. It requires an explicit validated route file and listens on
`127.0.0.1:3080` by default:

```sh
PROXY_CONFIG_PATH=/absolute/path/to/proxy.local.json npm run dev:proxy
```

See the local proxy runtime guide and
M8.1 acceptance report. The latest
M8.1.1 implementation report records
the current gate results and remaining TCP timeout limitation. Do not expose
the listener publicly.

## Checks and native run

```sh
npm run check
npm run build
deploy/scripts/run-native.sh api    # or worker|web|proxy|smtp (after build)
```

`npm run check` validates both workspaces. NOVAEDGE runs natively (Node.js
processes under systemd, system PostgreSQL/ClamAV, native Caddy) — see
[deploy/README.md](deploy/README.md). The API publishes on loopback port
`3001`; its health check uses `/health/ready`. Set `NEXT_PUBLIC_SITE_URL`
to an absolute HTTPS origin only when a canonical public domain is configured.

## Project tracking

- [Development status and progress log](docs/status.md)
- M8 architecture audit and staged plan
- M8.1 local proxy runtime guide
- M8.1 implementation and acceptance report
- M8.1 acceptance report
- M8.1.1 gap-closure report
- [Current tasks](docs/tasks.md)
- [Architecture decisions](docs/decisions.md)
- [Known limitations](docs/limitations.md)
- [Security review log](docs/security-log.md)
- M1 public website testing
- M1 route inventory
- [Feature registry](FEATURE_REGISTRY.csv)

Milestones are completed and reviewed one at a time. M7 local DNSSEC acceptance
has passed; public DNSSEC remains blocked by external infrastructure.
M8.0 architecture planning is complete; M8.1 is local-only and incomplete
pending real TCP connect-timeout verification; M8.2 and M9 have not started.
Deployment is native-only (systemd + system PostgreSQL/ClamAV + Caddy);
container tooling was removed entirely on 2026-12-13.
