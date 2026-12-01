# NOVAEDGE

NOVAEDGE is an early-stage, independent cloud infrastructure project. The
public website describes a product blueprint; it does not provide live DNS,
CDN, TLS, firewall, analytics, billing or other cloud services. See
[development status](docs/DEVELOPMENT_STATUS.md) for progress and limitations.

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

See [the local proxy runtime guide](docs/M8.1_PROXY_RUNTIME_GUIDE.md) and
[M8.1 acceptance report](docs/M8.1_ACCEPTANCE_REPORT.md). The latest
[M8.1.1 implementation report](docs/M8.1.1_IMPLEMENTATION_REPORT.md) records
the current gate results and remaining TCP timeout limitation. Do not expose
the listener publicly.

## Checks and container

```sh
npm run check
docker compose up --build
```

`npm run check` validates both workspaces. Docker Compose continues to publish
the API on host loopback port `3001`; its health check uses `/health/ready`.
Set `NEXT_PUBLIC_SITE_URL` to an absolute HTTPS origin only when a canonical
public domain is configured.

## Project tracking

- [Development status and progress log](docs/DEVELOPMENT_STATUS.md)
- [M8 architecture audit and staged plan](docs/M8_IMPLEMENTATION_PLAN.md)
- [M8.1 local proxy runtime guide](docs/M8.1_PROXY_RUNTIME_GUIDE.md)
- [M8.1 implementation and acceptance report](docs/M8.1_IMPLEMENTATION_REPORT.md)
- [M8.1 acceptance report](docs/M8.1_ACCEPTANCE_REPORT.md)
- [M8.1.1 gap-closure report](docs/M8.1.1_IMPLEMENTATION_REPORT.md)
- [Current tasks](docs/TASKS.md)
- [Architecture decisions](docs/DECISIONS.md)
- [Known limitations](docs/KNOWN_LIMITATIONS.md)
- [Security review log](docs/SECURITY_REVIEW_LOG.md)
- [M1 public website testing](docs/WEB_TESTING.md)
- [M1 route inventory](docs/WEBSITE_ROUTES.md)
- [Feature registry](FEATURE_REGISTRY.csv)

Milestones are completed and reviewed one at a time. M7 local DNSSEC acceptance
has passed; public DNSSEC and Docker image builds remain blocked by external
infrastructure/permissions. M8.0 architecture planning is complete; M8.1 is
local-only and incomplete pending real TCP connect-timeout verification;
M8.2 and M9 have not started.
