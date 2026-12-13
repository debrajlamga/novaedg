# Infrastructure Configuration

## Environments

| Environment | Purpose | External deployment |
|---|---|---|
| `local_development` | Native local API/web development | Disabled |
| `local_docker` | Docker Compose on loopback | Disabled |
| `test` | Isolated database/browser tests | Disabled |
| `staging` | Authorized staging infrastructure | Explicit only |
| `production` | Authorized production infrastructure | Explicit only |

Production requires `NODE_ENV=production` and
`DEPLOYMENT_ENVIRONMENT=production`. Deployment remains disabled unless
`DEPLOYMENT_ENABLED=true` and remote deployment is independently enabled.

## Required in production

- `DATABASE_URL`
- `JWT_SECRET`
- `CORS_ORIGINS`
- `WEB_URL`
- `API_PUBLIC_URL`
- `DEPLOYMENT_ENVIRONMENT=production`

## Deployment target variables

| Variable | Required | Purpose |
|---|---|---|
| `VPS_HOST` | For VPS deployment | Hostname/IP placeholder |
| `SERVER_PUBLIC_IPV4` | When assigned | Public IPv4 |
| `SERVER_PUBLIC_IPV6` | When assigned | Public IPv6 |
| `SSH_PORT` | Optional; default 22 | SSH listener |
| `DEPLOYMENT_USERNAME` | For deployment | Non-privileged deploy user |
| `DEPLOYMENT_DIRECTORY` | For deployment | Absolute server directory |
| `PLATFORM_DOMAIN` | For public platform | Primary platform hostname |
| `API_DOMAIN` | For public API | API hostname |
| `DASHBOARD_DOMAIN` | For dashboard | Dashboard hostname |

## DNS, DNSSEC and TLS

`DNS_PROVIDER` is `none` until explicitly selected. `DNS_PROVIDER_CREDENTIAL_REF`
must reference a secret manager name or provider credential reference, never a
raw credential.

`AUTHORITATIVE_NAMESERVER_HOSTNAMES`, `AUTHORITATIVE_NAMESERVER_IPV4` and
`AUTHORITATIVE_NAMESERVER_IPV6` are optional until authoritative DNS is
authorized.

`TLS_ENABLED=false` and `TLS_MODE=disabled` by default.

## Worker, database, backup and monitoring

- `WORKER_ENABLED`
- `WORKER_CONCURRENCY`
- `WORKER_POLL_INTERVAL`
- `WORKER_MAX_RETRIES`
- `PRODUCTION_DATABASE_ENABLED`
- `BACKUP_ENABLED`
- `BACKUP_PROVIDER`
- `BACKUP_RETENTION_DAYS`
- `MONITORING_ENABLED`
- `MONITORING_PROVIDER`

## Readiness endpoint

Authenticated users can read `/api/v1/infrastructure/readiness` and
`/api/v1/infrastructure/config`. The response contains configuration presence
and sanitized values only. Credential values are never returned.

Status meanings:

- `READY`: evidence-backed local or external readiness
- `CONFIGURED`: environment fields exist but live evidence is absent
- `MISSING_CONFIGURATION`: required configuration missing
- `BLOCKED`: external authorization or infrastructure is required
- `NOT_TESTED`: configured but validation has not run

No status reports public infrastructure as operational solely because
environment variables exist.
