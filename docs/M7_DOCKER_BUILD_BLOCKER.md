# M7.4 Docker Build Verification Blocker

## Status: BLOCKED

The Docker CLI and Buildx/Compose plugins are installed, but the daemon denies
access to its socket. The observed `docker info` result is:

```text
Client: Docker Engine - Community
 Version: 29.10.0
Server:
permission denied while trying to connect to the Docker API at
unix:///var/run/docker.sock
```

The same denial was observed in both M7.4 Docker access checks. API, worker
and Web image builds were not run. Compose configuration parsing is not
evidence that images build or containers start.

## Safe remediation

Ask the host administrator or an authorized Docker administrator to grant
access using the host's approved policy. Once access is available, verify
`docker info` first. The Compose file defines API and worker services; the Web
image is a Dockerfile target, not a Compose service. Build all three targets
from the repository root:

```sh
docker build --target runtime -t novaedge-api:local .
docker build --target worker -t novaedge-worker:local .
docker build --target web -t novaedge-web:local .
```

Do not change socket mode/ownership, add users to privileged groups, or use
unauthorized `sudo` as a workaround. No permissions, ownership, or groups
were changed during M7.4.

Local Compose parsing passed; Docker build status remains **BLOCKED**.
