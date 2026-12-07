FROM node:22-alpine AS dependencies
WORKDIR /workspace
COPY package.json package-lock.json ./
COPY apps/api/package.json apps/api/package.json
COPY apps/web/package.json apps/web/package.json
RUN npm ci

FROM dependencies AS build
WORKDIR /workspace
COPY tsconfig.base.json ./
COPY apps/api/tsconfig.json apps/api/tsconfig.build.json apps/api/
COPY apps/api/prisma.config.ts apps/api/
COPY apps/api/scripts/database-safety.mjs apps/api/scripts/
COPY apps/api/prisma apps/api/prisma
COPY apps/api/src apps/api/src
RUN npm run build --workspace @novaedge/api

FROM dependencies AS web-build
WORKDIR /workspace
COPY tsconfig.base.json ./
COPY apps/web apps/web
RUN npm run build --workspace @novaedge/web

FROM node:22-alpine AS production-dependencies
WORKDIR /workspace
COPY package.json package-lock.json ./
COPY apps/api/package.json apps/api/package.json
COPY apps/web/package.json apps/web/package.json
RUN npm ci --omit=dev --workspace @novaedge/api --include-workspace-root=false

FROM golang:1.24-alpine AS age-build
RUN go install filippo.io/age/cmd/age@v1.2.1 \
  && go install filippo.io/age/cmd/age-keygen@v1.2.1

FROM node:22-alpine AS node-22-runtime

FROM postgres:17-alpine AS postgres-backup
COPY --from=age-build /go/bin/age /usr/local/bin/age
COPY --from=age-build /go/bin/age-keygen /usr/local/bin/age-keygen
COPY --chown=postgres:postgres apps/api/scripts/archive-wal.sh /usr/local/bin/archive-wal.sh
COPY --chown=postgres:postgres apps/api/scripts/restore-wal.sh /usr/local/bin/restore-wal.sh
COPY apps/api/scripts/postgres-backup-entrypoint.sh /usr/local/bin/postgres-backup-entrypoint.sh
RUN chmod 0755 /usr/local/bin/archive-wal.sh /usr/local/bin/restore-wal.sh /usr/local/bin/postgres-backup-entrypoint.sh \
  && mkdir -p /var/lib/novaedge-wal \
  && chown postgres:postgres /var/lib/novaedge-wal
ENTRYPOINT ["/usr/local/bin/postgres-backup-entrypoint.sh"]

FROM postgres:17-alpine AS backup-agent
COPY --from=node-22-runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=age-build /go/bin/age /usr/local/bin/age
COPY --from=age-build /go/bin/age-keygen /usr/local/bin/age-keygen
WORKDIR /workspace
COPY --from=production-dependencies --chown=postgres:postgres /workspace/node_modules ./node_modules
COPY --chown=postgres:postgres package.json ./package.json
COPY --chown=postgres:postgres apps/api/package.json apps/api/package.json
COPY --chown=postgres:postgres apps/api/scripts/backup-agent.mjs apps/api/scripts/backup-agent.mjs
COPY --chown=postgres:postgres apps/api/scripts/restore-wal.sh /usr/local/bin/restore-wal.sh
COPY apps/api/scripts/backup-agent-entrypoint.sh /usr/local/bin/backup-agent-entrypoint.sh
RUN chmod 0755 /usr/local/bin/restore-wal.sh /usr/local/bin/backup-agent-entrypoint.sh \
  && mkdir -p /var/lib/novaedge-backups /var/lib/novaedge-backup-state /var/lib/novaedge-backup-work /var/lib/novaedge-restore-work /var/lib/novaedge-wal \
  && chown -R postgres:postgres /var/lib/novaedge-backups /var/lib/novaedge-backup-state /var/lib/novaedge-backup-work /var/lib/novaedge-restore-work /var/lib/novaedge-wal
ENV BACKUP_STATE_DIRECTORY=/var/lib/novaedge-backup-state
ENV BACKUP_WORK_DIRECTORY=/var/lib/novaedge-backup-work
ENV BACKUP_LOCAL_DIRECTORY=/var/lib/novaedge-backups
ENV BACKUP_WAL_DIRECTORY=/var/lib/novaedge-wal
ENTRYPOINT ["/usr/local/bin/backup-agent-entrypoint.sh"]
CMD ["node", "apps/api/scripts/backup-agent.mjs", "run"]

FROM node:22-alpine AS runtime
ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=3001
ENV API_HOST=0.0.0.0
ENV API_PORT=3001
WORKDIR /workspace
COPY --from=production-dependencies --chown=node:node /workspace/node_modules ./node_modules
COPY --from=build --chown=node:node /workspace/apps/api/dist apps/api/dist
COPY --from=build --chown=node:node /workspace/apps/api/package.json apps/api/package.json
COPY --from=build --chown=node:node /workspace/package.json package.json
USER node
EXPOSE 3001
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:'+process.env.API_PORT+'/health/ready').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "apps/api/dist/server.js"]

FROM runtime AS worker
ENV WORKER_ENABLED=true
USER node
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:'+process.env.API_PORT+'/health/ready').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "apps/api/dist/worker.js"]

FROM runtime AS smtp
EXPOSE 1587
CMD ["node", "apps/api/dist/smtp-server.js"]

FROM node:22-alpine AS web
ENV NODE_ENV=production
ENV HOSTNAME=0.0.0.0
ENV PORT=3000
WORKDIR /workspace
COPY --from=web-build --chown=node:node /workspace/apps/web/.next/standalone ./
COPY --from=web-build --chown=node:node /workspace/apps/web/.next/static ./apps/web/.next/static
COPY --from=web-build --chown=node:node /workspace/apps/web/public ./apps/web/public
USER node
EXPOSE 3000
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:3000').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "apps/web/server.js"]
