# M6 Local DNSSEC Testing

Set `DNSSEC_MASTER_KEY` only in a local secret environment file.

Run:

```sh
npm test --workspace @novaedge/api
npm run test --workspace @novaedge/web
npm run check
npm exec --workspace @novaedge/api -- prisma migrate status
docker compose --env-file .env.example config --quiet
```

DNSSEC unit tests use real P-256 keys and signatures. They do not require a
public domain or external resolver.
