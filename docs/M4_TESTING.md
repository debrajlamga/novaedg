# M4 Testing and Verification

Automated coverage includes IDNA normalization, invalid domains/nameservers,
domain status derivation, cryptographic token generation, TXT/CNAME/HTTP
challenge behavior, private-address rejection and PostgreSQL-backed CRUD,
authorization, verification expiry/replay limits, DNS association and history.

Run:

```sh
npm run typecheck
npm run lint
npm test
npm run build
npm run db:deploy --workspace @novaedge/api
npm exec --workspace @novaedge/api -- prisma migrate status
```

The integration database guard requires `TEST_DATABASE_URL` on a local
database ending in `_test` and distinct from the `DATABASE_URL` database.
