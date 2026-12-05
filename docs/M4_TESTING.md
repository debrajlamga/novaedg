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
npm run db:status --workspace @novaedge/api
```

Database commands require the explicit verified target metadata documented in
`SECURITY_REQUIREMENTS.md`; raw Prisma database commands are blocked.
