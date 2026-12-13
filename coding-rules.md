# AI Coding Rules — Mandatory

1. Read the relevant project docs and inspect the existing repo before coding.
2. Do not assume empty repo; preserve existing work.
3. Implement only the current approved milestone/task.
4. Plan files, schema, API, dependencies, risks and tests before implementation.
5. Keep changes small and reviewable.
6. Use strict TypeScript; avoid `any`, unsafe casts and disabling checks.
7. Validate environment variables at startup; document every variable in `.env.example` without real secrets.
8. Never commit secrets, private keys, passwords, tokens or customer data.
9. No fake/mock data in live UI. Fixtures only in isolated test/demo mode and clearly labelled.
10. No inert buttons or pretend controls. Disabled controls explain why.
11. Backend is source of truth; client cannot enforce authorization.
12. Enforce organization membership and tenant isolation on every tenant-owned API operation.
13. Validate and normalize all inputs.
14. Use safe database migrations; never destructively reset data without explicit owner approval.
15. Use provider adapters; external credentials are server-side, encrypted, scoped and rotatable.
16. Sensitive operations must have audit events.
17. Use idempotency and retry/backoff for background/provider jobs.
18. Protect against SSRF, DNS rebinding, command injection, path traversal, XSS, CSRF, SQL injection, unsafe redirects and secrets in logs.
19. Add tests for happy path, validation, authorization, tenant boundaries, failure/retry and regressions as relevant.
20. Run typecheck, lint, tests and build when appropriate; report real output honestly.
21. Do not hide errors, suppress tests, loosen security, or remove tests to make green.
22. Include loading, empty, error, success and disabled states.
23. Accessibility: labels, semantic HTML, keyboard support, focus and contrast.
24. Responsive layout at mobile/tablet/desktop.
25. Update docs, tasks, decisions and status.
26. Document limitations, provider setup and manual prerequisites.
27. Ask before production deployment, destructive operation, migration that can lose data, DNS cutover, payment activation or firewall lockout-risk change.
28. Do not claim CDN, WAF, SSL, DNS, analytics, billing or protection is live unless actual implementation and integration have been verified.
29. End every milestone with files changed, features, migration, commands run, test results, risks, manual steps and next milestone.
30. Stop after milestone; wait for owner approval.
