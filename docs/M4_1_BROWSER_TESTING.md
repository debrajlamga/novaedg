# M4.1 Browser Testing

## Responsive results

The domain detail page was checked with a real browser at:

| Width | Document width | Result |
|---|---:|---|
| 360 px | 345 px | No overflow |
| 390 px | 375 px | No overflow |
| 768 px | 753 px | No overflow |
| 1024 px | 1009 px | No overflow |
| 1440 px | 1425 px | No overflow |
| 1920 px | 1905 px | No overflow |

## Captured workflows

Browser automation created an account and organization, added a domain,
generated TXT/CNAME/HTTP instructions, ran NS/SOA diagnostics, updated settings,
and removed the domain after confirming the destructive dialog.

Screenshots:

- [Mobile domain details](screenshots/m41-domain-details-mobile.png)
- [Mobile domain list](screenshots/m41-domain-list-mobile.png)
- [Desktop domain list](screenshots/m41-domain-list-desktop.png)

## Browser results

- Domain creation: passed.
- Domain detail loading: passed.
- TXT challenge generation: passed.
- CNAME challenge generation: passed.
- HTTP challenge generation: passed.
- Retry UI: passed.
- Nameserver/SOA query: passed, but the synthetic `.test` domain returned
  `NXDOMAIN`.
- Settings update: passed.
- Removal confirmation and redirect: passed.
- Public verification success: blocked by lack of a controlled public domain.
