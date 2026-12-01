# Deployment Rollback Guide

## API rollback

Stop routing traffic to the failed release, restore the previous immutable
container image and confirm `/health/ready`.

## Worker rollback

Stop the worker before rolling it back if job schema compatibility is
uncertain. Do not lose database jobs. Restore only a worker image known to use
the current schema.

## Database rollback

Prisma migrations are not automatically reversible. Prefer forward-fix
migrations. For incompatible or destructive failures, restore the pre-deploy
backup under an authorized maintenance procedure.

## DNS rollback

Remove only the temporary verification TXT/CNAME record or challenge endpoint
that was added for testing. Do not modify unrelated DNS records.
