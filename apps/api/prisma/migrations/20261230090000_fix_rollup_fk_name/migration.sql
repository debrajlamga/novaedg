-- Fix pre-existing schema drift: Prisma expects the composite foreign
-- key on ProxyTrafficRollup to be named
-- "ProxyTrafficRollup_organizationId_proxyApplicationId_fkey" (default
-- Prisma naming for the two-field relation), but the Phase 6 Step 1
-- migration created it as "ProxyTrafficRollup_application_fkey".
-- Rename only; columns, references and actions are unchanged.

ALTER TABLE "ProxyTrafficRollup"
  RENAME CONSTRAINT "ProxyTrafficRollup_application_fkey"
  TO "ProxyTrafficRollup_organizationId_proxyApplicationId_fkey";
