-- M29.4 Phase 8: bind CdnOriginShield rows to their tenant application and
-- region with composite foreign keys, so tenancy is enforced by the database
-- itself instead of application code alone. Existing rows whose application
-- or region reference cannot be resolved were unenforceable policy records;
-- they are removed before the constraints are added.
DELETE FROM "CdnOriginShield" AS shield
WHERE NOT EXISTS (
  SELECT 1 FROM "ProxyApplication" AS application
  WHERE application."organizationId" = shield."organizationId"
    AND application."id" = shield."proxyApplicationId"
)
OR NOT EXISTS (
  SELECT 1 FROM "EdgeRegion" AS region
  WHERE region."organizationId" = shield."organizationId"
    AND region."id" = shield."regionId"
);

ALTER TABLE "CdnOriginShield"
  ADD CONSTRAINT "CdnOriginShield_proxyApplication_fkey"
  FOREIGN KEY ("organizationId", "proxyApplicationId")
  REFERENCES "ProxyApplication"("organizationId", "id")
  ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "CdnOriginShield"
  ADD CONSTRAINT "CdnOriginShield_region_fkey"
  FOREIGN KEY ("organizationId", "regionId")
  REFERENCES "EdgeRegion"("organizationId", "id")
  ON DELETE RESTRICT ON UPDATE CASCADE;
