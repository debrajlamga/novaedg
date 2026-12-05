ALTER TABLE "TlsCertificate"
DROP CONSTRAINT "TlsCertificate_organizationId_proxyApplicationId_fkey";

ALTER TABLE "TlsCertificate"
ADD CONSTRAINT "TlsCertificate_organizationId_proxyApplicationId_fkey"
FOREIGN KEY ("organizationId", "proxyApplicationId")
REFERENCES "ProxyApplication"("organizationId", "id")
ON DELETE RESTRICT
ON UPDATE CASCADE;
