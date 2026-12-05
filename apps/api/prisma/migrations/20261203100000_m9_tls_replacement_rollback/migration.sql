ALTER TABLE "TlsCertificate"
ADD COLUMN "replacementOfId" UUID;

ALTER TABLE "TlsCertificate"
ADD CONSTRAINT "TlsCertificate_organizationId_replacementOfId_fkey"
FOREIGN KEY ("organizationId", "replacementOfId")
REFERENCES "TlsCertificate"("organizationId", "id")
ON DELETE CASCADE
ON UPDATE CASCADE;

CREATE INDEX "TlsCertificate_organizationId_replacementOfId_idx"
ON "TlsCertificate"("organizationId", "replacementOfId");
