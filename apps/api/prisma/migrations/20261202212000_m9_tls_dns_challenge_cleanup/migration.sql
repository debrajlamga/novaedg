ALTER TABLE "TlsCertificateChallenge"
ADD COLUMN "dnsRecordId" UUID;

ALTER TABLE "TlsCertificateChallenge"
ADD CONSTRAINT "TlsCertificateChallenge_dnsRecordId_fkey"
FOREIGN KEY ("dnsRecordId") REFERENCES "DnsRecord"("id")
ON DELETE SET NULL
ON UPDATE CASCADE;

CREATE INDEX "TlsCertificateChallenge_dnsRecordId_idx"
ON "TlsCertificateChallenge"("dnsRecordId");
