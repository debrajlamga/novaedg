CREATE TYPE "DnssecSigningJobStatus" AS ENUM (
    'PENDING',
    'RUNNING',
    'RETRY_SCHEDULED',
    'SUCCEEDED',
    'FAILED'
);

CREATE TABLE "DnssecSigningJob" (
    "id" UUID NOT NULL,
    "zoneId" UUID NOT NULL,
    "status" "DnssecSigningJobStatus" NOT NULL DEFAULT 'PENDING',
    "attempts" INTEGER NOT NULL DEFAULT 0,
    "availableAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "leaseUntil" TIMESTAMPTZ(6),
    "requestedById" UUID NOT NULL,
    "requestId" VARCHAR(100) NOT NULL,
    "lastError" VARCHAR(500),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "DnssecSigningJob_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "DnssecSigningJob_zoneId_key" ON "DnssecSigningJob"("zoneId");
CREATE INDEX "DnssecSigningJob_status_availableAt_idx"
    ON "DnssecSigningJob"("status", "availableAt");
CREATE INDEX "DnssecSigningJob_status_leaseUntil_idx"
    ON "DnssecSigningJob"("status", "leaseUntil");

ALTER TABLE "DnssecSigningJob"
    ADD CONSTRAINT "DnssecSigningJob_zoneId_fkey"
    FOREIGN KEY ("zoneId") REFERENCES "DnsZone"("id")
    ON DELETE CASCADE ON UPDATE CASCADE;
