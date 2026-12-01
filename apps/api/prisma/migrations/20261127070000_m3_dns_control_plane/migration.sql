-- CreateEnum
CREATE TYPE "DnsZoneStatus" AS ENUM ('PENDING', 'ACTIVE', 'PAUSED', 'ERROR');

-- CreateEnum
CREATE TYPE "DnsRecordType" AS ENUM ('A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SRV', 'CAA', 'PTR');

-- CreateEnum
CREATE TYPE "DnsImportStatus" AS ENUM ('PREVIEWED', 'SUCCEEDED', 'FAILED');

-- CreateTable
CREATE TABLE "DnsZone" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "projectId" UUID,
    "domain" VARCHAR(253) NOT NULL,
    "status" "DnsZoneStatus" NOT NULL DEFAULT 'PENDING',
    "defaultTtl" INTEGER NOT NULL DEFAULT 3600,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "DnsZone_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DnsRecord" (
    "id" UUID NOT NULL,
    "zoneId" UUID NOT NULL,
    "name" VARCHAR(253) NOT NULL,
    "type" "DnsRecordType" NOT NULL,
    "content" VARCHAR(4096) NOT NULL,
    "ttl" INTEGER NOT NULL,
    "priority" INTEGER NOT NULL DEFAULT 0,
    "weight" INTEGER NOT NULL DEFAULT 0,
    "port" INTEGER NOT NULL DEFAULT 0,
    "caaFlags" INTEGER NOT NULL DEFAULT 0,
    "caaTag" VARCHAR(15) NOT NULL DEFAULT '',
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "DnsRecord_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DnsZoneSoa" (
    "id" UUID NOT NULL,
    "zoneId" UUID NOT NULL,
    "mname" VARCHAR(253) NOT NULL,
    "rname" VARCHAR(253) NOT NULL,
    "serial" BIGINT NOT NULL,
    "refresh" BIGINT NOT NULL,
    "retry" BIGINT NOT NULL,
    "expire" BIGINT NOT NULL,
    "minimum" BIGINT NOT NULL,
    "ttl" INTEGER NOT NULL,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "DnsZoneSoa_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DnsChangeLog" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "zoneId" UUID,
    "zoneIdSnapshot" UUID NOT NULL,
    "recordId" UUID,
    "actorId" UUID,
    "zoneDomain" VARCHAR(253) NOT NULL,
    "operation" VARCHAR(80) NOT NULL,
    "previousValue" JSONB,
    "newValue" JSONB,
    "requestId" VARCHAR(100) NOT NULL,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "DnsChangeLog_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "DnsImportJob" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "zoneId" UUID,
    "requestedById" UUID,
    "requestId" VARCHAR(100) NOT NULL,
    "sourceSha256" CHAR(64) NOT NULL,
    "status" "DnsImportStatus" NOT NULL,
    "recordsTotal" INTEGER NOT NULL,
    "importedRecords" INTEGER NOT NULL DEFAULT 0,
    "validationErrors" JSONB,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "completedAt" TIMESTAMPTZ(6),

    CONSTRAINT "DnsImportJob_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "DnsZone_domain_key" ON "DnsZone"("domain");

-- CreateIndex
CREATE INDEX "DnsZone_organizationId_status_createdAt_idx" ON "DnsZone"("organizationId", "status", "createdAt");

-- CreateIndex
CREATE INDEX "DnsZone_projectId_idx" ON "DnsZone"("projectId");

-- CreateIndex
CREATE INDEX "DnsRecord_zoneId_name_type_idx" ON "DnsRecord"("zoneId", "name", "type");

-- CreateIndex
CREATE INDEX "DnsRecord_zoneId_createdAt_idx" ON "DnsRecord"("zoneId", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "DnsRecord_zoneId_name_type_content_priority_weight_port_caa_key" ON "DnsRecord"("zoneId", "name", "type", "content", "priority", "weight", "port", "caaFlags", "caaTag");

-- CreateIndex
CREATE UNIQUE INDEX "DnsZoneSoa_zoneId_key" ON "DnsZoneSoa"("zoneId");

-- CreateIndex
CREATE INDEX "DnsChangeLog_organizationId_createdAt_idx" ON "DnsChangeLog"("organizationId", "createdAt");

-- CreateIndex
CREATE INDEX "DnsChangeLog_zoneId_createdAt_idx" ON "DnsChangeLog"("zoneId", "createdAt");

-- CreateIndex
CREATE INDEX "DnsChangeLog_zoneIdSnapshot_createdAt_idx" ON "DnsChangeLog"("zoneIdSnapshot", "createdAt");

-- CreateIndex
CREATE INDEX "DnsImportJob_organizationId_createdAt_idx" ON "DnsImportJob"("organizationId", "createdAt");

-- CreateIndex
CREATE INDEX "DnsImportJob_zoneId_createdAt_idx" ON "DnsImportJob"("zoneId", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "Project_organizationId_id_key" ON "Project"("organizationId", "id");

-- AddForeignKey
ALTER TABLE "DnsZone" ADD CONSTRAINT "DnsZone_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DnsZone" ADD CONSTRAINT "DnsZone_organizationId_projectId_fkey" FOREIGN KEY ("organizationId", "projectId") REFERENCES "Project"("organizationId", "id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DnsRecord" ADD CONSTRAINT "DnsRecord_zoneId_fkey" FOREIGN KEY ("zoneId") REFERENCES "DnsZone"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DnsZoneSoa" ADD CONSTRAINT "DnsZoneSoa_zoneId_fkey" FOREIGN KEY ("zoneId") REFERENCES "DnsZone"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DnsChangeLog" ADD CONSTRAINT "DnsChangeLog_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DnsChangeLog" ADD CONSTRAINT "DnsChangeLog_zoneId_fkey" FOREIGN KEY ("zoneId") REFERENCES "DnsZone"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DnsChangeLog" ADD CONSTRAINT "DnsChangeLog_recordId_fkey" FOREIGN KEY ("recordId") REFERENCES "DnsRecord"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DnsChangeLog" ADD CONSTRAINT "DnsChangeLog_actorId_fkey" FOREIGN KEY ("actorId") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DnsImportJob" ADD CONSTRAINT "DnsImportJob_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DnsImportJob" ADD CONSTRAINT "DnsImportJob_zoneId_fkey" FOREIGN KEY ("zoneId") REFERENCES "DnsZone"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "DnsImportJob" ADD CONSTRAINT "DnsImportJob_requestedById_fkey" FOREIGN KEY ("requestedById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- Add limits that are also validated at the API boundary.
ALTER TABLE "DnsZone" ADD CONSTRAINT "DnsZone_defaultTtl_check" CHECK ("defaultTtl" BETWEEN 0 AND 2147483647);
ALTER TABLE "DnsZone" ADD CONSTRAINT "DnsZone_domain_lowercase_check" CHECK ("domain" = lower("domain"));

ALTER TABLE "DnsRecord" ADD CONSTRAINT "DnsRecord_ttl_check" CHECK ("ttl" BETWEEN 0 AND 2147483647);
ALTER TABLE "DnsRecord" ADD CONSTRAINT "DnsRecord_priority_check" CHECK ("priority" BETWEEN 0 AND 65535);
ALTER TABLE "DnsRecord" ADD CONSTRAINT "DnsRecord_weight_check" CHECK ("weight" BETWEEN 0 AND 65535);
ALTER TABLE "DnsRecord" ADD CONSTRAINT "DnsRecord_port_check" CHECK ("port" BETWEEN 0 AND 65535);
ALTER TABLE "DnsRecord" ADD CONSTRAINT "DnsRecord_caaFlags_check" CHECK ("caaFlags" BETWEEN 0 AND 255);
ALTER TABLE "DnsRecord" ADD CONSTRAINT "DnsRecord_name_lowercase_check" CHECK ("name" = lower("name"));
ALTER TABLE "DnsRecord" ADD CONSTRAINT "DnsRecord_type_fields_check" CHECK (
    ("type" IN ('MX', 'SRV') OR "priority" = 0)
    AND ("type" = 'SRV' OR ("weight" = 0 AND "port" = 0))
    AND ("type" = 'CAA' OR ("caaFlags" = 0 AND "caaTag" = ''))
    AND ("type" <> 'CAA' OR "caaTag" IN ('issue', 'issuewild', 'iodef'))
);

ALTER TABLE "DnsZoneSoa" ADD CONSTRAINT "DnsZoneSoa_ttl_check" CHECK ("ttl" BETWEEN 0 AND 2147483647);
ALTER TABLE "DnsZoneSoa" ADD CONSTRAINT "DnsZoneSoa_unsigned32_check" CHECK (
    "serial" BETWEEN 0 AND 4294967295
    AND "refresh" BETWEEN 0 AND 4294967295
    AND "retry" BETWEEN 0 AND 4294967295
    AND "expire" BETWEEN 0 AND 4294967295
    AND "minimum" BETWEEN 0 AND 4294967295
);

ALTER TABLE "DnsImportJob" ADD CONSTRAINT "DnsImportJob_count_check" CHECK (
    "recordsTotal" BETWEEN 0 AND 1000
    AND "importedRecords" BETWEEN 0 AND "recordsTotal"
);
