-- CreateEnum
CREATE TYPE "ProxyApplicationStatus" AS ENUM ('DRAFT', 'ACTIVE', 'DISABLED', 'ARCHIVED');

-- CreateEnum
CREATE TYPE "ProxyHostnameStatus" AS ENUM ('PENDING', 'ENABLED', 'DISABLED', 'REMOVED');

-- CreateEnum
CREATE TYPE "ProxyHostnameVerificationStatus" AS ENUM ('PENDING', 'VERIFIED', 'FAILED', 'EXPIRED');

-- CreateEnum
CREATE TYPE "ProxyOriginProtocol" AS ENUM ('HTTP', 'HTTPS');

-- CreateTable
CREATE TABLE "ProxyApplication" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "projectId" UUID,
    "name" VARCHAR(120) NOT NULL,
    "slug" VARCHAR(63) NOT NULL,
    "description" VARCHAR(500),
    "status" "ProxyApplicationStatus" NOT NULL DEFAULT 'DRAFT',
    "archivedAt" TIMESTAMPTZ(6),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "ProxyApplication_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ProxyHostname" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "proxyApplicationId" UUID NOT NULL,
    "managedDomainId" UUID,
    "hostname" VARCHAR(253) NOT NULL,
    "status" "ProxyHostnameStatus" NOT NULL DEFAULT 'PENDING',
    "verificationStatus" "ProxyHostnameVerificationStatus" NOT NULL DEFAULT 'PENDING',
    "enabled" BOOLEAN NOT NULL DEFAULT false,
    "removedAt" TIMESTAMPTZ(6),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "ProxyHostname_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ProxyOrigin" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "proxyApplicationId" UUID NOT NULL,
    "originHostname" VARCHAR(253) NOT NULL,
    "originPort" INTEGER NOT NULL,
    "protocol" "ProxyOriginProtocol" NOT NULL DEFAULT 'HTTPS',
    "priority" INTEGER NOT NULL DEFAULT 100,
    "weight" INTEGER NOT NULL DEFAULT 100,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "tlsVerification" BOOLEAN NOT NULL DEFAULT true,
    "connectTimeoutMs" INTEGER NOT NULL DEFAULT 5000,
    "responseTimeoutMs" INTEGER NOT NULL DEFAULT 30000,
    "requestTimeoutMs" INTEGER NOT NULL DEFAULT 60000,
    "originBasePath" VARCHAR(512) NOT NULL DEFAULT '',
    "secretReference" VARCHAR(500),
    "removedAt" TIMESTAMPTZ(6),
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,

    CONSTRAINT "ProxyOrigin_pkey" PRIMARY KEY ("id")
);

-- Application constraints
ALTER TABLE "ProxyApplication"
    ADD CONSTRAINT "ProxyApplication_name_format_check"
    CHECK ("name" = btrim("name") AND "name" ~ '^.{2,120}$');

ALTER TABLE "ProxyApplication"
    ADD CONSTRAINT "ProxyApplication_slug_format_check"
    CHECK ("slug" ~ '^[a-z0-9]+(?:-[a-z0-9]+)*$');

ALTER TABLE "ProxyApplication"
    ADD CONSTRAINT "ProxyApplication_archive_consistency_check"
    CHECK (
        ("status" = 'ARCHIVED') = ("archivedAt" IS NOT NULL)
        AND ("status" <> 'ARCHIVED' OR "archivedAt" IS NOT NULL)
    );

ALTER TABLE "ProxyApplication"
    ADD CONSTRAINT "ProxyApplication_description_format_check"
    CHECK ("description" IS NULL OR ("description" = btrim("description") AND length("description") <= 500));

-- Hostname constraints
ALTER TABLE "ProxyHostname"
    ADD CONSTRAINT "ProxyHostname_hostname_format_check"
    CHECK (
        "hostname" = lower("hostname")
        AND "hostname" ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'
    );

ALTER TABLE "ProxyHostname"
    ADD CONSTRAINT "ProxyHostname_enabled_consistency_check"
    CHECK (
        ("enabled" AND "status" = 'ENABLED')
        OR (NOT "enabled" AND "status" <> 'ENABLED')
    );

ALTER TABLE "ProxyHostname"
    ADD CONSTRAINT "ProxyHostname_removed_consistency_check"
    CHECK (
        ("status" = 'REMOVED') = ("removedAt" IS NOT NULL)
    );

-- Origin constraints
ALTER TABLE "ProxyOrigin"
    ADD CONSTRAINT "ProxyOrigin_hostname_format_check"
    CHECK (
        "originHostname" <> ''
        AND "originHostname" = btrim("originHostname")
        AND "originHostname" NOT LIKE '%/%'
        AND "originHostname" NOT LIKE '%@%'
        AND "originHostname" NOT LIKE '%#%'
        AND "originHostname" NOT LIKE '%?%'
        AND "originHostname" NOT LIKE '% %'
    );

ALTER TABLE "ProxyOrigin"
    ADD CONSTRAINT "ProxyOrigin_port_check"
    CHECK ("originPort" BETWEEN 1 AND 65535);

ALTER TABLE "ProxyOrigin"
    ADD CONSTRAINT "ProxyOrigin_priority_weight_check"
    CHECK ("priority" BETWEEN 1 AND 1000 AND "weight" BETWEEN 1 AND 10000);

ALTER TABLE "ProxyOrigin"
    ADD CONSTRAINT "ProxyOrigin_timeout_check"
    CHECK (
        "connectTimeoutMs" BETWEEN 100 AND 120000
        AND "responseTimeoutMs" BETWEEN 100 AND 120000
        AND "requestTimeoutMs" BETWEEN 100 AND 120000
    );

ALTER TABLE "ProxyOrigin"
    ADD CONSTRAINT "ProxyOrigin_tls_check"
    CHECK ("tlsVerification" = true OR "protocol" = 'HTTP');

ALTER TABLE "ProxyOrigin"
    ADD CONSTRAINT "ProxyOrigin_base_path_check"
    CHECK (
        "originBasePath" = ''
        OR (
            "originBasePath" LIKE '/%'
            AND "originBasePath" NOT LIKE '%?%'
            AND "originBasePath" NOT LIKE '%#%'
            AND "originBasePath" NOT LIKE '%\\%'
        )
    );

ALTER TABLE "ProxyOrigin"
    ADD CONSTRAINT "ProxyOrigin_secret_reference_check"
    CHECK (
        "secretReference" IS NULL
        OR "secretReference" ~ '^(vault://|secret://|env://)[A-Za-z0-9._:/-]+$'
    );

ALTER TABLE "ProxyOrigin"
    ADD CONSTRAINT "ProxyOrigin_removed_consistency_check"
    CHECK (
        ("removedAt" IS NULL OR NOT "enabled")
    );

-- ProxyApplication indexes
CREATE INDEX "ProxyApplication_organizationId_status_createdAt_idx" ON "ProxyApplication"("organizationId", "status", "createdAt");
CREATE INDEX "ProxyApplication_organizationId_projectId_idx" ON "ProxyApplication"("organizationId", "projectId");
CREATE UNIQUE INDEX "ProxyApplication_organizationId_slug_key" ON "ProxyApplication"("organizationId", "slug");
CREATE UNIQUE INDEX "ProxyApplication_organizationId_id_key" ON "ProxyApplication"("organizationId", "id");
-- ProxyHostname indexes
CREATE INDEX "ProxyHostname_proxyApplicationId_status_idx" ON "ProxyHostname"("proxyApplicationId", "status");
CREATE INDEX "ProxyHostname_organizationId_verificationStatus_idx" ON "ProxyHostname"("organizationId", "verificationStatus");
CREATE INDEX "ProxyHostname_managedDomainId_idx" ON "ProxyHostname"("managedDomainId");
CREATE UNIQUE INDEX "ProxyHostname_hostname_key" ON "ProxyHostname"("hostname");
CREATE UNIQUE INDEX "ProxyHostname_hostname_lower_key" ON "ProxyHostname"(lower("hostname"));
CREATE UNIQUE INDEX "ProxyHostname_organizationId_hostname_key" ON "ProxyHostname"("organizationId", "hostname");
CREATE UNIQUE INDEX "ProxyHostname_organizationId_id_key" ON "ProxyHostname"("organizationId", "id");

-- ProxyOrigin indexes
CREATE INDEX "ProxyOrigin_organizationId_enabled_priority_idx" ON "ProxyOrigin"("organizationId", "enabled", "priority");
CREATE INDEX "ProxyOrigin_proxyApplicationId_enabled_priority_idx" ON "ProxyOrigin"("proxyApplicationId", "enabled", "priority");
CREATE UNIQUE INDEX "ProxyOrigin_proxyApplicationId_originHostname_originPort_pr_key" ON "ProxyOrigin"("proxyApplicationId", "originHostname", "originPort", "protocol");
CREATE UNIQUE INDEX "ProxyOrigin_organizationId_id_key" ON "ProxyOrigin"("organizationId", "id");

-- Foreign keys
ALTER TABLE "ProxyApplication"
    ADD CONSTRAINT "ProxyApplication_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "ProxyApplication"
    ADD CONSTRAINT "ProxyApplication_organizationId_projectId_fkey"
    FOREIGN KEY ("organizationId", "projectId") REFERENCES "Project"("organizationId", "id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "ProxyHostname"
    ADD CONSTRAINT "ProxyHostname_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "ProxyHostname"
    ADD CONSTRAINT "ProxyHostname_organizationId_proxyApplicationId_fkey"
    FOREIGN KEY ("organizationId", "proxyApplicationId") REFERENCES "ProxyApplication"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "ProxyHostname"
    ADD CONSTRAINT "ProxyHostname_organizationId_managedDomainId_fkey"
    FOREIGN KEY ("organizationId", "managedDomainId") REFERENCES "ManagedDomain"("organizationId", "id") ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "ProxyOrigin"
    ADD CONSTRAINT "ProxyOrigin_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "ProxyOrigin"
    ADD CONSTRAINT "ProxyOrigin_organizationId_proxyApplicationId_fkey"
    FOREIGN KEY ("organizationId", "proxyApplicationId") REFERENCES "ProxyApplication"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE;
