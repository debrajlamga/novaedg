CREATE TYPE "ProxyCachePurgeScope" AS ENUM (
    'URL',
    'HOSTNAME',
    'APPLICATION'
);

CREATE TYPE "ProxyCachePurgeStatus" AS ENUM (
    'PENDING',
    'SUCCEEDED',
    'FAILED'
);

ALTER TABLE "ProxyApplication"
    ADD COLUMN "cacheEnabled" BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN "cacheDefaultTtlSeconds" INTEGER NOT NULL DEFAULT 60,
    ADD COLUMN "cacheMaxTtlSeconds" INTEGER NOT NULL DEFAULT 3600,
    ADD COLUMN "cacheBypassPathPrefixes" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    ADD COLUMN "cacheBypassQueryKeys" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];

ALTER TABLE "ProxyApplication"
    ADD CONSTRAINT "ProxyApplication_cache_ttl_check"
    CHECK (
        "cacheDefaultTtlSeconds" BETWEEN 1 AND 31536000
        AND "cacheMaxTtlSeconds" BETWEEN "cacheDefaultTtlSeconds" AND 31536000
    );

CREATE TABLE "ProxyCachePurgeRequest" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "proxyApplicationId" UUID NOT NULL,
    "createdById" UUID,
    "scope" "ProxyCachePurgeScope" NOT NULL,
    "hostname" VARCHAR(253),
    "requestTarget" VARCHAR(2048),
    "status" "ProxyCachePurgeStatus" NOT NULL DEFAULT 'PENDING',
    "entriesRemoved" INTEGER,
    "bytesRemoved" BIGINT,
    "errorCode" VARCHAR(80),
    "attemptCount" INTEGER NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "completedAt" TIMESTAMPTZ(6),

    CONSTRAINT "ProxyCachePurgeRequest_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "ProxyCachePurgeRequest_scope_target_check" CHECK (
        ("scope" = 'APPLICATION' AND "hostname" IS NULL AND "requestTarget" IS NULL)
        OR ("scope" = 'HOSTNAME' AND "hostname" IS NOT NULL AND "requestTarget" IS NULL)
        OR ("scope" = 'URL' AND "hostname" IS NOT NULL AND "requestTarget" IS NOT NULL)
    ),
    CONSTRAINT "ProxyCachePurgeRequest_result_check" CHECK (
        ("entriesRemoved" IS NULL OR "entriesRemoved" >= 0)
        AND ("bytesRemoved" IS NULL OR "bytesRemoved" >= 0)
        AND "attemptCount" >= 0
    )
);

CREATE INDEX "ProxyCachePurgeRequest_status_createdAt_idx"
    ON "ProxyCachePurgeRequest"("status", "createdAt");
CREATE INDEX "ProxyCachePurgeRequest_organizationId_proxyApplicationId_createdAt_idx"
    ON "ProxyCachePurgeRequest"("organizationId", "proxyApplicationId", "createdAt");

ALTER TABLE "ProxyCachePurgeRequest"
    ADD CONSTRAINT "ProxyCachePurgeRequest_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id")
    ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE "ProxyCachePurgeRequest"
    ADD CONSTRAINT "ProxyCachePurgeRequest_organizationId_proxyApplicationId_fkey"
    FOREIGN KEY ("organizationId", "proxyApplicationId")
    REFERENCES "ProxyApplication"("organizationId", "id")
    ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "ProxyCachePurgeRequest"
    ADD CONSTRAINT "ProxyCachePurgeRequest_createdById_fkey"
    FOREIGN KEY ("createdById") REFERENCES "User"("id")
    ON DELETE SET NULL ON UPDATE CASCADE;
