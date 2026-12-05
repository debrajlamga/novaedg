CREATE TABLE "ProxyTrafficMinute" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "proxyApplicationId" UUID NOT NULL,
    "bucketAt" TIMESTAMPTZ(6) NOT NULL,
    "hostname" VARCHAR(253) NOT NULL,
    "method" VARCHAR(10) NOT NULL,
    "statusCode" INTEGER NOT NULL,
    "cacheStatus" VARCHAR(8) NOT NULL,
    "requestCount" BIGINT NOT NULL DEFAULT 0,
    "incomingBytes" BIGINT NOT NULL DEFAULT 0,
    "outgoingBytes" BIGINT NOT NULL DEFAULT 0,
    "originLatencyTotalMs" BIGINT NOT NULL DEFAULT 0,
    "originLatencyCount" BIGINT NOT NULL DEFAULT 0,
    "processingLatencyTotalMs" BIGINT NOT NULL DEFAULT 0,
    "processingLatencyCount" BIGINT NOT NULL DEFAULT 0,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ProxyTrafficMinute_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "ProxyTrafficMinute_dimensions_check" CHECK (
        "statusCode" BETWEEN 100 AND 599
        AND "method" IN ('GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'OTHER')
        AND "cacheStatus" IN ('HIT', 'MISS', 'BYPASS', 'EXPIRED')
        AND "hostname" <> ''
        AND date_trunc('minute', "bucketAt") = "bucketAt"
    ),
    CONSTRAINT "ProxyTrafficMinute_counts_check" CHECK (
        "requestCount" > 0
        AND "incomingBytes" >= 0
        AND "outgoingBytes" >= 0
        AND "originLatencyTotalMs" >= 0
        AND "originLatencyCount" BETWEEN 0 AND "requestCount"
        AND "processingLatencyTotalMs" >= 0
        AND "processingLatencyCount" = "requestCount"
    ),
    CONSTRAINT "ProxyTrafficMinute_organizationId_fkey"
        FOREIGN KEY ("organizationId") REFERENCES "Organization"("id")
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "ProxyTrafficMinute_organizationId_proxyApplicationId_fkey"
        FOREIGN KEY ("organizationId", "proxyApplicationId")
        REFERENCES "ProxyApplication"("organizationId", "id")
        ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE UNIQUE INDEX "ProxyTrafficMinute_scope_bucket_dimensions_key"
    ON "ProxyTrafficMinute"(
        "organizationId",
        "proxyApplicationId",
        "bucketAt",
        "hostname",
        "method",
        "statusCode",
        "cacheStatus"
    );
CREATE INDEX "ProxyTrafficMinute_scope_hostname_bucket_idx"
    ON "ProxyTrafficMinute"(
        "organizationId",
        "proxyApplicationId",
        "hostname",
        "bucketAt"
    );
CREATE INDEX "ProxyTrafficMinute_bucketAt_idx"
    ON "ProxyTrafficMinute"("bucketAt");
