CREATE TYPE "ProxyLoadBalancingPolicy" AS ENUM (
    'ROUND_ROBIN',
    'WEIGHTED_ROUND_ROBIN',
    'PRIORITY'
);

CREATE TYPE "ProxyStaleHealthPolicy" AS ENUM (
    'EXCLUDE',
    'ALLOW'
);

ALTER TABLE "ProxyApplication"
    ADD COLUMN "loadBalancingPolicy" "ProxyLoadBalancingPolicy" NOT NULL DEFAULT 'ROUND_ROBIN',
    ADD COLUMN "healthAwareRouting" BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN "allowDegradedOrigins" BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN "allowUnknownOrigins" BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN "staleHealthPolicy" "ProxyStaleHealthPolicy" NOT NULL DEFAULT 'EXCLUDE',
    ADD COLUMN "healthMaxStalenessMs" INTEGER NOT NULL DEFAULT 900000,
    ADD COLUMN "failoverEnabled" BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN "maxFailoverAttempts" INTEGER NOT NULL DEFAULT 3,
    ADD COLUMN "failoverTimeoutMs" INTEGER NOT NULL DEFAULT 10000;

ALTER TABLE "ProxyApplication"
    ALTER COLUMN "healthAwareRouting" SET DEFAULT true,
    ALTER COLUMN "failoverEnabled" SET DEFAULT true;

ALTER TABLE "ProxyApplication"
    ADD CONSTRAINT "ProxyApplication_routing_limits_check"
    CHECK (
        "healthMaxStalenessMs" BETWEEN 30000 AND 86400000
        AND "maxFailoverAttempts" BETWEEN 1 AND 5
        AND "failoverTimeoutMs" BETWEEN 250 AND 120000
    );

ALTER TABLE "ProxyOrigin"
    DROP CONSTRAINT "ProxyOrigin_priority_weight_check",
    ADD CONSTRAINT "ProxyOrigin_priority_weight_check"
    CHECK ("priority" BETWEEN 0 AND 1000 AND "weight" BETWEEN 1 AND 10000);

ALTER TABLE "ProxyOriginHealthJob"
    RENAME CONSTRAINT "ProxyOriginHealthJob_origin_fkey"
    TO "ProxyOriginHealthJob_organizationId_proxyOriginId_fkey";

ALTER TABLE "ProxyOriginHealthAttempt"
    RENAME CONSTRAINT "ProxyOriginHealthAttempt_origin_fkey"
    TO "ProxyOriginHealthAttempt_organizationId_proxyOriginId_fkey";
