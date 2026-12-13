CREATE TABLE "ProxyCacheObject" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "hostname" VARCHAR(253) NOT NULL,
  "requestTarget" VARCHAR(2048) NOT NULL,
  "baseHash" CHAR(64) NOT NULL,
  "entryHash" CHAR(64) NOT NULL,
  "objectKey" VARCHAR(1024) NOT NULL,
  "metadataJson" JSONB NOT NULL,
  "bodySha256" CHAR(64) NOT NULL,
  "bodyLength" INTEGER NOT NULL,
  "generation" BIGINT NOT NULL,
  "fencingToken" BIGINT NOT NULL,
  "expiresAt" TIMESTAMPTZ(6) NOT NULL,
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "ProxyCacheObject_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "ProxyCacheObject_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id")
    ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "ProxyCacheObject_organizationId_proxyApplicationId_fkey"
    FOREIGN KEY ("organizationId", "proxyApplicationId")
    REFERENCES "ProxyApplication"("organizationId", "id")
    ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "ProxyCacheObject_bodyLength_check"
    CHECK ("bodyLength" >= 0 AND "bodyLength" <= 67108864)
);
CREATE UNIQUE INDEX "ProxyCacheObject_organizationId_proxyApplicationId_entryHas_key"
  ON "ProxyCacheObject"("organizationId", "proxyApplicationId", "entryHash");
CREATE UNIQUE INDEX "ProxyCacheObject_objectKey_key"
  ON "ProxyCacheObject"("objectKey");
CREATE INDEX "ProxyCacheObject_organizationId_proxyApplicationId_baseHash_idx"
  ON "ProxyCacheObject"("organizationId", "proxyApplicationId", "baseHash", "expiresAt");
CREATE INDEX "ProxyCacheObject_organizationId_proxyApplicationId_hostname_idx"
  ON "ProxyCacheObject"("organizationId", "proxyApplicationId", "hostname", "requestTarget");
CREATE INDEX "ProxyCacheObject_organizationId_proxyApplicationId_createdA_idx"
  ON "ProxyCacheObject"("organizationId", "proxyApplicationId", "createdAt");
CREATE INDEX "ProxyCacheObject_expiresAt_idx"
  ON "ProxyCacheObject"("expiresAt");

CREATE TABLE "ProxyCacheGeneration" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "generation" BIGINT NOT NULL DEFAULT 0,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "ProxyCacheGeneration_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "ProxyCacheGeneration_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id")
    ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "ProxyCacheGeneration_organizationId_proxyApplicationId_fkey"
    FOREIGN KEY ("organizationId", "proxyApplicationId")
    REFERENCES "ProxyApplication"("organizationId", "id")
    ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE UNIQUE INDEX "ProxyCacheGeneration_organizationId_proxyApplicationId_key"
  ON "ProxyCacheGeneration"("organizationId", "proxyApplicationId");

CREATE TABLE "ProxyCacheFillLease" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "proxyApplicationId" UUID NOT NULL,
  "fillKey" CHAR(64) NOT NULL,
  "ownerToken" UUID,
  "fencingToken" BIGINT NOT NULL DEFAULT 0,
  "generation" BIGINT NOT NULL DEFAULT 0,
  "leaseUntil" TIMESTAMPTZ(6) NOT NULL,
  "waiterCount" INTEGER NOT NULL DEFAULT 0,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "ProxyCacheFillLease_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "ProxyCacheFillLease_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id")
    ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "ProxyCacheFillLease_organizationId_proxyApplicationId_fkey"
    FOREIGN KEY ("organizationId", "proxyApplicationId")
    REFERENCES "ProxyApplication"("organizationId", "id")
    ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "ProxyCacheFillLease_waiterCount_check"
    CHECK ("waiterCount" >= 0 AND "waiterCount" <= 256)
);
CREATE UNIQUE INDEX "ProxyCacheFillLease_organizationId_proxyApplicationId_fillK_key"
  ON "ProxyCacheFillLease"("organizationId", "proxyApplicationId", "fillKey");
CREATE INDEX "ProxyCacheFillLease_organizationId_proxyApplicationId_lease_idx"
  ON "ProxyCacheFillLease"("organizationId", "proxyApplicationId", "leaseUntil");

CREATE TABLE "ProxyCacheObjectCleanup" (
  "id" UUID NOT NULL,
  "objectKey" VARCHAR(1024) NOT NULL,
  "attemptCount" INTEGER NOT NULL DEFAULT 0,
  "nextAttemptAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "lastErrorCode" VARCHAR(80),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMPTZ(6) NOT NULL,
  CONSTRAINT "ProxyCacheObjectCleanup_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "ProxyCacheObjectCleanup_objectKey_key"
  ON "ProxyCacheObjectCleanup"("objectKey");
CREATE INDEX "ProxyCacheObjectCleanup_nextAttemptAt_createdAt_idx"
  ON "ProxyCacheObjectCleanup"("nextAttemptAt", "createdAt");
