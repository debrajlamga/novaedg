-- Phase 5 customer object storage (NOVAEDGE-operated native store backing).
CREATE TYPE "StorageBucketVisibility" AS ENUM ('PRIVATE', 'PUBLIC_READ');

CREATE TABLE "StorageBucket" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "name" VARCHAR(63) NOT NULL,
    "visibility" "StorageBucketVisibility" NOT NULL DEFAULT 'PRIVATE',
    "quotaBytes" BIGINT NOT NULL DEFAULT 10737418240,
    "corsJson" JSONB NOT NULL DEFAULT '[]',
    "lifecycleJson" JSONB NOT NULL DEFAULT '[]',
    "versioningEnabled" BOOLEAN NOT NULL DEFAULT false,
    "createdById" UUID,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,
    "deletedAt" TIMESTAMPTZ(6),
    CONSTRAINT "StorageBucket_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "StorageBucket_org_name_key" ON "StorageBucket"("organizationId", "name");
CREATE UNIQUE INDEX "StorageBucket_org_id_key" ON "StorageBucket"("organizationId", "id");
CREATE INDEX "StorageBucket_organizationId_deletedAt_idx" ON "StorageBucket"("organizationId", "deletedAt");
ALTER TABLE "StorageBucket" ADD CONSTRAINT "StorageBucket_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "StorageBucket" ADD CONSTRAINT "StorageBucket_createdById_fkey" FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

CREATE TABLE "StorageObject" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "bucketId" UUID NOT NULL,
    "key" VARCHAR(1024) NOT NULL,
    "nativeObjectId" CHAR(64) NOT NULL,
    "generation" INTEGER NOT NULL,
    "fencingToken" INTEGER NOT NULL,
    "sizeBytes" BIGINT NOT NULL,
    "sha256" CHAR(64) NOT NULL,
    "contentType" VARCHAR(255) NOT NULL DEFAULT 'application/octet-stream',
    "etag" VARCHAR(128) NOT NULL,
    "metadataJson" JSONB NOT NULL DEFAULT '{}',
    "isLatest" BOOLEAN NOT NULL DEFAULT true,
    "createdById" UUID,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,
    "deletedAt" TIMESTAMPTZ(6),
    CONSTRAINT "StorageObject_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "StorageObject_bucket_key_generation_key" ON "StorageObject"("bucketId", "key", "generation");
CREATE INDEX "StorageObject_organizationId_bucketId_key_idx" ON "StorageObject"("organizationId", "bucketId", "key");
CREATE INDEX "StorageObject_organizationId_deletedAt_idx" ON "StorageObject"("organizationId", "deletedAt");
ALTER TABLE "StorageObject" ADD CONSTRAINT "StorageObject_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "StorageObject" ADD CONSTRAINT "StorageObject_bucket_fkey" FOREIGN KEY ("organizationId", "bucketId") REFERENCES "StorageBucket"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "StorageObject" ADD CONSTRAINT "StorageObject_createdById_fkey" FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

CREATE TABLE "StorageMultipartUpload" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "bucketId" UUID NOT NULL,
    "key" VARCHAR(1024) NOT NULL,
    "nativeUploadId" CHAR(64) NOT NULL,
    "status" VARCHAR(32) NOT NULL DEFAULT 'INITIATED',
    "contentType" VARCHAR(255) NOT NULL DEFAULT 'application/octet-stream',
    "metadataJson" JSONB NOT NULL DEFAULT '{}',
    "createdById" UUID,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,
    "completedAt" TIMESTAMPTZ(6),
    CONSTRAINT "StorageMultipartUpload_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "StorageMultipartUpload_organizationId_bucketId_status_idx" ON "StorageMultipartUpload"("organizationId", "bucketId", "status");
CREATE INDEX "StorageMultipartUpload_organizationId_createdAt_idx" ON "StorageMultipartUpload"("organizationId", "createdAt");
ALTER TABLE "StorageMultipartUpload" ADD CONSTRAINT "StorageMultipartUpload_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "StorageMultipartUpload" ADD CONSTRAINT "StorageMultipartUpload_bucket_fkey" FOREIGN KEY ("organizationId", "bucketId") REFERENCES "StorageBucket"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "StorageMultipartUpload" ADD CONSTRAINT "StorageMultipartUpload_createdById_fkey" FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

CREATE TABLE "StorageSignedUrl" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "bucketId" UUID NOT NULL,
    "objectKey" VARCHAR(1024) NOT NULL,
    "tokenHash" CHAR(64) NOT NULL,
    "operation" VARCHAR(16) NOT NULL,
    "expiresAt" TIMESTAMPTZ(6) NOT NULL,
    "createdById" UUID,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "revokedAt" TIMESTAMPTZ(6),
    CONSTRAINT "StorageSignedUrl_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "StorageSignedUrl_tokenHash_key" ON "StorageSignedUrl"("tokenHash");
CREATE INDEX "StorageSignedUrl_organizationId_bucketId_expiresAt_idx" ON "StorageSignedUrl"("organizationId", "bucketId", "expiresAt");
CREATE INDEX "StorageSignedUrl_expiresAt_idx" ON "StorageSignedUrl"("expiresAt");
ALTER TABLE "StorageSignedUrl" ADD CONSTRAINT "StorageSignedUrl_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "StorageSignedUrl" ADD CONSTRAINT "StorageSignedUrl_bucket_fkey" FOREIGN KEY ("organizationId", "bucketId") REFERENCES "StorageBucket"("organizationId", "id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "StorageSignedUrl" ADD CONSTRAINT "StorageSignedUrl_createdById_fkey" FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

CREATE TABLE "StorageUsageCounter" (
    "organizationId" UUID NOT NULL,
    "bucketCount" INTEGER NOT NULL DEFAULT 0,
    "objectCount" BIGINT NOT NULL DEFAULT 0,
    "totalBytes" BIGINT NOT NULL DEFAULT 0,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL,
    CONSTRAINT "StorageUsageCounter_pkey" PRIMARY KEY ("organizationId")
);
ALTER TABLE "StorageUsageCounter" ADD CONSTRAINT "StorageUsageCounter_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;
