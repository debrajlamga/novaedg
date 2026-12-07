CREATE TABLE "QueueWorkerIdentity" (
  "id" UUID NOT NULL,
  "name" VARCHAR(128) NOT NULL,
  "revokedAt" TIMESTAMPTZ(6),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "QueueWorkerIdentity_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "QueueWorkerCredential" (
  "id" UUID NOT NULL,
  "workerId" UUID NOT NULL,
  "tokenHash" CHAR(64) NOT NULL,
  "expiresAt" TIMESTAMPTZ(6) NOT NULL,
  "revokedAt" TIMESTAMPTZ(6),
  "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "QueueWorkerCredential_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "QueueWorkerCredential_workerId_fkey"
    FOREIGN KEY ("workerId") REFERENCES "QueueWorkerIdentity"("id")
    ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE UNIQUE INDEX "QueueWorkerIdentity_name_key"
  ON "QueueWorkerIdentity"("name");
CREATE INDEX "QueueWorkerIdentity_revokedAt_idx"
  ON "QueueWorkerIdentity"("revokedAt");
CREATE UNIQUE INDEX "QueueWorkerCredential_tokenHash_key"
  ON "QueueWorkerCredential"("tokenHash");
CREATE INDEX "QueueWorkerCredential_workerId_revokedAt_expiresAt_idx"
  ON "QueueWorkerCredential"("workerId", "revokedAt", "expiresAt");
