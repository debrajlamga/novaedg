-- Prompt 15 (Roadmap Phase 8): platform ownership scope.
-- Separate table by design: tenant users must not self-elevate via
-- profile fields. No backfill — zero admins until CLI bootstrap.
CREATE TYPE "PlatformRole" AS ENUM ('OWNER', 'OPERATOR', 'AUDITOR');

CREATE TABLE "PlatformAdmin" (
    "id" UUID NOT NULL,
    "userId" UUID NOT NULL,
    "role" "PlatformRole" NOT NULL DEFAULT 'OPERATOR',
    "active" BOOLEAN NOT NULL DEFAULT true,
    "createdAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(6) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "PlatformAdmin_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "PlatformAdmin_userId_key" ON "PlatformAdmin"("userId");
CREATE INDEX "PlatformAdmin_active_role_idx" ON "PlatformAdmin"("active", "role");

ALTER TABLE "PlatformAdmin"
    ADD CONSTRAINT "PlatformAdmin_userId_fkey"
    FOREIGN KEY ("userId") REFERENCES "User"("id")
    ON DELETE CASCADE ON UPDATE CASCADE;
