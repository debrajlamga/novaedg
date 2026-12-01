-- AlterEnum
DO $$ BEGIN
  ALTER TYPE "DomainVerificationMethod" ADD VALUE 'HTTPS';
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

