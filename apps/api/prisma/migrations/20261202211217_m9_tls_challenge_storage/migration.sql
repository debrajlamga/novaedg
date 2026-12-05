-- AlterTable
ALTER TABLE "TlsCertificateChallenge" ADD COLUMN     "dnsRecordValueCiphertext" BYTEA,
ADD COLUMN     "dnsRecordValueIv" BYTEA,
ADD COLUMN     "dnsRecordValueTag" BYTEA,
ADD COLUMN     "httpContentCiphertext" BYTEA,
ADD COLUMN     "httpContentIv" BYTEA,
ADD COLUMN     "httpContentTag" BYTEA;
