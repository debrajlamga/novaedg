import type { PrismaClient } from "./generated/prisma/client.js";
import {
  decryptTlsSecretWithProvider,
  encryptTlsSecretWithProvider,
  type AeadCiphertext,
  type TlsEncryptionKeyProvider,
} from "./tls-crypto.js";

const rotationBatchSize = 25;

function readCiphertext(row: {
  readonly ciphertext: Uint8Array | null;
  readonly iv: Uint8Array | null;
  readonly tag: Uint8Array | null;
}): AeadCiphertext | null {
  if (row.ciphertext === null && row.iv === null && row.tag === null) return null;
  if (row.ciphertext === null || row.iv === null || row.tag === null) {
    throw new Error("Encrypted TLS record has incomplete authentication metadata");
  }
  return {
    ciphertext: Buffer.from(row.ciphertext),
    iv: Buffer.from(row.iv),
    tag: Buffer.from(row.tag),
  };
}

function reencrypt(
  encrypted: AeadCiphertext | null,
  sourceVersion: number,
  provider: TlsEncryptionKeyProvider,
): ReturnType<TlsEncryptionKeyProvider["encrypt"]> | null {
  if (!encrypted) return null;
  const plaintext = decryptTlsSecretWithProvider(
    encrypted,
    sourceVersion,
    provider,
  );
  try {
    return encryptTlsSecretWithProvider(plaintext, provider);
  } finally {
    plaintext.fill(0);
  }
}

async function updateProgress(
  transaction: Parameters<Parameters<PrismaClient["$transaction"]>[0]>[0],
  rotationId: string,
  entity: string,
  recordId: string,
  sourceKeyVersion: number,
  counter: "processedAccounts" | "processedCertificates" | "processedChallenges",
): Promise<void> {
  await transaction.tlsKeyRotation.update({
    where: { id: rotationId },
    data: {
      [counter]: { increment: 1 },
      lastEntity: entity,
      lastRecordId: recordId,
      lastSourceKeyVersion: sourceKeyVersion,
    },
  });
}

async function rotateAccounts(
  prisma: PrismaClient,
  provider: TlsEncryptionKeyProvider,
  rotationId: string,
): Promise<void> {
  while (true) {
    const records = await prisma.acmeAccount.findMany({
      where: { keyVersion: { not: provider.activeKeyVersion } },
      select: {
        id: true,
        keyVersion: true,
        accountKeyEncrypted: true,
        accountKeyIv: true,
        accountKeyTag: true,
      },
      orderBy: { id: "asc" },
      take: rotationBatchSize,
    });
    if (records.length === 0) return;
    await prisma.$transaction(async (transaction) => {
      for (const record of records) {
        const current = await transaction.acmeAccount.findUnique({
          where: { id: record.id },
          select: {
            keyVersion: true,
            accountKeyEncrypted: true,
            accountKeyIv: true,
            accountKeyTag: true,
          },
        });
        if (!current || current.keyVersion === provider.activeKeyVersion) continue;
        const next = reencrypt({
          ciphertext: Buffer.from(current.accountKeyEncrypted),
          iv: Buffer.from(current.accountKeyIv),
          tag: Buffer.from(current.accountKeyTag),
        }, current.keyVersion, provider);
        if (!next) throw new Error("ACME account key is missing");
        const result = await transaction.acmeAccount.updateMany({
          where: { id: record.id, keyVersion: current.keyVersion },
          data: {
            accountKeyEncrypted: new Uint8Array(next.ciphertext),
            accountKeyIv: new Uint8Array(next.iv),
            accountKeyTag: new Uint8Array(next.tag),
            keyVersion: next.keyVersion,
          },
        });
        if (result.count === 1) {
          await updateProgress(
            transaction,
            rotationId,
            "ACME_ACCOUNT",
            record.id,
            current.keyVersion,
            "processedAccounts",
          );
        }
      }
    });
  }
}

async function rotateCertificates(
  prisma: PrismaClient,
  provider: TlsEncryptionKeyProvider,
  rotationId: string,
): Promise<void> {
  while (true) {
    const records = await prisma.tlsCertificate.findMany({
      where: { keyVersion: { not: provider.activeKeyVersion } },
      select: {
        id: true,
        keyVersion: true,
        certificatePemCiphertext: true,
        certificatePemIv: true,
        certificatePemTag: true,
        privateKeyCiphertext: true,
        privateKeyIv: true,
        privateKeyTag: true,
      },
      orderBy: { id: "asc" },
      take: rotationBatchSize,
    });
    if (records.length === 0) return;
    await prisma.$transaction(async (transaction) => {
      for (const record of records) {
        const current = await transaction.tlsCertificate.findUnique({
          where: { id: record.id },
          select: {
            keyVersion: true,
            certificatePemCiphertext: true,
            certificatePemIv: true,
            certificatePemTag: true,
            privateKeyCiphertext: true,
            privateKeyIv: true,
            privateKeyTag: true,
          },
        });
        if (!current || current.keyVersion === provider.activeKeyVersion) continue;
        const certificate = reencrypt(readCiphertext({
          ciphertext: current.certificatePemCiphertext,
          iv: current.certificatePemIv,
          tag: current.certificatePemTag,
        }), current.keyVersion, provider);
        const privateKey = reencrypt(readCiphertext({
          ciphertext: current.privateKeyCiphertext,
          iv: current.privateKeyIv,
          tag: current.privateKeyTag,
        }), current.keyVersion, provider);
        const result = await transaction.tlsCertificate.updateMany({
          where: { id: record.id, keyVersion: current.keyVersion },
          data: {
            ...(certificate
              ? {
                certificatePemCiphertext: new Uint8Array(certificate.ciphertext),
                certificatePemIv: new Uint8Array(certificate.iv),
                certificatePemTag: new Uint8Array(certificate.tag),
              }
              : {}),
            ...(privateKey
              ? {
                privateKeyCiphertext: new Uint8Array(privateKey.ciphertext),
                privateKeyIv: new Uint8Array(privateKey.iv),
                privateKeyTag: new Uint8Array(privateKey.tag),
              }
              : {}),
            keyVersion: provider.activeKeyVersion,
          },
        });
        if (result.count === 1) {
          await updateProgress(
            transaction,
            rotationId,
            "CERTIFICATE",
            record.id,
            current.keyVersion,
            "processedCertificates",
          );
        }
      }
    });
  }
}

async function rotateChallenges(
  prisma: PrismaClient,
  provider: TlsEncryptionKeyProvider,
  rotationId: string,
): Promise<void> {
  while (true) {
    const records = await prisma.tlsCertificateChallenge.findMany({
      where: { keyVersion: { not: provider.activeKeyVersion } },
      select: {
        id: true,
        keyVersion: true,
        dnsRecordValueCiphertext: true,
        dnsRecordValueIv: true,
        dnsRecordValueTag: true,
        httpContentCiphertext: true,
        httpContentIv: true,
        httpContentTag: true,
      },
      orderBy: { id: "asc" },
      take: rotationBatchSize,
    });
    if (records.length === 0) return;
    await prisma.$transaction(async (transaction) => {
      for (const record of records) {
        const current = await transaction.tlsCertificateChallenge.findUnique({
          where: { id: record.id },
          select: {
            keyVersion: true,
            dnsRecordValueCiphertext: true,
            dnsRecordValueIv: true,
            dnsRecordValueTag: true,
            httpContentCiphertext: true,
            httpContentIv: true,
            httpContentTag: true,
          },
        });
        if (!current || current.keyVersion === provider.activeKeyVersion) continue;
        const dnsValue = reencrypt(readCiphertext({
          ciphertext: current.dnsRecordValueCiphertext,
          iv: current.dnsRecordValueIv,
          tag: current.dnsRecordValueTag,
        }), current.keyVersion, provider);
        const httpValue = reencrypt(readCiphertext({
          ciphertext: current.httpContentCiphertext,
          iv: current.httpContentIv,
          tag: current.httpContentTag,
        }), current.keyVersion, provider);
        const result = await transaction.tlsCertificateChallenge.updateMany({
          where: { id: record.id, keyVersion: current.keyVersion },
          data: {
            ...(dnsValue
              ? {
                dnsRecordValueCiphertext: new Uint8Array(dnsValue.ciphertext),
                dnsRecordValueIv: new Uint8Array(dnsValue.iv),
                dnsRecordValueTag: new Uint8Array(dnsValue.tag),
              }
              : {}),
            ...(httpValue
              ? {
                httpContentCiphertext: new Uint8Array(httpValue.ciphertext),
                httpContentIv: new Uint8Array(httpValue.iv),
                httpContentTag: new Uint8Array(httpValue.tag),
              }
              : {}),
            keyVersion: provider.activeKeyVersion,
          },
        });
        if (result.count === 1) {
          await updateProgress(
            transaction,
            rotationId,
            "CHALLENGE",
            record.id,
            current.keyVersion,
            "processedChallenges",
          );
        }
      }
    });
  }
}

function verifyEncrypted(
  encrypted: AeadCiphertext | null,
  version: number,
  provider: TlsEncryptionKeyProvider,
): void {
  if (!encrypted) return;
  const plaintext = decryptTlsSecretWithProvider(encrypted, version, provider);
  plaintext.fill(0);
}

async function verifyRotatedRecords(
  prisma: PrismaClient,
  provider: TlsEncryptionKeyProvider,
): Promise<void> {
  let accountCursor: string | undefined;
  while (true) {
    const accounts = await prisma.acmeAccount.findMany({
      ...(accountCursor ? { where: { id: { gt: accountCursor } } } : {}),
      select: {
        id: true,
        keyVersion: true,
        accountKeyEncrypted: true,
        accountKeyIv: true,
        accountKeyTag: true,
      },
      orderBy: { id: "asc" },
      take: rotationBatchSize,
    });
    if (accounts.length === 0) break;
    for (const account of accounts) {
      if (account.keyVersion !== provider.activeKeyVersion) {
        throw new Error("ACME account key rotation verification failed");
      }
      verifyEncrypted({
        ciphertext: Buffer.from(account.accountKeyEncrypted),
        iv: Buffer.from(account.accountKeyIv),
        tag: Buffer.from(account.accountKeyTag),
      }, account.keyVersion, provider);
    }
    accountCursor = accounts.at(-1)!.id;
  }

  let certificateCursor: string | undefined;
  while (true) {
    const certificates = await prisma.tlsCertificate.findMany({
      ...(certificateCursor
        ? { where: { id: { gt: certificateCursor } } }
        : {}),
      select: {
        id: true,
        keyVersion: true,
        certificatePemCiphertext: true,
        certificatePemIv: true,
        certificatePemTag: true,
        privateKeyCiphertext: true,
        privateKeyIv: true,
        privateKeyTag: true,
      },
      orderBy: { id: "asc" },
      take: rotationBatchSize,
    });
    if (certificates.length === 0) break;
    for (const certificate of certificates) {
      if (certificate.keyVersion !== provider.activeKeyVersion) {
        throw new Error("Certificate key rotation verification failed");
      }
      verifyEncrypted(readCiphertext({
        ciphertext: certificate.certificatePemCiphertext,
        iv: certificate.certificatePemIv,
        tag: certificate.certificatePemTag,
      }), certificate.keyVersion, provider);
      verifyEncrypted(readCiphertext({
        ciphertext: certificate.privateKeyCiphertext,
        iv: certificate.privateKeyIv,
        tag: certificate.privateKeyTag,
      }), certificate.keyVersion, provider);
    }
    certificateCursor = certificates.at(-1)!.id;
  }

  let challengeCursor: string | undefined;
  while (true) {
    const challenges = await prisma.tlsCertificateChallenge.findMany({
      ...(challengeCursor
        ? { where: { id: { gt: challengeCursor } } }
        : {}),
      select: {
        id: true,
        keyVersion: true,
        dnsRecordValueCiphertext: true,
        dnsRecordValueIv: true,
        dnsRecordValueTag: true,
        httpContentCiphertext: true,
        httpContentIv: true,
        httpContentTag: true,
      },
      orderBy: { id: "asc" },
      take: rotationBatchSize,
    });
    if (challenges.length === 0) break;
    for (const challenge of challenges) {
      if (challenge.keyVersion !== provider.activeKeyVersion) {
        throw new Error("Challenge key rotation verification failed");
      }
      verifyEncrypted(readCiphertext({
        ciphertext: challenge.dnsRecordValueCiphertext,
        iv: challenge.dnsRecordValueIv,
        tag: challenge.dnsRecordValueTag,
      }), challenge.keyVersion, provider);
      verifyEncrypted(readCiphertext({
        ciphertext: challenge.httpContentCiphertext,
        iv: challenge.httpContentIv,
        tag: challenge.httpContentTag,
      }), challenge.keyVersion, provider);
    }
    challengeCursor = challenges.at(-1)!.id;
  }
}

export async function rotateStoredTlsKeys(
  prisma: PrismaClient,
  provider: TlsEncryptionKeyProvider,
): Promise<{ readonly id: string; readonly status: string }> {
  if (provider.keyVersions.length < 2) {
    throw new Error("Key rotation requires both the old and new key versions");
  }
  const existing = await prisma.tlsKeyRotation.findFirst({
    where: {
      targetKeyVersion: provider.activeKeyVersion,
      status: { in: ["RUNNING", "FAILED", "COMPLETED"] },
    },
    orderBy: { startedAt: "desc" },
  });
  if (existing?.status === "COMPLETED") {
    try {
      await verifyRotatedRecords(prisma, provider);
      return { id: existing.id, status: existing.status };
    } catch (error) {
      await prisma.tlsKeyRotation.update({
        where: { id: existing.id },
        data: { status: "FAILED", lastErrorCode: "key_rotation_verification_failed" },
      });
      throw error;
    }
  }
  const rotation = existing
    ? await prisma.tlsKeyRotation.update({
      where: { id: existing.id },
      data: { status: "RUNNING", lastErrorCode: null, completedAt: null },
    })
    : await prisma.tlsKeyRotation.create({
      data: {
        targetKeyVersion: provider.activeKeyVersion,
        status: "RUNNING",
      },
    });
  try {
    await rotateAccounts(prisma, provider, rotation.id);
    await rotateCertificates(prisma, provider, rotation.id);
    await rotateChallenges(prisma, provider, rotation.id);
    await verifyRotatedRecords(prisma, provider);
    await prisma.tlsKeyRotation.update({
      where: { id: rotation.id },
      data: { status: "COMPLETED", completedAt: new Date(), lastErrorCode: null },
    });
    return { id: rotation.id, status: "COMPLETED" };
  } catch (error) {
    await prisma.tlsKeyRotation.update({
      where: { id: rotation.id },
      data: { status: "FAILED", lastErrorCode: "key_rotation_failed" },
    });
    throw error;
  }
}
