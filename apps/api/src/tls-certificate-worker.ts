import type { FastifyInstance } from "fastify";
import * as acme from "acme-client";
import { createHash } from "node:crypto";
import {
  decryptTlsSecretWithProvider,
  encryptTlsSecretWithProvider,
  parseTlsCertificate,
  sha256Hex,
  tlsCertificateMatchesHostname,
} from "./tls-crypto.js";
import {
  assertSupportedAcmeDirectoryUrl,
  configuredAcmeDirectoryUrl,
  installAcmeTransportGuard,
} from "./acme-client.js";
import { dispatchTlsLifecycleNotification } from "./tls-notifications.js";

export function tlsRenewalRetryDelay(retryCount: number): number {
  if (!Number.isSafeInteger(retryCount) || retryCount < 1) return 15_000;
  if (retryCount >= 10) return 24 * 60 * 60 * 1_000;
  return Math.min(24 * 60 * 60 * 1_000, 15_000 * (2 ** Math.min(retryCount - 1, 10)));
}

export function dns01RecordName(zoneDomain: string, hostname: string): string {
  const zone = zoneDomain.toLowerCase().replace(/\.$/, "");
  const requested = hostname.toLowerCase().replace(/\.$/, "");
  if (requested === zone) return "_acme-challenge";
  if (!requested.endsWith(`.${zone}`)) {
    throw new Error("DNS zone does not own the requested hostname");
  }
  const relativeHostname = requested.slice(0, -(zone.length + 1));
  return `_acme-challenge.${relativeHostname}`;
}

async function decryptAccountKey(
  account: {
    readonly accountKeyEncrypted: Uint8Array;
    readonly accountKeyIv: Uint8Array;
    readonly accountKeyTag: Uint8Array;
    readonly keyVersion: number;
  },
  keyProvider: NonNullable<FastifyInstance["appConfig"]["tlsEncryptionKeyProvider"]>,
): Promise<Buffer> {
  return decryptTlsSecretWithProvider({
    ciphertext: Buffer.from(account.accountKeyEncrypted),
    iv: Buffer.from(account.accountKeyIv),
    tag: Buffer.from(account.accountKeyTag),
  }, account.keyVersion, keyProvider);
}

export function startTlsCertificateWorker(
  server: FastifyInstance,
  intervalMs = 30_000,
): { stop(): Promise<void> } {
  installAcmeTransportGuard(configuredAcmeDirectoryUrl(server.appConfig));
  let stopped = false;
  let running = false;
  const timer = setInterval(() => {
    if (stopped || running) return;
    running = true;
    void processDueCertificates(server)
      .catch((error: unknown) => {
        server.log.error({
          errorType: error instanceof Error ? error.name : "UnknownError",
        }, "TLS certificate worker cycle failed");
        void recordTlsWorkerFailure(server);
      })
      .finally(() => {
        running = false;
      });
  }, Math.max(1_000, intervalMs));
  timer.unref();
  void processDueCertificates(server).catch((error: unknown) => {
    server.log.error({
      errorType: error instanceof Error ? error.name : "UnknownError",
    }, "Initial TLS certificate worker cycle failed");
    void recordTlsWorkerFailure(server);
  });
  return {
    async stop(): Promise<void> {
      stopped = true;
      clearInterval(timer);
    },
  };
}

async function processDueCertificates(server: FastifyInstance): Promise<void> {
  const keyProvider = server.appConfig.tlsEncryptionKeyProvider;
  const now = new Date();
  await server.prisma.tlsCertificateWorkerStatus.upsert({
    where: { id: "tls-certificate-worker" },
    create: {
      id: "tls-certificate-worker",
      lastStartedAt: now,
      lastErrorCode: keyProvider ? null : "certificate_encryption_unconfigured",
    },
    update: {
      lastStartedAt: now,
      lastErrorCode: keyProvider ? null : "certificate_encryption_unconfigured",
    },
  });
  if (!keyProvider) return;

  const expiredChallenges = await server.prisma.tlsCertificateChallenge.findMany({
    where: {
      status: { in: ["PENDING", "VALIDATING"] },
      expiresAt: { lte: now },
    },
    select: { id: true, dnsRecordId: true },
    take: 100,
  });
  for (const challenge of expiredChallenges) {
    await server.prisma.$transaction(async (transaction) => {
      await transaction.tlsCertificateChallenge.updateMany({
        where: {
          id: challenge.id,
          status: { in: ["PENDING", "VALIDATING"] },
        },
        data: { status: "EXPIRED" },
      });
      if (challenge.dnsRecordId) {
        await transaction.dnsRecord.deleteMany({
          where: { id: challenge.dnsRecordId },
        });
      }
    });
  }

  const expiredLeases = await server.prisma.tlsRenewalJob.findMany({
    where: { status: "RUNNING", leaseUntil: { lte: now } },
    select: { id: true, organizationId: true, certificateId: true, leaseUntil: true },
    take: 100,
  });
  for (const job of expiredLeases) {
    const recovered = await server.prisma.tlsRenewalJob.updateMany({
      where: {
        id: job.id,
        status: "RUNNING",
        leaseUntil: job.leaseUntil,
      },
      data: {
        status: "RETRY_SCHEDULED",
        runningAt: null,
        leaseUntil: null,
        nextAttemptAt: now,
        lastErrorCode: "worker_lease_expired",
        lastErrorRedacted: "The previous issuance attempt did not finish",
      },
    });
    if (recovered.count === 1) {
      await server.prisma.tlsCertificate.updateMany({
        where: {
          id: job.certificateId,
          organizationId: job.organizationId,
          status: "ISSUING",
        },
        data: {
          status: "FAILED",
          failureCode: "worker_lease_expired",
          failureMessageRedacted: "The previous issuance attempt did not finish",
        },
      });
    }
  }

  await registerPendingAcmeAccounts(server, keyProvider);

  const certificates = await server.prisma.tlsCertificate.findMany({
    where: {
      deletedAt: null,
      OR: [
        { status: { in: ["PENDING", "REPLACEMENT_PENDING"] } },
        {
          status: "FAILED",
          renewalJobs: {
            some: {
              status: { in: ["PENDING", "RETRY_SCHEDULED"] },
              OR: [{ nextAttemptAt: null }, { nextAttemptAt: { lte: now } }],
            },
          },
        },
        {
          status: { in: ["ISSUED", "ACTIVE"] },
          renewAt: { lte: now },
        },
      ],
    },
    include: {
      hostnames: true,
      acmeAccount: true,
      renewalJobs: {
        where: {
          status: { in: ["PENDING", "RETRY_SCHEDULED", "SUCCEEDED"] },
          OR: [{ nextAttemptAt: null }, { nextAttemptAt: { lte: now } }],
        },
        orderBy: { createdAt: "asc" },
        take: 1,
      },
    },
    take: 10,
  });

  for (const certificate of certificates) {
    const renewalJob = certificate.renewalJobs[0];
    if (certificate.status === "ISSUED" || certificate.status === "ACTIVE") {
      if (renewalJob && renewalJob.status !== "PENDING" &&
        renewalJob.nextAttemptAt && renewalJob.nextAttemptAt > now) {
        continue;
      }
    }
    await issueOrRenewCertificate(server, certificate, keyProvider);
  }
  await server.prisma.tlsCertificateWorkerStatus.update({
    where: { id: "tls-certificate-worker" },
    data: { lastCompletedAt: new Date(), lastErrorCode: null },
  });
}

async function recordTlsWorkerFailure(server: FastifyInstance): Promise<void> {
  try {
    await server.prisma.tlsCertificateWorkerStatus.upsert({
      where: { id: "tls-certificate-worker" },
      create: {
        id: "tls-certificate-worker",
        lastErrorCode: "worker_cycle_failed",
      },
      update: { lastErrorCode: "worker_cycle_failed" },
    });
  } catch (error) {
    server.log.error({
      errorType: error instanceof Error ? error.name : "UnknownError",
    }, "TLS worker failure status could not be persisted");
  }
}

async function registerPendingAcmeAccounts(
  server: FastifyInstance,
  keyProvider: NonNullable<FastifyInstance["appConfig"]["tlsEncryptionKeyProvider"]>,
): Promise<void> {
  const accounts = await server.prisma.acmeAccount.findMany({
    where: { status: "PENDING" },
    take: 10,
  });
  for (const account of accounts) {
    try {
      assertSupportedAcmeDirectoryUrl(account.directoryUrl);
      if (account.directoryUrl !== configuredAcmeDirectoryUrl(server.appConfig)) {
        throw new Error("ACME account directory does not match operator configuration");
      }
      const key = await decryptAccountKey(account, keyProvider);
      let accountUrl: string;
      try {
        const client = new acme.Client({
          directoryUrl: account.directoryUrl,
          accountKey: key,
          backoffAttempts: 4,
          backoffMin: 1_000,
          backoffMax: 10_000,
        });
        await client.createAccount({
          termsOfServiceAgreed: true,
          contact: [`mailto:${account.email}`],
        });
        accountUrl = client.getAccountUrl();
      } finally {
        key.fill(0);
      }
      await server.prisma.acmeAccount.update({
        where: { id: account.id },
        data: {
          status: "REGISTERED",
          accountUrl,
          updatedAt: new Date(),
        },
      });
    } catch (error) {
      await server.prisma.acmeAccount.update({
        where: { id: account.id },
        data: { status: "FAILED" },
      }).catch((updateError: unknown) => {
        server.log.error({
          accountId: account.id,
          errorType: updateError instanceof Error ? updateError.name : "UnknownError",
        }, "Failed to persist ACME account registration failure");
      });
      server.log.error({
        accountId: account.id,
        errorType: error instanceof Error ? error.name : "UnknownError",
      }, "ACME account registration failed");
    }
  }
}

interface CertificateWithRelations {
  readonly id: string;
  readonly organizationId: string;
  readonly projectId: string | null;
  readonly proxyApplicationId: string | null;
  readonly replacementOfId: string | null;
  readonly createdById: string | null;
  readonly acmeAccountId: string | null;
  readonly primaryHostname: string;
  readonly challengeType: "HTTP_01" | "DNS_01";
  readonly renewalDaysBefore: number;
  readonly status: "PENDING" | "ISSUING" | "ISSUED" | "ACTIVE" | "REPLACEMENT_PENDING" | "EXPIRED" | "REVOKED" | "FAILED" | "DELETED";
  readonly acmeAccount: {
    readonly id: string;
    readonly directoryUrl: string;
    readonly accountUrl: string | null;
    readonly accountKeyEncrypted: Uint8Array;
    readonly accountKeyIv: Uint8Array;
    readonly accountKeyTag: Uint8Array;
    readonly keyVersion: number;
    readonly status: string;
  } | null;
  readonly hostnames: readonly { readonly hostname: string }[];
  readonly renewalJobs: readonly {
    readonly id: string;
    readonly status: "PENDING" | "RUNNING" | "RETRY_SCHEDULED" | "SUCCEEDED" | "FAILED";
    readonly retryCount: number;
    readonly attemptCount: number;
    readonly nextAttemptAt: Date | null;
  }[];
}

async function issueOrRenewCertificate(
  server: FastifyInstance,
  certificate: CertificateWithRelations,
  keyProvider: NonNullable<FastifyInstance["appConfig"]["tlsEncryptionKeyProvider"]>,
): Promise<void> {
  let account = certificate.acmeAccount;
  if (!account) {
    account = await server.prisma.acmeAccount.findFirst({
      where: {
        organizationId: certificate.organizationId,
        status: "REGISTERED",
      },
      orderBy: { createdAt: "asc" },
    });
  }
  if (!account || account.status !== "REGISTERED") {
    await failCertificate(server, certificate, "acme_account_unavailable",
      "No registered ACME account is available");
    return;
  }

  const renewalJob = certificate.renewalJobs[0];
  const now = new Date();
  if (!renewalJob) return;
  const needsReplacement = certificate.status === "ISSUED" ||
    certificate.status === "ACTIVE";
  const isRenewal = needsReplacement || certificate.replacementOfId !== null;
  const claimed = await server.prisma.tlsRenewalJob.updateMany({
    where: {
      id: renewalJob.id,
      status: { in: ["PENDING", "RETRY_SCHEDULED", "SUCCEEDED"] },
      OR: [{ nextAttemptAt: null }, { nextAttemptAt: { lte: now } }],
    },
    data: {
      status: "RUNNING",
      runningAt: now,
      leaseUntil: new Date(now.getTime() + 30 * 60 * 1_000),
      attemptCount: { increment: 1 },
    },
  });
  if (claimed.count !== 1) return;

  if (needsReplacement) {
    await server.prisma.$transaction(async (transaction) => {
      await transaction.$queryRaw`
        SELECT "id" FROM "TlsCertificate"
        WHERE "id" = ${certificate.id}
          AND "organizationId" = ${certificate.organizationId}::uuid
        FOR UPDATE
      `;
      const currentReplacement = await transaction.tlsCertificate.findFirst({
        where: {
          organizationId: certificate.organizationId,
          replacementOfId: certificate.id,
          deletedAt: null,
          status: { in: ["PENDING", "ISSUING", "ISSUED", "ACTIVE", "REPLACEMENT_PENDING"] },
          activationStatus: { not: "FAILED" },
        },
        select: { id: true },
      });
      if (!currentReplacement) {
        const replacement = await transaction.tlsCertificate.create({
          data: {
            organizationId: certificate.organizationId,
            projectId: certificate.projectId,
            proxyApplicationId: certificate.proxyApplicationId,
            replacementOfId: certificate.id,
            acmeAccountId: account.id,
            createdById: certificate.createdById,
            primaryHostname: certificate.primaryHostname,
            status: "REPLACEMENT_PENDING",
            challengeType: certificate.challengeType,
            renewalDaysBefore: certificate.renewalDaysBefore,
            hostnames: {
              create: certificate.hostnames.map((entry) => ({
                hostname: entry.hostname,
                verificationStatus: "VERIFIED",
              })),
            },
            renewalJobs: {
              create: {
                ...(certificate.createdById ? { createdById: certificate.createdById } : {}),
                status: "PENDING",
              },
            },
          },
          select: { id: true },
        });
        await transaction.tlsCertificateHistory.create({
          data: {
            organizationId: certificate.organizationId,
            certificateId: replacement.id,
            createdById: certificate.createdById,
            action: "renewal_replacement_created",
            status: "REPLACEMENT_PENDING",
            requestId: `tls-worker:${renewalJob.id}:${renewalJob.attemptCount}`,
            metadata: { replacementOfId: certificate.id },
          },
        });
      }
      await transaction.tlsRenewalJob.update({
        where: { id: renewalJob.id },
        data: {
          status: "SUCCEEDED",
          runningAt: null,
          leaseUntil: null,
          nextAttemptAt: new Date(Date.now() + 24 * 60 * 60 * 1_000),
          lastErrorCode: null,
          lastErrorRedacted: null,
        },
      });
      await transaction.tlsCertificateHistory.create({
        data: {
          organizationId: certificate.organizationId,
          certificateId: certificate.id,
          createdById: certificate.createdById,
          action: "renewal_replacement_requested",
          status: certificate.status,
          requestId: `tls-worker:${renewalJob.id}:${renewalJob.attemptCount}`,
        },
      });
    });
    return;
  }

  const certificateClaim = await server.prisma.tlsCertificate.updateMany({
    where: {
      id: certificate.id,
      status: { in: ["PENDING", "REPLACEMENT_PENDING", "FAILED", "ISSUED", "ACTIVE"] },
      deletedAt: null,
    },
    data: { status: "ISSUING", failureCode: null, failureMessageRedacted: null },
  });
  if (certificateClaim.count !== 1) {
    await server.prisma.tlsRenewalJob.updateMany({
      where: { id: renewalJob.id, status: "RUNNING" },
      data: { status: "PENDING", runningAt: null, leaseUntil: null },
    });
    return;
  }

  const temporarySecrets: Buffer[] = [];
  try {
    assertSupportedAcmeDirectoryUrl(account.directoryUrl);
    if (account.directoryUrl !== configuredAcmeDirectoryUrl(server.appConfig)) {
      throw new Error("ACME account directory does not match operator configuration");
    }
    const accountKey = await decryptAccountKey(account, keyProvider);
    temporarySecrets.push(accountKey);
    const client = new acme.Client({
      directoryUrl: account.directoryUrl,
      accountKey,
      ...(account.accountUrl ? { accountUrl: account.accountUrl } : {}),
      backoffAttempts: 6,
      backoffMin: 2_000,
      backoffMax: 30_000,
    });
    const hostnames = certificate.hostnames.map((entry) => entry.hostname);
    if (!hostnames.every((hostname) => /^[a-z0-9.-]+$/.test(hostname))) {
      throw new Error("Certificate hostname validation failed");
    }
    const [privateKey, csr] = await acme.crypto.createCsr({
      commonName: certificate.primaryHostname,
      altNames: hostnames,
    });
    temporarySecrets.push(privateKey);
    const order = await client.createOrder({
      identifiers: hostnames.map((hostname) => ({ type: "dns", value: hostname })),
    });
    const tlsOrder = await server.prisma.tlsCertificateOrder.create({
      data: {
        organizationId: certificate.organizationId,
        certificateId: certificate.id,
        acmeOrderUrl: order.url,
        status: "PENDING",
      },
    });
    const authorizations = await client.getAuthorizations(order);
    for (const authorization of authorizations) {
      const hostname = authorization.identifier.value;
      const challenge = authorization.challenges.find((entry) =>
        certificate.challengeType === "DNS_01"
          ? entry.type === "dns-01"
          : entry.type === "http-01",
      );
      if (!challenge) {
        throw new Error("Requested ACME challenge is unavailable");
      }
      const keyAuthorization = await client.getChallengeKeyAuthorization(challenge);
      let dnsRecordName: string | null = null;
      let dnsRecordId: string | null = null;
      let dnsRecordValueHash: string | null = null;
      let httpPath: string | null = null;
      let httpContentHash: string | null = null;
      let httpContentCiphertext: Uint8Array<ArrayBuffer> | null = null;
      let httpContentIv: Uint8Array<ArrayBuffer> | null = null;
      let httpContentTag: Uint8Array<ArrayBuffer> | null = null;
      let dnsRecordValueCiphertext: Uint8Array<ArrayBuffer> | null = null;
      let dnsRecordValueIv: Uint8Array<ArrayBuffer> | null = null;
      let dnsRecordValueTag: Uint8Array<ArrayBuffer> | null = null;
      let challengeKeyVersion = keyProvider.activeKeyVersion;

      if (challenge.type === "http-01") {
        httpPath = `/.well-known/acme-challenge/${challenge.token}`;
        httpContentHash = sha256Hex(keyAuthorization);
        const content = Buffer.from(keyAuthorization, "utf8");
        temporarySecrets.push(content);
        const encrypted = encryptTlsSecretWithProvider(content, keyProvider);
        challengeKeyVersion = encrypted.keyVersion;
        httpContentCiphertext = new Uint8Array(encrypted.ciphertext);
        httpContentIv = new Uint8Array(encrypted.iv);
        httpContentTag = new Uint8Array(encrypted.tag);
      } else {
        const dnsValue = createHash("sha256")
          .update(keyAuthorization)
          .digest("base64url");
        const dnsZone = await findDnsChallengeZone(
          server,
          certificate.organizationId,
          hostname,
        );
        dnsRecordName = dns01RecordName(dnsZone.domain, hostname);
        dnsRecordValueHash = sha256Hex(dnsValue);
        const value = Buffer.from(dnsValue, "utf8");
        temporarySecrets.push(value);
        const encrypted = encryptTlsSecretWithProvider(value, keyProvider);
        challengeKeyVersion = encrypted.keyVersion;
        dnsRecordValueCiphertext = new Uint8Array(encrypted.ciphertext);
        dnsRecordValueIv = new Uint8Array(encrypted.iv);
        dnsRecordValueTag = new Uint8Array(encrypted.tag);
        dnsRecordId = await persistDnsChallengeRecord(
          server,
          dnsZone.id,
          dnsRecordName,
          dnsValue,
        );
      }

      await server.prisma.tlsCertificateChallenge.create({
        data: {
          organizationId: certificate.organizationId,
          certificateId: certificate.id,
          orderId: tlsOrder.id,
          dnsRecordId,
          hostname,
          challengeType: certificate.challengeType,
          status: "PENDING",
          acmeUrl: challenge.url,
          tokenHash: sha256Hex(challenge.token),
          keyAuthorizationHash: sha256Hex(keyAuthorization),
          expiresAt: authorization.expires
            ? new Date(authorization.expires)
            : new Date(Date.now() + 10 * 60 * 1_000),
          dnsRecordName,
          dnsRecordValueHash,
          dnsRecordValueCiphertext,
          dnsRecordValueIv,
          dnsRecordValueTag,
          httpPath,
          httpContentHash,
          httpContentCiphertext,
          httpContentIv,
          httpContentTag,
          keyVersion: challengeKeyVersion,
        },
      });
      await client.completeChallenge(challenge);
      await client.waitForValidStatus(challenge);
      await server.prisma.tlsCertificateChallenge.updateMany({
        where: { organizationId: certificate.organizationId, acmeUrl: challenge.url },
        data: { status: "VALID", validatedAt: new Date() },
      });
      if (dnsRecordId) {
        await server.prisma.dnsRecord.deleteMany({
          where: { id: dnsRecordId },
        });
      }
    }

    const finalized = await client.finalizeOrder(order, csr);
    await client.waitForValidStatus(finalized);
    const certificatePem = await client.getCertificate(finalized);
    const certificateBytes = Buffer.from(certificatePem);
    temporarySecrets.push(certificateBytes);
    const parsed = parseTlsCertificate(certificateBytes);
    if (!hostnames.every((hostname) => tlsCertificateMatchesHostname(parsed, hostname))) {
      throw new Error("Issued certificate hostname mismatch");
    }
    const privateEncrypted = encryptTlsSecretWithProvider(privateKey, keyProvider);
    const certificateEncrypted = encryptTlsSecretWithProvider(
      certificateBytes,
      keyProvider,
    );
    const renewAt = new Date(
      parsed.notAfter.getTime() -
        certificate.renewalDaysBefore * 24 * 60 * 60 * 1_000,
    );
    await server.prisma.$transaction(async (transaction) => {
      await transaction.tlsCertificate.update({
        where: { id: certificate.id },
        data: {
          acmeAccountId: account!.id,
          status: "ISSUED",
          certificatePemCiphertext: new Uint8Array(certificateEncrypted.ciphertext),
          certificatePemIv: new Uint8Array(certificateEncrypted.iv),
          certificatePemTag: new Uint8Array(certificateEncrypted.tag),
          privateKeyCiphertext: new Uint8Array(privateEncrypted.ciphertext),
          privateKeyIv: new Uint8Array(privateEncrypted.iv),
          privateKeyTag: new Uint8Array(privateEncrypted.tag),
          keyVersion: certificateEncrypted.keyVersion,
          serialNumber: parsed.serialNumber,
          fingerprintSha256: parsed.fingerprintSha256,
          notBefore: parsed.notBefore,
          notAfter: parsed.notAfter,
          renewAt,
          activationStatus: "PENDING",
        },
      });
      await transaction.tlsCertificateOrder.update({
        where: { id: tlsOrder.id },
        data: { status: "VALID", expiresAt: parsed.notAfter },
      });
      if (renewalJob) {
        await transaction.tlsRenewalJob.update({
          where: { id: renewalJob.id },
          data: {
            status: "SUCCEEDED",
            runningAt: null,
            leaseUntil: null,
            nextAttemptAt: renewAt,
            lastErrorCode: null,
            lastErrorRedacted: null,
          },
        });
      }
    });
    await dispatchTlsLifecycleNotification(server, {
      organizationId: certificate.organizationId,
      certificateId: certificate.id,
      primaryHostname: certificate.primaryHostname,
      event: isRenewal ? "certificate_renewed" : "certificate_issued",
      status: "ISSUED",
      activationStatus: "PENDING",
      fingerprintSha256: parsed.fingerprintSha256,
      notAfter: parsed.notAfter,
      requestId: `tls-worker:${renewalJob.id}:${renewalJob.retryCount}`,
    });
  } catch (error) {
    server.log.error({
      certificateId: certificate.id,
      errorType: error instanceof Error ? error.name : "UnknownError",
    }, "TLS certificate issuance failed");
    await failCertificate(
      server,
      certificate,
      "acme_issuance_failed",
      "The certificate authority did not complete issuance",
      renewalJob.id,
    );
    await dispatchTlsLifecycleNotification(server, {
      organizationId: certificate.organizationId,
      certificateId: certificate.id,
      primaryHostname: certificate.primaryHostname,
      event: isRenewal ? "certificate_renewal_failed" : "certificate_issuance_failed",
      status: "FAILED",
      activationStatus: "FAILED",
      failureCode: "acme_issuance_failed",
      failureMessageRedacted: "The certificate authority did not complete issuance",
      requestId: `tls-worker:${renewalJob.id}:${renewalJob.retryCount + 1}`,
    });
  } finally {
    for (const secret of temporarySecrets) secret.fill(0);
  }
}

async function findDnsChallengeZone(
  server: FastifyInstance,
  organizationId: string,
  hostname: string,
): Promise<{ readonly id: string; readonly domain: string }> {
  const zones = await server.prisma.dnsZone.findMany({
    where: {
      organizationId,
      status: "ACTIVE",
    },
    select: { id: true, domain: true },
  });
  const zone = zones
    .filter((entry) => hostname === entry.domain || hostname.endsWith(`.${entry.domain}`))
    .sort((left, right) => right.domain.length - left.domain.length)[0];
  if (!zone) {
    throw new Error("No active NOVAEDGE DNS zone is available for DNS-01");
  }
  return zone;
}

async function persistDnsChallengeRecord(
  server: FastifyInstance,
  zoneId: string,
  name: string,
  dnsValue: string,
): Promise<string> {
  const uniqueKey = {
    zoneId,
    name,
    type: "TXT" as const,
    content: dnsValue,
    priority: 0,
    weight: 0,
    port: 0,
    caaFlags: 0,
    caaTag: "",
  };
  const existing = await server.prisma.dnsRecord.findUnique({
    where: {
      zoneId_name_type_content_priority_weight_port_caaFlags_caaTag: uniqueKey,
    },
    select: { id: true },
  });
  if (existing) throw new Error("ACME DNS challenge record already exists");
  const record = await server.prisma.dnsRecord.create({
    data: {
      zoneId,
      name,
      type: "TXT",
      content: dnsValue,
      ttl: 60,
    },
  });
  return record.id;
}

async function failCertificate(
  server: FastifyInstance,
  certificate: CertificateWithRelations,
  errorCode: string,
  redactedMessage: string,
  renewalJobId?: string,
): Promise<void> {
  await server.prisma.$transaction(async (transaction) => {
    await transaction.tlsCertificate.update({
      where: { id: certificate.id },
      data: {
        status: certificate.status === "ISSUED" || certificate.status === "ACTIVE"
          ? certificate.status
          : "FAILED",
        failureCode: errorCode,
        failureMessageRedacted: redactedMessage.slice(0, 300),
      },
    });
    if (renewalJobId) {
      const retryCount = (certificate.renewalJobs[0]?.retryCount ?? 0) + 1;
      await transaction.tlsRenewalJob.update({
        where: { id: renewalJobId },
        data: {
          status: retryCount >= 8 ? "FAILED" : "RETRY_SCHEDULED",
          retryCount,
          runningAt: null,
          leaseUntil: null,
          nextAttemptAt: new Date(Date.now() + tlsRenewalRetryDelay(retryCount)),
          lastErrorCode: errorCode,
          lastErrorRedacted: redactedMessage.slice(0, 300),
        },
      });
    }
  });
}
