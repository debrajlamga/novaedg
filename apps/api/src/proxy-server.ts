import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { loadProxyConfiguration } from "./proxy-config.js";
import { log } from "./logger.js";
import { startProxyRuntime } from "./proxy-runtime.js";
import { startProxyRuntimeSynchronization } from "./proxy-runtime-sync.js";
import { createPrismaClient } from "./database.js";
import { readConfig } from "./config.js";
import {
  PrismaProxyAnalyticsStorage,
  ProxyAnalyticsWriter,
} from "./proxy-analytics.js";
import {
  ProxyCacheStorage,
  proxyCacheStorageOptionsFromEnvironment,
} from "./proxy-cache-store.js";
import { decryptTlsSecretWithProvider } from "./m9-tls.js";
import type { ProxyTlsCertificateMetadata } from "./proxy-config.js";
import type {
  ProxyFirewallEventSink,
  ProxyRateLimitEventSink,
  ProxyWafEventSink,
} from "./proxy-runtime.js";
import { PostgresRateLimitStorage } from "./rate-limit-engine.js";
import { PostgresDdosProtectionStorage } from "./ddos-protection.js";
import { BotManagementEngine, PostgresBotManagementStorage } from "./bot-management.js";

function createPrismaWafEventSink(
  prisma: ReturnType<typeof createPrismaClient>,
): ProxyWafEventSink {
  return {
    record: (event) => {
      void prisma.wafSecurityEvent.create({
        data: {
          organizationId: event.organizationId,
          proxyApplicationId: event.applicationId,
          hostname: event.hostname,
          ruleId: event.decision.ruleId,
          ruleVersion: event.decision.ruleVersion,
          category: event.decision.category,
          action: event.decision.action,
          method: event.method,
          normalizedPath: event.normalizedPath,
          sourceIpHash: event.sourceIpHash,
          correlationId: event.decision.correlationId,
        },
      }).catch((error: unknown) => {
        log("error", "Proxy WAF security event persistence failed", {
          errorType: error instanceof Error ? error.name : "UnknownError",
        });
      });
    },
  };
}

function createPrismaFirewallEventSink(
  prisma: ReturnType<typeof createPrismaClient>,
): ProxyFirewallEventSink {
  let cleanupCalls = 0;
  return {
    record: (event) => {
      const now = new Date();
      const bucketAt = new Date(Math.floor(now.getTime() / 60_000) * 60_000);
      const ruleId = event.ruleId ?? "";
      void prisma.$transaction(async (transaction) => {
        await transaction.$queryRaw<Array<{ locked: string }>>`
          SELECT pg_advisory_xact_lock(
            hashtextextended(${`firewall-events:${event.policyId}`}, 0)
          )::text AS "locked"
        `;
        const key = {
          policyId_hostname_ruleId_policyVersion_action_sourceIdentityHash_bucketAt: {
            policyId: event.policyId,
            hostname: event.hostname,
            ruleId,
            policyVersion: event.policyVersion,
            action: event.action,
            sourceIdentityHash: event.sourceIdentityHash,
            bucketAt,
          },
        };
        const existing = await transaction.firewallSecurityEvent.findUnique({
          where: key,
          select: { id: true },
        });
        if (existing) {
          await transaction.firewallSecurityEvent.update({
            where: { id: existing.id },
            data: {
              requestCount: { increment: 1n },
              lastSeenAt: now,
              correlationId: event.correlationId,
            },
          });
        } else {
          const count = await transaction.firewallSecurityEvent.count({
            where: { policyId: event.policyId },
          });
          if (count >= 5_000) {
            const oldest = await transaction.firewallSecurityEvent.findMany({
              where: { policyId: event.policyId },
              orderBy: [{ createdAt: "asc" }, { id: "asc" }],
              take: 100,
              select: { id: true },
            });
            if (oldest.length > 0) {
              await transaction.firewallSecurityEvent.deleteMany({
                where: { id: { in: oldest.map((row) => row.id) } },
              });
            }
          }
          await transaction.firewallSecurityEvent.create({
            data: {
              organizationId: event.organizationId,
              proxyApplicationId: event.applicationId,
              policyId: event.policyId,
              hostname: event.hostname,
              ruleId,
              policyVersion: event.policyVersion,
              action: event.action,
              sourceIdentityHash: event.sourceIdentityHash,
              ipFamily: event.ipFamily,
              matchedNetwork: event.matchedNetwork,
              method: event.method,
              normalizedPath: event.normalizedPath,
              correlationId: event.correlationId,
              requestCount: 1n,
              bucketAt,
              lastSeenAt: now,
            },
          });
        }
      }).catch((error: unknown) => {
        log("error", "Proxy firewall event persistence failed safely", {
          errorType: error instanceof Error ? error.name : "UnknownError",
        });
      });
      cleanupCalls += 1;
      if (cleanupCalls % 1_000 === 0) {
        const cutoff = new Date(now.getTime() - 30 * 24 * 60 * 60 * 1_000);
        void prisma.$executeRaw`
          WITH expired AS (
            SELECT "id" FROM "FirewallSecurityEvent"
            WHERE "createdAt" < ${cutoff}
            ORDER BY "createdAt" ASC LIMIT 5000
          )
          DELETE FROM "FirewallSecurityEvent" AS event
          USING expired WHERE event."id" = expired."id"
        `.catch((error: unknown) => {
          log("error", "Firewall event retention cleanup failed safely", {
            errorType: error instanceof Error ? error.name : "UnknownError",
          });
        });
      }
    },
  };
}

function createPrismaRateLimitEventSink(
  prisma: ReturnType<typeof createPrismaClient>,
): ProxyRateLimitEventSink {
  return {
    record: async (event) => {
      await prisma.rateLimitEvent.create({
        data: {
          organizationId: event.organizationId,
          proxyApplicationId: event.applicationId,
          policyId: event.policyId,
          policyVersion: event.policyVersion,
          hostname: event.hostname,
          scopeType: event.scopeType,
          action: event.action,
          enforcementSource: event.enforcementSource,
          exceeded: true,
          endpoint: event.endpoint.slice(0, 512),
          method: event.method.slice(0, 16),
          correlationId: event.correlationId.slice(0, 100),
          limitValue: event.limit,
          remaining: event.remaining,
        },
      });
    },
  };
}

function createDatabaseTlsCertificateLoader(
  prisma: ReturnType<typeof createPrismaClient>,
  keyProvider: ReturnType<typeof readConfig>["tlsEncryptionKeyProvider"],
) {
  return async (metadata: ProxyTlsCertificateMetadata) => {
    if (!keyProvider) return null;
    const row = await prisma.tlsCertificate.findFirst({
      where: {
        id: metadata.certificateId,
        organizationId: metadata.organizationId,
        deletedAt: null,
        revokedAt: null,
        status: { in: ["ISSUED", "ACTIVE", "REPLACEMENT_PENDING"] },
        fingerprintSha256: metadata.fingerprintSha256,
        certificatePemCiphertext: { not: null },
        certificatePemIv: { not: null },
        certificatePemTag: { not: null },
        privateKeyCiphertext: { not: null },
        privateKeyIv: { not: null },
        privateKeyTag: { not: null },
      },
      select: {
        certificatePemCiphertext: true,
        certificatePemIv: true,
        certificatePemTag: true,
        privateKeyCiphertext: true,
        privateKeyIv: true,
        privateKeyTag: true,
        keyVersion: true,
      },
    });
    if (
      !row ||
      !row.certificatePemCiphertext ||
      !row.certificatePemIv ||
      !row.certificatePemTag ||
      !row.privateKeyCiphertext ||
      !row.privateKeyIv ||
      !row.privateKeyTag
    ) {
      return null;
    }
    const certificatePem = decryptTlsSecretWithProvider({
      ciphertext: Buffer.from(row.certificatePemCiphertext),
      iv: Buffer.from(row.certificatePemIv),
      tag: Buffer.from(row.certificatePemTag),
    }, row.keyVersion, keyProvider);
    try {
      const privateKeyPem = decryptTlsSecretWithProvider({
        ciphertext: Buffer.from(row.privateKeyCiphertext),
        iv: Buffer.from(row.privateKeyIv),
        tag: Buffer.from(row.privateKeyTag),
      }, row.keyVersion, keyProvider);
      return { certificatePem, privateKeyPem };
    } catch (error) {
      certificatePem.fill(0);
      throw error;
    }
  };
}

async function runProxyProcess(): Promise<void> {
  let runtime: Awaited<ReturnType<typeof startProxyRuntime>>;
  let analytics: ProxyAnalyticsWriter | undefined;
  let prisma: ReturnType<typeof createPrismaClient> | undefined;
  try {
    const configuration = await loadProxyConfiguration();
    const databaseUrl = process.env.DATABASE_URL?.trim();
    if (!databaseUrl) {
      throw new Error("DATABASE_URL is required for proxy analytics persistence");
    }
    prisma = createPrismaClient(databaseUrl);
    analytics = new ProxyAnalyticsWriter(
      new PrismaProxyAnalyticsStorage(prisma),
      {
        info: (message, fields) => log("info", message, fields),
        error: (message, fields) => log("error", message, fields),
      },
    );
    const cacheOptions = proxyCacheStorageOptionsFromEnvironment(process.env);
    const cacheStorage = cacheOptions
      ? new ProxyCacheStorage(cacheOptions)
      : undefined;
    const appConfig = readConfig(process.env);
    const tlsPortRaw = process.env.PROXY_TLS_PORT?.trim();
    const tlsPort = tlsPortRaw ? Number(tlsPortRaw) : null;
    const tlsListen =
      tlsPort !== null && Number.isInteger(tlsPort) && tlsPort >= 1 && tlsPort <= 65_535
        ? {
          host: process.env.PROXY_TLS_HOST?.trim() || configuration.listen.host,
          port: tlsPort,
        }
        : undefined;
    runtime = await startProxyRuntime(configuration, {
      ...(cacheStorage ? { cacheStorage } : {}),
      analytics,
      wafEvents: createPrismaWafEventSink(prisma),
      rateLimitStorage: new PostgresRateLimitStorage(prisma),
      rateLimitSecret: appConfig.jwtSecret,
      rateLimitEvents: createPrismaRateLimitEventSink(prisma),
      ddosProtectionStorage: new PostgresDdosProtectionStorage(
        prisma,
        appConfig.jwtSecret,
      ),
      botManagement: new BotManagementEngine(
        new PostgresBotManagementStorage(prisma),
        appConfig.jwtSecret,
      ),
      firewallSecret: appConfig.jwtSecret,
      firewallEvents: createPrismaFirewallEventSink(prisma),
      ...(tlsListen ? { tlsListen } : {}),
      tlsCertificateLoader: createDatabaseTlsCertificateLoader(
        prisma,
        appConfig.tlsEncryptionKeyProvider,
      ),
    });
  } catch (error) {
    await analytics?.close().catch((closeError: unknown) => {
      log("error", "Proxy analytics shutdown after startup failure failed", {
        errorType: closeError instanceof Error
          ? closeError.name
          : "UnknownError",
      });
    });
    log("error", "Proxy runtime failed to start", {
      errorType: error instanceof Error ? error.name : "UnknownError",
    });
    process.exitCode = 1;
    return;
  }

  const syncDirectory = process.env.PROXY_SYNC_DIR?.trim();
  const synchronization = syncDirectory
    ? startProxyRuntimeSynchronization(runtime, syncDirectory)
    : null;
  if (!synchronization) {
    log("info", "Proxy runtime synchronization is disabled", {});
  }

  let shuttingDown = false;
  const shutdown = (): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    void Promise.resolve(synchronization?.stop())
      .then(() => runtime.close())
      .then(() => analytics?.close())
      .then(() => prisma?.$disconnect())
      .then(
      () => log("info", "Proxy runtime stopped", {}),
      (error: unknown) => {
        log("error", "Proxy runtime shutdown failed", {
          errorType: error instanceof Error ? error.name : "UnknownError",
        });
        process.exitCode = 1;
      },
      );
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
}

const entryPath = process.argv[1];
if (
  entryPath &&
  import.meta.url === pathToFileURL(resolve(entryPath)).href
) {
  void runProxyProcess();
}
