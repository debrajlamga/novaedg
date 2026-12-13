import { randomUUID } from "node:crypto";
import { isIP } from "node:net";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import {
  loadProxyConfiguration,
  normalizeOriginHostname,
  ProxyConfigurationError,
} from "./proxy-config.js";
import { hashEdgeNodeToken, parseEdgeCredentialHeader } from "./edge-network.js";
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
  type ProxyCacheStorageBackend,
} from "./proxy-cache-store.js";
import {
  DistributedProxyCacheStorage,
  distributedProxyCacheOptionsFromEnvironment,
} from "./distributed-proxy-cache-store.js";
import { startCacheNodeAgent } from "./cache-node-runtime.js";
import { decryptTlsSecretWithProvider } from "./tls-crypto.js";
import type { ProxyTlsCertificateMetadata } from "./proxy-config.js";
import type {
  ProxyFirewallEventSink,
  ProxyRateLimitEventSink,
  ProxyWafEventSink,
  ProxyApiDiscoverySink,
  ProxyApiSecurityEventSink,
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

function createPrismaApiDiscoverySink(
  prisma: ReturnType<typeof createPrismaClient>,
): ProxyApiDiscoverySink {
  let writeCount = 0;
  return {
    record: (event) => {
      const now = new Date();
      const id = randomUUID();
      void prisma.$executeRaw`
        INSERT INTO "ApiDiscoveredEndpoint" (
          "id", "organizationId", "proxyApplicationId", "hostname", "method",
          "routePattern", "requestTypes", "responseTypes", "statusCodes",
          "requestCount", "responseCount", "firstStatusCode", "lastStatusCode",
          "verifiedSchema", "firstSeenAt", "lastSeenAt"
        ) VALUES (
          ${id}::uuid, ${event.organizationId}::uuid, ${event.applicationId}::uuid,
          ${event.hostname}, ${event.method}, ${event.routePattern},
          ${event.requestContentType ? [event.requestContentType] : []}::text[],
          ${event.responseContentType ? [event.responseContentType] : []}::text[],
          jsonb_build_object(${String(event.statusCode)}, 1),
          1, 1, ${event.statusCode}, ${event.statusCode}, ${event.verifiedSchema},
          ${now}, ${now}
        )
        ON CONFLICT ("organizationId", "proxyApplicationId", "hostname", "method", "routePattern")
        DO UPDATE SET
          "requestTypes" = ARRAY(
            SELECT DISTINCT value FROM unnest(
              "ApiDiscoveredEndpoint"."requestTypes" ||
              EXCLUDED."requestTypes"
            ) AS value ORDER BY value LIMIT 50
          ),
          "responseTypes" = ARRAY(
            SELECT DISTINCT value FROM unnest(
              "ApiDiscoveredEndpoint"."responseTypes" ||
              EXCLUDED."responseTypes"
            ) AS value ORDER BY value LIMIT 50
          ),
          "statusCodes" = jsonb_set(
            "ApiDiscoveredEndpoint"."statusCodes",
            ARRAY[${String(event.statusCode)}],
            to_jsonb(COALESCE(("ApiDiscoveredEndpoint"."statusCodes" ->> ${String(event.statusCode)})::bigint, 0) + 1),
            true
          ),
          "requestCount" = "ApiDiscoveredEndpoint"."requestCount" + 1,
          "responseCount" = "ApiDiscoveredEndpoint"."responseCount" + 1,
          "lastStatusCode" = EXCLUDED."lastStatusCode",
          "verifiedSchema" = EXCLUDED."verifiedSchema",
          "lastSeenAt" = EXCLUDED."lastSeenAt"
      `.catch((error: unknown) => {
        log("error", "API discovery persistence failed safely", {
          errorType: error instanceof Error ? error.name : "UnknownError",
        });
      });
      writeCount += 1;
      if (writeCount % 100 === 0) {
        void prisma.$executeRaw`
          WITH excess AS (
            SELECT "id" FROM "ApiDiscoveredEndpoint"
            WHERE "organizationId" = ${event.organizationId}::uuid
              AND "proxyApplicationId" = ${event.applicationId}::uuid
            ORDER BY "lastSeenAt" DESC, "id" ASC
            OFFSET 5000
          )
          DELETE FROM "ApiDiscoveredEndpoint" endpoint
          USING excess WHERE endpoint."id" = excess."id"
        `.catch((error: unknown) => {
          log("error", "API discovery capacity cleanup failed safely", {
            errorType: error instanceof Error ? error.name : "UnknownError",
          });
        });
      }
      if (writeCount % 1_000 === 0) {
        const cutoff = new Date(now.getTime() - 90 * 24 * 60 * 60 * 1_000);
        void prisma.$executeRaw`
          WITH expired AS (
            SELECT "id" FROM "ApiDiscoveredEndpoint"
            WHERE "lastSeenAt" < ${cutoff}
            ORDER BY "lastSeenAt" ASC LIMIT 5000
          )
          DELETE FROM "ApiDiscoveredEndpoint" endpoint
          USING expired WHERE endpoint."id" = expired."id"
        `.catch((error: unknown) => {
          log("error", "API discovery retention cleanup failed safely", {
            errorType: error instanceof Error ? error.name : "UnknownError",
          });
        });
      }
    },
  };
}

function createPrismaApiSecurityEventSink(
  prisma: ReturnType<typeof createPrismaClient>,
): ProxyApiSecurityEventSink {
  let writeCount = 0;
  const bucketStart = (now: Date, windowMs: number): Date =>
    new Date(Math.floor(now.getTime() / windowMs) * windowMs);
  return {
    record: async (event) => {
      const now = new Date();
      const bucketAt = bucketStart(now, event.windowMs);
      const rows = await prisma.$queryRaw<Array<{ requestCount: bigint }>>`
        INSERT INTO "ApiAbuseEvent" (
          "id", "organizationId", "proxyApplicationId", "policyId", "hostname",
          "endpointPattern", "category", "action", "method", "sourceIdentityHash",
          "requestCount", "bucketAt", "lastSeenAt", "createdAt"
        ) VALUES (
          ${randomUUID()}::uuid, ${event.organizationId}::uuid, ${event.applicationId}::uuid,
          ${event.policyId}::uuid, ${event.hostname}, ${event.endpointPattern},
          ${event.category}, ${event.action}::"ApiSecurityMode", ${event.method},
          ${event.sourceIdentityHash}, 1, ${bucketAt}, ${now}, ${now}
        )
        ON CONFLICT (
          "policyId", "hostname", "endpointPattern", "category",
          "sourceIdentityHash", "bucketAt"
        )
        DO UPDATE SET
          "requestCount" = "ApiAbuseEvent"."requestCount" + 1,
          "lastSeenAt" = EXCLUDED."lastSeenAt"
        RETURNING "requestCount"
      `;
      writeCount += 1;
      if (writeCount % 100 === 0) {
        await prisma.$executeRaw`
          WITH excess AS (
            SELECT "id" FROM "ApiAbuseEvent"
            WHERE "policyId" = ${event.policyId}::uuid
            ORDER BY "createdAt" DESC, "id" ASC
            OFFSET 5000
          )
          DELETE FROM "ApiAbuseEvent" event USING excess
          WHERE event."id" = excess."id"
        `;
      }
      if (writeCount % 1_000 === 0) {
        const cutoff = new Date(now.getTime() - 30 * 24 * 60 * 60 * 1_000);
        await prisma.$executeRaw`
          WITH expired AS (
            SELECT "id" FROM "ApiAbuseEvent"
            WHERE "createdAt" < ${cutoff}
            ORDER BY "createdAt" ASC LIMIT 5000
          )
          DELETE FROM "ApiAbuseEvent" event USING expired
          WHERE event."id" = expired."id"
        `;
      }
      return Number(rows[0]?.requestCount ?? 0n);
    },
    count: async (event) => {
      const since = new Date(Date.now() - event.windowMs);
      const rows = await prisma.$queryRaw<Array<{ requestCount: bigint | null }>>`
        SELECT COALESCE(SUM("requestCount"), 0)::bigint AS "requestCount"
        FROM "ApiAbuseEvent"
        WHERE "policyId" = ${event.policyId}::uuid
          AND "hostname" = ${event.hostname}
          AND "endpointPattern" = ${event.endpointPattern}
          AND "category" = ${event.category}
          AND "sourceIdentityHash" = ${event.sourceIdentityHash}
          AND "bucketAt" >= ${since}
      `;
      return Number(rows[0]?.requestCount ?? 0n);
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

interface OriginShieldEndpointEnvironmentEntry {
  readonly regionId: string;
  readonly nodeId: string;
  readonly hostname: string;
  readonly port: number;
  readonly protocol: "http" | "https";
  readonly tlsVerification?: boolean;
}

/**
 * Origin shield endpoints are operator deployment configuration, never
 * tenant-supplied data. The sender identity reuses this node's EdgeNode
 * credential: only sha256(token) (the stored tokenHash) is passed to the
 * runtime as HMAC key material; the bearer token itself is never sent.
 */
export function originShieldRuntimeOptionsFromEnvironment(): {
  readonly originShieldEndpoints?: readonly OriginShieldEndpointEnvironmentEntry[];
  readonly originShieldSenderNodeId?: string;
  readonly originShieldSenderTokenHash?: string;
} {
  const raw = process.env.ORIGIN_SHIELD_ENDPOINTS?.trim();
  if (!raw) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    throw new Error("ORIGIN_SHIELD_ENDPOINTS must be valid JSON");
  }
  if (!Array.isArray(parsed) || parsed.length === 0 || parsed.length > 32) {
    throw new Error("ORIGIN_SHIELD_ENDPOINTS must be an array of 1..32 endpoints");
  }
  const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const endpoints: OriginShieldEndpointEnvironmentEntry[] = [];
  const regionIds = new Set<string>();
  for (const entry of parsed as Array<Record<string, unknown>>) {
    if (!entry || typeof entry !== "object") {
      throw new Error("ORIGIN_SHIELD_ENDPOINTS entries must be objects");
    }
    const { regionId, nodeId, hostname, port, protocol, tlsVerification } = entry;
    if (
      typeof regionId !== "string" || !uuidPattern.test(regionId) ||
      typeof nodeId !== "string" || !uuidPattern.test(nodeId) ||
      typeof hostname !== "string" ||
      !Number.isInteger(port) || (port as number) < 1 || (port as number) > 65_535 ||
      (protocol !== "http" && protocol !== "https") ||
      (tlsVerification !== undefined && typeof tlsVerification !== "boolean")
    ) {
      throw new Error("ORIGIN_SHIELD_ENDPOINTS contains an invalid endpoint");
    }
    if (protocol === "https" && tlsVerification === false) {
      throw new Error("Origin shield HTTPS endpoints require TLS verification");
    }
    if (protocol === "http") {
      // Plaintext shield hops leak request signatures and cacheable
      // response bodies to on-path attackers (response poisoning of the
      // edge cache). They are only acceptable for loopback/private test
      // topology under NODE_ENV=test — never in production.
      const hostForCheck = hostname.toLowerCase();
      const family = isIP(hostForCheck);
      const loopbackOrPrivateTestHost =
        hostForCheck === "localhost" ||
        hostForCheck.endsWith(".localhost") ||
        (family !== 0 &&
          (hostForCheck.startsWith("127.") ||
            hostForCheck.startsWith("10.") ||
            hostForCheck.startsWith("192.168.") ||
            /^172\.(1[6-9]|2[0-9]|3[01])\./u.test(hostForCheck) ||
            hostForCheck === "::1" ||
            hostForCheck.startsWith("fd") ||
            hostForCheck.startsWith("fc")));
      if (!(process.env.NODE_ENV === "test" && loopbackOrPrivateTestHost)) {
        throw new Error(
          "Origin shield endpoints require HTTPS outside explicit loopback test mode",
        );
      }
    }
    let normalizedHostname: string;
    try {
      normalizedHostname = normalizeOriginHostname(hostname);
    } catch (error) {
      if (error instanceof ProxyConfigurationError) {
        throw new Error("ORIGIN_SHIELD_ENDPOINTS contains an invalid hostname");
      }
      throw error;
    }
    const regionKey = regionId.toLowerCase();
    if (regionIds.has(regionKey)) {
      throw new Error("ORIGIN_SHIELD_ENDPOINTS regionIds must be unique");
    }
    regionIds.add(regionKey);
    endpoints.push({
      regionId,
      nodeId,
      hostname: normalizedHostname,
      port: port as number,
      protocol,
      ...(tlsVerification !== undefined ? { tlsVerification } : {}),
    });
  }
  const senderNodeId = process.env.EDGE_NODE_ID?.trim();
  const rawCredential = process.env.EDGE_NODE_CREDENTIAL?.trim();
  // The env credential is the bare `edge_<nodeId>.<token>` value (the same
  // form the cache-node agent wraps in a Bearer header); the parser expects
  // a full Authorization header.
  const credential = rawCredential
    ? parseEdgeCredentialHeader(`Bearer ${rawCredential}`)
    : null;
  if (!senderNodeId || !credential || credential.nodeId !== senderNodeId) {
    throw new Error(
      "Origin shield endpoints require EDGE_NODE_ID and a matching EDGE_NODE_CREDENTIAL",
    );
  }
  return {
    originShieldEndpoints: endpoints,
    originShieldSenderNodeId: senderNodeId,
    originShieldSenderTokenHash: hashEdgeNodeToken(credential.token),
  };
}

async function runProxyProcess(): Promise<void> {
  let runtime: Awaited<ReturnType<typeof startProxyRuntime>>;
  let analytics: ProxyAnalyticsWriter | undefined;
  let prisma: ReturnType<typeof createPrismaClient> | undefined;
  let cacheNodeAgent: ReturnType<typeof startCacheNodeAgent> | undefined;
  let cacheStorage: ProxyCacheStorageBackend | undefined;
  try {
    const appConfig = readConfig(process.env);
    const configuration = await loadProxyConfiguration();
    const databaseUrl = process.env.DATABASE_URL?.trim();
    if (!databaseUrl) {
      throw new Error("DATABASE_URL is required for proxy analytics persistence");
    }
    prisma = createPrismaClient(databaseUrl, {
      max: appConfig.databasePoolMax,
      idleTimeoutMillis: appConfig.databasePoolIdleTimeoutMs,
      connectionTimeoutMillis: appConfig.databasePoolConnectionTimeoutMs,
      applicationName: appConfig.instanceId,
    });
    analytics = new ProxyAnalyticsWriter(
      new PrismaProxyAnalyticsStorage(prisma),
      {
        info: (message, fields) => log("info", message, fields),
        error: (message, fields) => log("error", message, fields),
      },
    );
    const cacheBackend = process.env.PROXY_CACHE_BACKEND?.trim() ?? "filesystem";
    if (cacheBackend !== "filesystem" && cacheBackend !== "shared") {
      throw new Error("Proxy cache backend must be filesystem or shared");
    }
    if (cacheBackend === "shared") {
      const sharedOptions = distributedProxyCacheOptionsFromEnvironment(
        process.env,
        prisma,
        process.env.EDGE_REGION_ID?.trim(),
      );
      if (!sharedOptions) throw new Error("Shared cache configuration is unavailable");
      cacheStorage = new DistributedProxyCacheStorage(sharedOptions);
    } else {
      const cacheOptions = proxyCacheStorageOptionsFromEnvironment(process.env);
      cacheStorage = cacheOptions
        ? new ProxyCacheStorage(cacheOptions)
        : undefined;
    }
    const nodeEnvironment = {
      apiBaseUrl: process.env.EDGE_CONTROL_PLANE_URL?.trim(),
      organizationId: process.env.EDGE_ORGANIZATION_ID?.trim(),
      nodeId: process.env.EDGE_NODE_ID?.trim(),
      credential: process.env.EDGE_NODE_CREDENTIAL?.trim(),
    };
    const configuredNodeValues = Object.values(nodeEnvironment).filter(Boolean).length;
    if (configuredNodeValues !== 0 && configuredNodeValues !== 4) {
      throw new Error("Edge cache-node identity settings must be configured together");
    }
    if (configuredNodeValues === 4 && !cacheStorage) {
      throw new Error("Edge cache-node runtime requires configured cache storage");
    }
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
      ...originShieldRuntimeOptionsFromEnvironment(),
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
      apiSecuritySecret: appConfig.jwtSecret,
      apiSecurityEvents: createPrismaApiSecurityEventSink(prisma),
      apiDiscovery: createPrismaApiDiscoverySink(prisma),
      ...(tlsListen ? { tlsListen } : {}),
      tlsCertificateLoader: createDatabaseTlsCertificateLoader(
        prisma,
        appConfig.tlsEncryptionKeyProvider,
      ),
    });
  } catch (error) {
    await Promise.resolve(cacheStorage?.close?.()).catch((closeError: unknown) => {
      log("error", "Proxy cache storage shutdown after startup failure failed", {
        errorType: closeError instanceof Error ? closeError.name : "UnknownError",
      });
    });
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
      .then(() => cacheNodeAgent?.stop().catch((error: unknown) => {
        log("error", "Cache-node agent shutdown failed", {
          errorType: error instanceof Error ? error.name : "UnknownError",
        });
      }))
      .then(() => runtime.close())
      .then(() => Promise.resolve(cacheStorage?.close?.()))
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
  if (
    process.env.EDGE_CONTROL_PLANE_URL?.trim() &&
    process.env.EDGE_ORGANIZATION_ID?.trim() &&
    process.env.EDGE_NODE_ID?.trim() &&
    process.env.EDGE_NODE_CREDENTIAL?.trim()
  ) {
    if (!cacheStorage) {
      shutdown();
      log("error", "Edge cache-node runtime cannot start without cache storage", {});
      return;
    }
    cacheNodeAgent = startCacheNodeAgent({
      apiBaseUrl: process.env.EDGE_CONTROL_PLANE_URL.trim(),
      organizationId: process.env.EDGE_ORGANIZATION_ID.trim(),
      nodeId: process.env.EDGE_NODE_ID.trim(),
      credential: process.env.EDGE_NODE_CREDENTIAL.trim(),
      purgeCache: runtime.purgeCache,
    });
    void cacheNodeAgent.completion.catch((error: unknown) => {
      log("error", "Cache-node agent stopped after a control-plane failure", {
        errorType: error instanceof Error ? error.name : "UnknownError",
      });
      process.exitCode = 1;
      shutdown();
    });
  }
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
