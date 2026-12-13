import type { FastifyInstance } from "fastify";
import { Prisma } from "./generated/prisma/client.js";
import { recordAudit } from "./common.js";
import { log } from "./logger.js";
import {
  canonicalJson,
  configurationHash,
} from "./canonical-json.js";
import {
  getProxyRouteOrigins,
  parseProxyConfiguration,
  parseProxyRuntimeConfiguration,
  type ProxyConfiguration,
  type ProxyTlsCertificateMetadata,
} from "./proxy-config.js";
import { dispatchTlsLifecycleNotification } from "./tls-notifications.js";
import {
  parseProxyCachePurgeAcknowledgementBatch,
  createProxyRuntimeManifest,
  parseProxyRuntimeAcknowledgement,
  proxyRuntimeManifestHash,
  readProxySyncFile,
  writeProxySyncFile,
  type ProxyRuntimeAcknowledgement,
  type ProxyRuntimeApplicationSnapshot,
  type ProxyCachePurgeCommand,
} from "./proxy-sync-protocol.js";
import type { RuntimeOriginHealth } from "./proxy-routing.js";

const advisoryLockKey = 823_023_41;
const maximumRetryDelayMs = 60_000;
const runtimeHeartbeatTimeoutMs = 10_000;
const cachePurgeAcknowledgementTimeoutMs = 120_000;

export function calculateProxySynchronizationRetryDelay(
  attemptNumber: number,
  baseMs = 1_000,
  maximumMs = maximumRetryDelayMs,
): number {
  if (!Number.isSafeInteger(attemptNumber) || attemptNumber < 1) return baseMs;
  return Math.min(maximumMs, baseMs * (2 ** Math.min(attemptNumber - 1, 6)));
}

function defaultRuntimeConfiguration(): ProxyConfiguration {
  return parseProxyRuntimeConfiguration({
    mode: "production",
    listen: { host: "127.0.0.1", port: 3080 },
    allowNonLoopbackBind: false,
    allowedLocalOriginAddresses: [],
    maxRequestBodyBytes: 1 * 1024 * 1024,
    maxHeaderSizeBytes: 16 * 1024,
    maxConcurrentRequests: 100,
    gracefulShutdownTimeoutMs: 5_000,
    routes: [],
  });
}

function snapshotGlobalConfiguration(
  configuration: ProxyConfiguration,
): string {
  return canonicalJson({ ...configuration, routes: [], tlsCertificates: [] });
}

async function loadActiveTlsCertificates(
  transaction: Prisma.TransactionClient,
  applications: readonly ProxyRuntimeApplicationSnapshot[],
): Promise<readonly ProxyTlsCertificateMetadata[]> {
  if (applications.length === 0) return [];
  const now = new Date();
  const routeLookup = new Map<string, { readonly organizationId: string; readonly applicationId: string }>();
  const organizationIds = new Set<string>();
  for (const application of applications) {
    organizationIds.add(application.organizationId);
    const eligible = new Set(application.routingState?.eligibleHostnames ?? []);
    for (const route of application.configuration.routes) {
      if (eligible.has(route.hostname)) {
        routeLookup.set(route.hostname, {
          organizationId: application.organizationId,
          applicationId: application.applicationId,
        });
      }
    }
  }
  if (routeLookup.size === 0) return [];

  const certificates = await transaction.tlsCertificate.findMany({
    where: {
      organizationId: { in: [...organizationIds] },
      deletedAt: null,
      revokedAt: null,
      status: { in: ["ISSUED", "ACTIVE", "REPLACEMENT_PENDING"] },
      activationStatus: { not: "FAILED" },
      notAfter: { gt: now },
      notBefore: { lte: now },
      fingerprintSha256: { not: null },
      certificatePemCiphertext: { not: null },
      privateKeyCiphertext: { not: null },
    },
    include: {
      hostnames: { select: { hostname: true, verificationStatus: true } },
    },
    orderBy: [{ createdAt: "desc" }],
  });

  const claimedHostnames = new Set<string>();
  const selected: ProxyTlsCertificateMetadata[] = [];
  for (const certificate of certificates) {
    if (
      !certificate.fingerprintSha256 ||
      !certificate.notBefore ||
      !certificate.notAfter ||
      certificate.hostnames.length === 0
    ) {
      continue;
    }
    const hostnames = certificate.hostnames.map((entry) => entry.hostname.toLowerCase());
    const allHostnamesEligible = certificate.hostnames.every((entry) => {
      if (entry.verificationStatus !== "VERIFIED") return false;
      const routeOwner = routeLookup.get(entry.hostname.toLowerCase());
      if (!routeOwner || routeOwner.organizationId !== certificate.organizationId) {
        return false;
      }
      if (certificate.proxyApplicationId && routeOwner.applicationId !== certificate.proxyApplicationId) {
        return false;
      }
      return true;
    });
    if (!allHostnamesEligible) continue;
    if (hostnames.some((hostname) => claimedHostnames.has(hostname))) {
      continue;
    }
    for (const hostname of hostnames) claimedHostnames.add(hostname);
    selected.push({
      certificateId: certificate.id,
      organizationId: certificate.organizationId,
      primaryHostname: certificate.primaryHostname.toLowerCase(),
      hostnames,
      fingerprintSha256: certificate.fingerprintSha256,
      notBefore: certificate.notBefore.toISOString(),
      notAfter: certificate.notAfter.toISOString(),
      keyVersion: certificate.keyVersion,
    });
  }
  return selected.sort((left, right) =>
    left.certificateId.localeCompare(right.certificateId),
  );
}

async function loadActiveSnapshots(
  transaction: Prisma.TransactionClient,
): Promise<readonly ProxyRuntimeApplicationSnapshot[]> {
  const activeApplications = await transaction.proxyApplication.findMany({
    where: {
      status: "ACTIVE",
      archivedAt: null,
      activeConfigurationVersionId: { not: null },
    },
    include: { activeConfigurationVersion: true },
    orderBy: { id: "asc" },
  });
  const activeApplicationIds = activeApplications.map((application) => application.id);
  const [hostnameRows, originRows] = await Promise.all([
    transaction.proxyHostname.findMany({
      where: { proxyApplicationId: { in: activeApplicationIds } },
      select: {
        organizationId: true,
        proxyApplicationId: true,
        hostname: true,
        status: true,
        verificationStatus: true,
        enabled: true,
        removedAt: true,
      },
    }),
    transaction.proxyOrigin.findMany({
      where: { proxyApplicationId: { in: activeApplicationIds } },
      select: {
        organizationId: true,
        proxyApplicationId: true,
        id: true,
        enabled: true,
        removedAt: true,
        monitoringEnabled: true,
        healthStatus: true,
        lastCheckAt: true,
      },
    }),
  ]);
  const applicationKey = (organizationId: string, applicationId: string): string =>
    `${organizationId}\0${applicationId}`;
  const hostnamesByApplication = new Map<string, typeof hostnameRows>();
  for (const hostname of hostnameRows) {
    const key = applicationKey(hostname.organizationId, hostname.proxyApplicationId);
    const group = hostnamesByApplication.get(key) ?? [];
    group.push(hostname);
    hostnamesByApplication.set(key, group);
  }
  const originsByApplication = new Map<string, typeof originRows>();
  for (const origin of originRows) {
    const key = applicationKey(origin.organizationId, origin.proxyApplicationId);
    const group = originsByApplication.get(key) ?? [];
    group.push(origin);
    originsByApplication.set(key, group);
  }
  const snapshots: ProxyRuntimeApplicationSnapshot[] = [];
  for (const application of activeApplications) {
    const version = application.activeConfigurationVersion;
    if (
      !version ||
      version.organizationId !== application.organizationId ||
      version.proxyApplicationId !== application.id
    ) {
      throw new Error("active_configuration_reference_invalid");
    }
    const rawSnapshot = version.snapshotJson as unknown;
    if (configurationHash(rawSnapshot) !== version.snapshotHash) {
      throw new Error("snapshot_hash_mismatch");
    }
    const configuration = parseProxyConfiguration(rawSnapshot);
    const key = applicationKey(application.organizationId, application.id);
    const hostnames = hostnamesByApplication.get(key) ?? [];
    const databaseOrigins = originsByApplication.get(key) ?? [];
    const hostnameByName = new Map(
      hostnames.map((hostname) => [hostname.hostname, hostname]),
    );
    const originById = new Map(
      databaseOrigins.map((origin) => [origin.id, origin]),
    );
    const configuredOrigins = new Map(
      configuration.routes.flatMap((route) =>
        getProxyRouteOrigins(route).map((origin) => [
          origin.originId ?? "",
          origin,
        ] as const),
      ),
    );
    const origins: RuntimeOriginHealth[] = [...configuredOrigins.keys()]
      .filter((originId) => originId.length > 0)
      .map((originId) => {
        const origin = originById.get(originId);
        return {
          originKey: originId,
          enabled: origin?.enabled === true,
          removed: origin === undefined || origin.removedAt !== null,
          monitoringEnabled: origin?.monitoringEnabled === true,
          healthStatus: origin?.healthStatus ?? "UNKNOWN",
          lastCheckAt: origin?.lastCheckAt?.toISOString() ?? null,
        };
      })
      .sort((left, right) => left.originKey.localeCompare(right.originKey));
    const eligibleHostnames = configuration.routes
      .filter((route) => {
        const hostname = hostnameByName.get(route.hostname);
        return hostname !== undefined &&
          hostname.status === "ENABLED" &&
          hostname.verificationStatus === "VERIFIED" &&
          hostname.enabled &&
          hostname.removedAt === null;
      })
      .map((route) => route.hostname)
      .sort((left, right) => left.localeCompare(right));
    snapshots.push({
      applicationId: application.id,
      organizationId: application.organizationId,
      versionId: version.id,
      version: version.version,
      hash: version.snapshotHash,
      configuration,
      routingState: { eligibleHostnames, origins },
    });
  }
  return snapshots;
}

function aggregateConfiguration(
  applications: readonly ProxyRuntimeApplicationSnapshot[],
  tlsCertificates: readonly ProxyTlsCertificateMetadata[] = [],
): ProxyConfiguration {
  const base = applications[0]?.configuration ?? defaultRuntimeConfiguration();
  const baseGlobal = snapshotGlobalConfiguration(base);
  for (const application of applications.slice(1)) {
    if (snapshotGlobalConfiguration(application.configuration) !== baseGlobal) {
      throw new Error("runtime_configuration_policy_mismatch");
    }
  }
  const routes = applications
    .flatMap((application) => application.configuration.routes)
    .sort((left, right) => left.hostname.localeCompare(right.hostname));
  return parseProxyRuntimeConfiguration({
    ...base,
    routes,
    tlsCertificates,
  });
}

function runtimeHasDesiredManifest(
  acknowledgement: ProxyRuntimeAcknowledgement | null,
  generation: number,
  hash: string,
): boolean {
  return acknowledgement !== null &&
    acknowledgement.errorCode === null &&
    acknowledgement.activeGeneration === generation &&
    acknowledgement.activeHash === hash;
}

function appHasDesiredRuntime(
  acknowledgement: ProxyRuntimeAcknowledgement | null,
  application: {
    readonly applicationId: string;
    readonly versionId: string | null;
    readonly version: number | null;
    readonly hash: string | null;
  },
): boolean {
  const runtimeApplication = acknowledgement?.applications.find(
    (item) => item.applicationId === application.applicationId,
  );
  if (application.versionId === null) return runtimeApplication === undefined;
  return runtimeApplication !== undefined &&
    runtimeApplication.versionId === application.versionId &&
    runtimeApplication.version === application.version &&
    runtimeApplication.hash === application.hash;
}

async function ensureSynchronizationRows(
  transaction: Prisma.TransactionClient,
  applications: readonly ProxyRuntimeApplicationSnapshot[],
): Promise<void> {
  const activeIds = new Set(applications.map((application) => application.applicationId));
  for (const application of applications) {
    const current = await transaction.proxySynchronization.findUnique({
      where: { proxyApplicationId: application.applicationId },
    });
    const changed = current?.desiredVersionId !== application.versionId ||
      current.desiredVersion !== application.version ||
      current.desiredHash !== application.hash;
    await transaction.proxySynchronization.upsert({
      where: { proxyApplicationId: application.applicationId },
      create: {
        organizationId: application.organizationId,
        proxyApplicationId: application.applicationId,
        desiredVersionId: application.versionId,
        desiredVersion: application.version,
        desiredHash: application.hash,
        status: "PENDING",
      },
      update: {
        organizationId: application.organizationId,
        desiredVersionId: application.versionId,
        desiredVersion: application.version,
        desiredHash: application.hash,
        ...(changed
          ? {
            status: "PENDING" as const,
            attemptCount: 0,
            nextRetryAt: null,
            errorCode: null,
          }
          : {}),
      },
    });
  }

  const inactiveRows = activeIds.size === 0
    ? await transaction.proxySynchronization.findMany()
    : await transaction.proxySynchronization.findMany({
      where: { proxyApplicationId: { notIn: [...activeIds] } },
    });
  for (const row of inactiveRows) {
    if (row.desiredVersionId === null && row.desiredVersion === null &&
      row.desiredHash === null) {
      continue;
    }
    await transaction.proxySynchronization.update({
      where: { id: row.id },
      data: {
        desiredVersionId: null,
        desiredVersion: null,
        desiredHash: null,
        status: "PENDING",
        attemptCount: 0,
        nextRetryAt: null,
        errorCode: null,
      },
    });
  }
}

async function updatePerApplicationState(
  transaction: Prisma.TransactionClient,
  acknowledgement: ProxyRuntimeAcknowledgement | null,
  desiredGeneration: number,
  desiredHash: string,
  globalStatus: "SYNCHRONIZED" | "PENDING" | "SYNCHRONIZING" | "FAILED" | "RETRY_SCHEDULED" | "RUNTIME_UNAVAILABLE",
  errorCode: string | null,
  attemptedAt: Date | null,
  nextRetryAt: Date | null,
  attemptNumber: number | null,
): Promise<void> {
  const rows = await transaction.proxySynchronization.findMany();
  for (const row of rows) {
    const desired = {
      applicationId: row.proxyApplicationId,
      versionId: row.desiredVersionId,
      version: row.desiredVersion,
      hash: row.desiredHash,
    };
    const runtimeApplication = acknowledgement?.applications.find(
      (item) => item.applicationId === row.proxyApplicationId,
    );
    const matches = appHasDesiredRuntime(acknowledgement, desired);
    const isSynchronized = globalStatus === "SYNCHRONIZED" && matches;
    const applicationStatus = isSynchronized
      ? "SYNCHRONIZED"
      : globalStatus === "SYNCHRONIZED"
        ? "PENDING"
        : globalStatus;
    const runtimeVersion = runtimeApplication?.version ??
      (acknowledgement === null ? row.runtimeVersion : null);
    const runtimeHash = runtimeApplication?.hash ??
      (acknowledgement === null ? row.runtimeHash : null);
    const runtimeGeneration = acknowledgement?.activeGeneration ??
      row.runtimeGeneration;
    const rowChanged = row.status !== applicationStatus ||
      row.runtimeVersion !== runtimeVersion ||
      row.runtimeHash !== runtimeHash ||
      row.runtimeGeneration !== runtimeGeneration ||
      row.errorCode !== errorCode;
    await transaction.proxySynchronization.update({
      where: { id: row.id },
      data: {
        runtimeVersion,
        runtimeHash,
        runtimeGeneration,
        status: applicationStatus,
        ...(attemptedAt
          ? {
            lastAttemptAt: attemptedAt,
            attemptCount: attemptNumber ?? { increment: 1 },
          }
          : {}),
        ...(isSynchronized &&
            (row.status !== "SYNCHRONIZED" ||
              row.runtimeVersion !== runtimeVersion ||
              row.runtimeHash !== runtimeHash ||
              row.runtimeGeneration !== runtimeGeneration ||
              row.lastSuccessAt === null)
          ? { lastSuccessAt: new Date() }
          : {}),
        nextRetryAt,
        errorCode,
      },
    });
    if (rowChanged) {
      await recordAudit(transaction, {
        organizationId: row.organizationId,
        action: applicationStatus === "SYNCHRONIZED"
          ? "proxy_configuration.synchronized"
          : applicationStatus === "FAILED"
            ? "proxy_configuration.synchronization_failed"
            : "proxy_configuration.synchronization_status_changed",
        resourceType: "proxy_application",
        resourceId: row.proxyApplicationId,
        requestId: `proxy-sync:${desiredGeneration}`,
        metadata: {
          desiredVersion: row.desiredVersion,
          desiredHash: row.desiredHash,
          runtimeVersion,
          runtimeHash,
          runtimeGeneration,
          status: applicationStatus,
          errorCode,
        },
      });
    }
  }
  const currentState = await transaction.proxyRuntimeSyncState.findUnique({
    where: { id: 1 },
  });
  const runtimeGeneration = acknowledgement?.activeGeneration ??
    currentState?.runtimeGeneration ?? 0;
  const runtimeManifestHash = acknowledgement?.activeHash ??
    currentState?.runtimeManifestHash ?? null;
  const stateChanged = currentState === null ||
    currentState.status !== globalStatus ||
    currentState.desiredGeneration !== desiredGeneration ||
    currentState.desiredManifestHash !== desiredHash ||
    currentState.runtimeGeneration !== runtimeGeneration ||
    currentState.runtimeManifestHash !== runtimeManifestHash ||
    currentState.errorCode !== errorCode;
  await transaction.proxyRuntimeSyncState.update({
    where: { id: 1 },
    data: {
      desiredGeneration,
      desiredManifestHash: desiredHash,
      runtimeGeneration,
      runtimeManifestHash,
      status: globalStatus,
      ...(attemptedAt
        ? {
          lastAttemptAt: attemptedAt,
          attemptCount: attemptNumber ?? { increment: 1 },
        }
        : {}),
      ...(globalStatus === "SYNCHRONIZED"
        ? {
          ...(currentState?.status !== "SYNCHRONIZED" ||
            currentState.runtimeManifestHash !== runtimeManifestHash
            ? { lastSuccessAt: new Date() }
            : {}),
          attemptCount: 0,
        }
        : {}),
      nextRetryAt,
      errorCode,
    },
  });
  if (stateChanged) {
    await recordAudit(transaction, {
      action: globalStatus === "SYNCHRONIZED"
        ? "proxy_runtime.synchronized"
        : globalStatus === "FAILED"
          ? "proxy_runtime.synchronization_failed"
          : "proxy_runtime.synchronization_status_changed",
      resourceType: "proxy_runtime",
      resourceId: "local",
      requestId: `proxy-runtime-sync:${desiredGeneration}`,
      metadata: {
        desiredGeneration,
        desiredManifestHash: desiredHash,
        runtimeGeneration,
        runtimeManifestHash,
        status: globalStatus,
        errorCode,
      },
    });
  }
}

interface ActivationFailureNotification {
  readonly organizationId: string;
  readonly certificateId: string;
  readonly primaryHostname: string;
  readonly status: string;
  readonly failureCode: string;
  readonly fingerprintSha256: string | null;
  readonly notAfter: Date | null;
}

async function updateTlsCertificateStates(
  transaction: Prisma.TransactionClient,
  desiredCertificates: readonly ProxyTlsCertificateMetadata[],
  acknowledgement: ProxyRuntimeAcknowledgement | null,
  generation: number,
  manifestHash: string,
  globalStatus: "SYNCHRONIZED" | "PENDING" | "SYNCHRONIZING" | "FAILED" | "RETRY_SCHEDULED" | "RUNTIME_UNAVAILABLE",
  errorCode: string | null,
): Promise<readonly ActivationFailureNotification[]> {
  const now = new Date();
  await transaction.tlsCertificate.updateMany({
    where: {
      deletedAt: null,
      revokedAt: null,
      status: { in: ["ISSUED", "ACTIVE"] },
      notAfter: { lte: now },
    },
    data: {
      status: "EXPIRED",
      activationStatus: "FAILED",
      failureCode: "certificate_expired",
      failureMessageRedacted: "Certificate validity period has expired",
    },
  });

  const notifications: ActivationFailureNotification[] = [];
  const runtimeActiveById = new Map(
    (acknowledgement?.tlsCertificates ?? []).map((entry) => [
      entry.certificateId,
      entry,
    ] as const),
  );
  const desiredById = new Map(
    desiredCertificates.map((entry) => [entry.certificateId, entry] as const),
  );

  if (globalStatus === "SYNCHRONIZED" && acknowledgement) {
    for (const desired of desiredCertificates) {
      const ackEntry = runtimeActiveById.get(desired.certificateId);
      if (
        !ackEntry ||
        ackEntry.organizationId !== desired.organizationId ||
        ackEntry.fingerprintSha256 !== desired.fingerprintSha256 ||
        ackEntry.status !== "ACTIVE"
      ) {
        continue;
      }
      const existing = await transaction.tlsCertificate.findUnique({
        where: { id: desired.certificateId },
        select: {
          id: true,
          organizationId: true,
          status: true,
          activationStatus: true,
          activeRuntimeHash: true,
        },
      });
      if (!existing || existing.organizationId !== desired.organizationId) continue;
      const alreadyActiveAtHash =
        existing.status === "ACTIVE" &&
        existing.activationStatus === "ACTIVE" &&
        existing.activeRuntimeHash === manifestHash;
      await transaction.tlsCertificate.update({
        where: { id: desired.certificateId },
        data: {
          status: "ACTIVE",
          activationStatus: "ACTIVE",
          activeConfigurationVersion: generation,
          activeRuntimeHash: manifestHash,
          failureCode: null,
          failureMessageRedacted: null,
        },
      });
      if (!alreadyActiveAtHash) {
        await transaction.tlsCertificateHistory.create({
          data: {
            organizationId: desired.organizationId,
            certificateId: desired.certificateId,
            action: "runtime_activated",
            status: "ACTIVE",
            requestId: `proxy-sync:${generation}`,
            fingerprintSha256: desired.fingerprintSha256,
            metadata: {
              generation,
              runtimeHash: manifestHash,
            },
          },
        });
      }
    }

    const activeIds = new Set(
      desiredCertificates
        .filter((desired) => {
          const ackEntry = runtimeActiveById.get(desired.certificateId);
          return (
            ackEntry !== undefined &&
            ackEntry.organizationId === desired.organizationId &&
            ackEntry.fingerprintSha256 === desired.fingerprintSha256
          );
        })
        .map((desired) => desired.certificateId),
    );
    const previouslyActive = await transaction.tlsCertificate.findMany({
      where: {
        deletedAt: null,
        activationStatus: { in: ["ACTIVE", "SYNCHRONIZING"] },
        ...(activeIds.size > 0 ? { id: { notIn: [...activeIds] } } : {}),
      },
      select: {
        id: true,
        organizationId: true,
        status: true,
        fingerprintSha256: true,
      },
    });
    for (const previous of previouslyActive) {
      await transaction.tlsCertificate.update({
        where: { id: previous.id },
        data: {
          activationStatus: "ROLLED_BACK",
          ...(previous.status === "ACTIVE" ? { status: "ISSUED" } : {}),
        },
      });
      await transaction.tlsCertificateHistory.create({
        data: {
          organizationId: previous.organizationId,
          certificateId: previous.id,
          action: "runtime_superseded",
          status: "ROLLED_BACK",
          requestId: `proxy-sync:${generation}`,
          fingerprintSha256: previous.fingerprintSha256,
          metadata: { generation },
        },
      });
    }
    return notifications;
  }

  for (const desired of desiredCertificates) {
    const existing = await transaction.tlsCertificate.findUnique({
      where: { id: desired.certificateId },
      select: {
        id: true,
        organizationId: true,
        primaryHostname: true,
        status: true,
        activationStatus: true,
        fingerprintSha256: true,
        notAfter: true,
      },
    });
    if (!existing || existing.organizationId !== desired.organizationId) continue;
    const ackEntry = runtimeActiveById.get(desired.certificateId);
    const stillActiveInRuntime =
      ackEntry !== undefined &&
      ackEntry.organizationId === desired.organizationId &&
      ackEntry.fingerprintSha256 === desired.fingerprintSha256;
    if (stillActiveInRuntime) continue;

    if (globalStatus === "FAILED") {
      const nextError = errorCode ?? "runtime_activation_failed";
      const newlyFailed = existing.activationStatus !== "FAILED";
      await transaction.tlsCertificate.update({
        where: { id: existing.id },
        data: {
          activationStatus: "FAILED",
          failureCode: nextError,
          failureMessageRedacted:
            "Proxy runtime did not activate the certificate; currently active certificates remain unchanged",
        },
      });
      if (newlyFailed) {
        await transaction.tlsCertificateHistory.create({
          data: {
            organizationId: existing.organizationId,
            certificateId: existing.id,
            action: "runtime_activation_failed",
            status: "FAILED",
            requestId: `proxy-sync:${generation}`,
            fingerprintSha256: existing.fingerprintSha256,
            errorCode: nextError,
            metadata: { generation },
          },
        });
        notifications.push({
          organizationId: existing.organizationId,
          certificateId: existing.id,
          primaryHostname: existing.primaryHostname,
          status: existing.status,
          failureCode: nextError,
          fingerprintSha256: existing.fingerprintSha256,
          notAfter: existing.notAfter,
        });
      }
    } else if (
      globalStatus === "SYNCHRONIZING" &&
      existing.activationStatus !== "SYNCHRONIZING"
    ) {
      await transaction.tlsCertificate.update({
        where: { id: existing.id },
        data: {
          activationStatus: "SYNCHRONIZING",
        },
      });
    }
  }

  // Ensure stale or missing runtime acknowledgement never leaves untracked certs falsely ACTIVE
  if (acknowledgement === null) {
    // Do not change status to ACTIVE; preserve existing database state until fresh runtime heartbeat returns.
    void desiredById;
  }
  return notifications;
}

async function runSweep(
  server: FastifyInstance,
  directory: string,
  maxRetries: number,
): Promise<void> {
  let acknowledgement: ProxyRuntimeAcknowledgement | null = null;
  try {
    const rawAcknowledgement = await readProxySyncFile(
      directory,
      "acknowledgement.json",
    );
    if (rawAcknowledgement !== null) {
      const parsed = parseProxyRuntimeAcknowledgement(rawAcknowledgement);
      const heartbeatAgeMs = Date.now() - Date.parse(parsed.updatedAt);
      if (heartbeatAgeMs >= 0 && heartbeatAgeMs <= runtimeHeartbeatTimeoutMs) {
        acknowledgement = parsed;
      }
    }
  } catch (error) {
    log("error", "Proxy synchronization acknowledgement could not be read", {
      errorType: error instanceof Error ? error.name : "UnknownError",
    });
  }

  let purgeAcknowledgements:
    | ReturnType<typeof parseProxyCachePurgeAcknowledgementBatch>
    | null = null;
  try {
    const raw = await readProxySyncFile(
      directory,
      "cache-purge-acknowledgements.json",
    );
    if (raw !== null) {
      purgeAcknowledgements =
        parseProxyCachePurgeAcknowledgementBatch(raw);
    }
  } catch (error) {
    log("error", "Proxy cache purge acknowledgement could not be read", {
      errorType: error instanceof Error ? error.name : "UnknownError",
    });
  }

  const pendingNotifications: ActivationFailureNotification[] = [];
  let generationForNotification = 0;

  await server.prisma.$transaction(async (transaction) => {
    const locks = await transaction.$queryRaw<readonly { locked: boolean }[]>`
      SELECT pg_try_advisory_xact_lock(${advisoryLockKey}) AS locked
    `;
    if (locks[0]?.locked !== true) return;

    for (const result of purgeAcknowledgements?.results ?? []) {
      const request = await transaction.proxyCachePurgeRequest.findFirst({
        where: { id: result.id, status: "PENDING" },
      });
      if (!request) continue;
      const status = result.errorCode === null ? "SUCCEEDED" : "FAILED";
      await transaction.proxyCachePurgeRequest.update({
        where: { id: request.id },
        data: {
          status,
          entriesRemoved: result.entriesRemoved,
          bytesRemoved: BigInt(result.bytesRemoved),
          errorCode: result.errorCode,
          completedAt: new Date(),
        },
      });
      await recordAudit(transaction, {
        organizationId: request.organizationId,
        action: status === "SUCCEEDED"
          ? "proxy_cache.purge_succeeded"
          : "proxy_cache.purge_failed",
        resourceType: "proxy_application",
        resourceId: request.proxyApplicationId,
        requestId: `proxy-cache-purge:${request.id}`,
        metadata: {
          purgeId: request.id,
          scope: request.scope,
          entriesRemoved: result.entriesRemoved,
          bytesRemoved: result.bytesRemoved,
          errorCode: result.errorCode,
        },
      });
    }

    const purgeCutoff = new Date(Date.now() - cachePurgeAcknowledgementTimeoutMs);
    const expiredPurges = await transaction.proxyCachePurgeRequest.findMany({
      where: { status: "PENDING", createdAt: { lte: purgeCutoff } },
      select: { id: true, organizationId: true, proxyApplicationId: true, scope: true },
    });
    for (const request of expiredPurges) {
      await transaction.proxyCachePurgeRequest.update({
        where: { id: request.id },
        data: {
          status: "FAILED",
          errorCode: "runtime_ack_timeout",
          completedAt: new Date(),
        },
      });
      await recordAudit(transaction, {
        organizationId: request.organizationId,
        action: "proxy_cache.purge_failed",
        resourceType: "proxy_application",
        resourceId: request.proxyApplicationId,
        requestId: `proxy-cache-purge:${request.id}`,
        metadata: {
          purgeId: request.id,
          scope: request.scope,
          errorCode: "runtime_ack_timeout",
        },
      });
    }

    const pendingPurges = await transaction.proxyCachePurgeRequest.findMany({
      where: { status: "PENDING", createdAt: { gt: purgeCutoff } },
      orderBy: [{ createdAt: "asc" }, { id: "asc" }],
      take: 100,
      select: {
        id: true,
        organizationId: true,
        proxyApplicationId: true,
        scope: true,
        hostname: true,
        requestTarget: true,
      },
    });
    const purgeCommands: ProxyCachePurgeCommand[] = pendingPurges.map((request) => {
      if (
        request.scope === "URL" &&
        request.hostname !== null &&
        request.requestTarget !== null
      ) {
        return {
          id: request.id,
          organizationId: request.organizationId,
          applicationId: request.proxyApplicationId,
          scope: "URL",
          hostname: request.hostname,
          requestTarget: request.requestTarget,
        };
      }
      if (
        request.scope === "PREFIX" &&
        request.hostname !== null &&
        request.requestTarget !== null
      ) {
        return {
          id: request.id,
          organizationId: request.organizationId,
          applicationId: request.proxyApplicationId,
          scope: "PREFIX",
          hostname: request.hostname,
          pathPrefix: request.requestTarget,
        };
      }
      if (
        request.scope === "HOSTNAME" &&
        request.hostname !== null &&
        request.requestTarget === null
      ) {
        return {
          id: request.id,
          organizationId: request.organizationId,
          applicationId: request.proxyApplicationId,
          scope: "HOSTNAME",
          hostname: request.hostname,
        };
      }
      if (
        request.scope === "APPLICATION" &&
        request.hostname === null &&
        request.requestTarget === null
      ) {
        return {
          id: request.id,
          organizationId: request.organizationId,
          applicationId: request.proxyApplicationId,
          scope: "APPLICATION",
        };
      }
      throw new Error("proxy_cache_purge_request_invalid");
    });
    if (pendingPurges.length > 0) {
      await transaction.proxyCachePurgeRequest.updateMany({
        where: { id: { in: pendingPurges.map((request) => request.id) } },
        data: { attemptCount: { increment: 1 } },
      });
    }
    try {
      await writeProxySyncFile(directory, "cache-purges.json", {
        schemaVersion: 1,
        requests: purgeCommands,
      });
    } catch (error) {
      log("error", "Proxy cache purge requests could not be published", {
        errorType: error instanceof Error ? error.name : "UnknownError",
      });
    }

    const state = await transaction.proxyRuntimeSyncState.upsert({
      where: { id: 1 },
      create: { id: 1 },
      update: {},
    });
    let applications: readonly ProxyRuntimeApplicationSnapshot[];
    let tlsCertificates: readonly ProxyTlsCertificateMetadata[];
    let configuration: ProxyConfiguration;
    try {
      applications = await loadActiveSnapshots(transaction);
      tlsCertificates = await loadActiveTlsCertificates(transaction, applications);
      configuration = aggregateConfiguration(applications, tlsCertificates);
    } catch (error) {
      const errorCode = error instanceof Error &&
          /^[a-z0-9_]{1,80}$/.test(error.message)
        ? error.message
        : "runtime_configuration_invalid";
      await transaction.proxyRuntimeSyncState.update({
        where: { id: 1 },
        data: {
          status: "FAILED",
          errorCode,
          nextRetryAt: null,
        },
      });
      if (state.status !== "FAILED" || state.errorCode !== errorCode) {
        await recordAudit(transaction, {
          action: "proxy_runtime.synchronization_failed",
          resourceType: "proxy_runtime",
          resourceId: "local",
          requestId: `proxy-runtime-sync:${state.desiredGeneration}`,
          metadata: {
            desiredGeneration: state.desiredGeneration,
            desiredManifestHash: state.desiredManifestHash,
            runtimeGeneration: state.runtimeGeneration,
            runtimeManifestHash: state.runtimeManifestHash,
            status: "FAILED",
            errorCode,
          },
        });
      }
      const currentRows = await transaction.proxySynchronization.findMany();
      for (const row of currentRows) {
        if (row.status === "FAILED" && row.errorCode === errorCode) continue;
        await transaction.proxySynchronization.update({
          where: { id: row.id },
          data: { status: "FAILED", errorCode, nextRetryAt: null },
        });
        await recordAudit(transaction, {
          organizationId: row.organizationId,
          action: "proxy_configuration.synchronization_failed",
          resourceType: "proxy_application",
          resourceId: row.proxyApplicationId,
          requestId: `proxy-sync:${state.desiredGeneration}`,
          metadata: {
            desiredVersion: row.desiredVersion,
            desiredHash: row.desiredHash,
            runtimeVersion: row.runtimeVersion,
            runtimeHash: row.runtimeHash,
            runtimeGeneration: row.runtimeGeneration,
            status: "FAILED",
            errorCode,
          },
        });
      }
      log("error", "Desired proxy runtime configuration failed validation", {
        errorCode,
      });
      return;
    }

    for (const application of applications) {
      const eligibleHostnames = application.routingState?.eligibleHostnames ?? [];
      await transaction.ddosProtectionPolicy.updateMany({
        where: {
          organizationId: application.organizationId,
          proxyApplicationId: application.applicationId,
          hostname: { notIn: [...eligibleHostnames] },
          status: "ACTIVE",
        },
        data: {
          status: "FAILED",
          failureCode: "hostname_ineligible",
        },
      });
      await transaction.botManagementPolicy.updateMany({
        where: {
          organizationId: application.organizationId,
          proxyApplicationId: application.applicationId,
          status: "ACTIVE",
          OR: [
            { hostname: { notIn: [...eligibleHostnames] } },
            ...(eligibleHostnames.length === 0 ? [{ hostname: null }] : []),
          ],
        },
        data: {
          status: "FAILED",
          failureCode: "hostname_ineligible",
        },
      });
      await transaction.firewallPolicy.updateMany({
        where: {
          organizationId: application.organizationId,
          proxyApplicationId: application.applicationId,
          status: "ACTIVE",
          OR: [
            { hostname: { notIn: [...eligibleHostnames] } },
            ...(eligibleHostnames.length === 0 ? [{ hostname: "" }] : []),
          ],
        },
        data: {
          status: "FAILED",
          failureCode: "hostname_ineligible",
        },
      });
    }

    await ensureSynchronizationRows(transaction, applications);
    const manifestHash = proxyRuntimeManifestHash(applications, configuration);
    const generation = state.desiredManifestHash === manifestHash
      ? Math.max(1, state.desiredGeneration)
      : state.desiredGeneration + 1;
    const manifest = createProxyRuntimeManifest(
      generation,
      applications,
      configuration,
    );
    const changed = state.desiredManifestHash !== manifestHash;
    const acknowledged = runtimeHasDesiredManifest(
      acknowledgement,
      generation,
      manifestHash,
    );

    if (acknowledged) {
      await transaction.wafPolicy.updateMany({
        where: {
          organizationId: { in: applications.map((application) => application.organizationId) },
          proxyApplicationId: { in: applications.map((application) => application.applicationId) },
        },
        data: {
          status: "ACTIVE",
          runtimeHash: manifestHash,
          runtimeGeneration: generation,
          activatedAt: new Date(),
          failureCode: null,
        },
      });
      await transaction.$executeRaw`
        UPDATE "RateLimitPolicy"
        SET "activationStatus" = 'ACTIVE',
            "activeVersion" = "version",
            "activationError" = NULL
        WHERE "organizationId" = ANY(${applications.map((application) => application.organizationId)}::uuid[])
          AND "proxyApplicationId" = ANY(${applications.map((application) => application.applicationId)}::uuid[])
      `;
      for (const application of applications) {
        const runtimeApplication = acknowledgement?.applications.find(
          (item) =>
            item.applicationId === application.applicationId &&
            item.versionId === application.versionId &&
            item.version === application.version &&
            item.hash === application.hash,
        );
        if (!runtimeApplication) continue;
        const eligibleHostnames = application.routingState?.eligibleHostnames ?? [];
        if (eligibleHostnames.length === 0) continue;
        const policies = await transaction.ddosProtectionPolicy.findMany({
          where: {
            organizationId: application.organizationId,
            proxyApplicationId: application.applicationId,
            desiredHash: application.hash,
            hostname: { in: [...eligibleHostnames] },
          },
          select: { id: true, enabled: true },
        });
        for (const policy of policies) {
          await transaction.ddosProtectionPolicy.update({
            where: { id: policy.id },
            data: {
              status: policy.enabled ? "ACTIVE" : "DISABLED",
              runtimeHash: application.hash,
              runtimeGeneration: generation,
              activatedAt: new Date(),
              failureCode: null,
            },
          });
        }
        const botPolicies = await transaction.botManagementPolicy.findMany({
          where: {
            organizationId: application.organizationId,
            proxyApplicationId: application.applicationId,
            desiredHash: application.hash,
            OR: [
              { hostname: null },
              { hostname: { in: [...eligibleHostnames] } },
            ],
          },
          select: { id: true, enabled: true },
        });
        for (const policy of botPolicies) {
          await transaction.botManagementPolicy.update({
            where: { id: policy.id },
            data: {
              status: policy.enabled ? "ACTIVE" : "DISABLED",
              runtimeHash: application.hash,
              runtimeGeneration: generation,
              activatedAt: new Date(),
              failureCode: null,
            },
          });
        }
        const firewallPolicies = await transaction.firewallPolicy.findMany({
          where: {
            organizationId: application.organizationId,
            proxyApplicationId: application.applicationId,
            desiredHash: application.hash,
            OR: [
              { hostname: "" },
              { hostname: { in: [...eligibleHostnames] } },
            ],
          },
          select: { id: true, enabled: true },
        });
        for (const policy of firewallPolicies) {
          await transaction.firewallPolicy.update({
            where: { id: policy.id },
            data: {
              status: policy.enabled ? "ACTIVE" : "DISABLED",
              runtimeHash: application.hash,
              runtimeGeneration: generation,
              activatedAt: new Date(),
              failureCode: null,
            },
          });
        }
        const apiSecurityPolicies = await transaction.apiSecurityPolicy.findMany({
          where: {
            organizationId: application.organizationId,
            proxyApplicationId: application.applicationId,
            desiredHash: application.hash,
            hostname: { in: [...eligibleHostnames] },
          },
          select: { id: true, enabled: true },
        });
        for (const policy of apiSecurityPolicies) {
          await transaction.apiSecurityPolicy.update({
            where: { id: policy.id },
            data: {
              status: policy.enabled ? "ACTIVE" : "DISABLED",
              runtimeHash: application.hash,
              runtimeGeneration: generation,
              activatedAt: new Date(),
              failureCode: null,
            },
          });
        }
        const apiSchemas = await transaction.apiSchema.findMany({
          where: {
            organizationId: application.organizationId,
            proxyApplicationId: application.applicationId,
            desiredHash: application.hash,
            hostname: { in: [...eligibleHostnames] },
          },
          select: { id: true, enabled: true },
        });
        for (const schema of apiSchemas) {
          await transaction.apiSchema.update({
            where: { id: schema.id },
            data: {
              status: schema.enabled ? "ACTIVE" : "ROLLED_BACK",
              runtimeHash: application.hash,
              runtimeGeneration: generation,
              activatedAt: schema.enabled ? new Date() : null,
              failureCode: null,
            },
          });
        }
      }
      await updatePerApplicationState(
        transaction,
        acknowledgement,
        generation,
        manifestHash,
        "SYNCHRONIZED",
        null,
        null,
        null,
        null,
      );
      await updateTlsCertificateStates(
        transaction,
        tlsCertificates,
        acknowledgement,
        generation,
        manifestHash,
        "SYNCHRONIZED",
        null,
      );
      return;
    }

    const now = new Date();
    if (
      acknowledgement?.errorCode &&
      acknowledgement.observedGeneration === generation &&
      acknowledgement.observedHash === manifestHash
    ) {
      await transaction.wafPolicy.updateMany({
        where: {
          organizationId: { in: applications.map((application) => application.organizationId) },
          proxyApplicationId: { in: applications.map((application) => application.applicationId) },
        },
        data: {
          status: "FAILED",
          failureCode: acknowledgement.errorCode,
        },
      });
      await transaction.ddosProtectionPolicy.updateMany({
        where: {
          organizationId: { in: applications.map((application) => application.organizationId) },
          proxyApplicationId: { in: applications.map((application) => application.applicationId) },
          status: "PENDING",
          desiredHash: { in: applications.map((application) => application.hash) },
        },
        data: {
          status: "FAILED",
          failureCode: acknowledgement.errorCode,
        },
      });
      await transaction.botManagementPolicy.updateMany({
        where: {
          organizationId: { in: applications.map((application) => application.organizationId) },
          proxyApplicationId: { in: applications.map((application) => application.applicationId) },
          status: "PENDING",
          desiredHash: { in: applications.map((application) => application.hash) },
        },
        data: {
          status: "FAILED",
          failureCode: acknowledgement.errorCode,
        },
      });
      await transaction.firewallPolicy.updateMany({
        where: {
          organizationId: { in: applications.map((application) => application.organizationId) },
          proxyApplicationId: { in: applications.map((application) => application.applicationId) },
          status: "PENDING",
          desiredHash: { in: applications.map((application) => application.hash) },
        },
        data: {
          status: "FAILED",
          failureCode: acknowledgement.errorCode,
        },
      });
      await transaction.apiSecurityPolicy.updateMany({
        where: {
          organizationId: { in: applications.map((application) => application.organizationId) },
          proxyApplicationId: { in: applications.map((application) => application.applicationId) },
          status: "PENDING",
          desiredHash: { in: applications.map((application) => application.hash) },
        },
        data: {
          status: "FAILED",
          failureCode: acknowledgement.errorCode,
        },
      });
      await transaction.apiSchema.updateMany({
        where: {
          organizationId: { in: applications.map((application) => application.organizationId) },
          proxyApplicationId: { in: applications.map((application) => application.applicationId) },
          status: "PENDING",
          desiredHash: { in: applications.map((application) => application.hash) },
        },
        data: {
          status: "FAILED",
          failureCode: acknowledgement.errorCode,
        },
      });
      await transaction.rateLimitPolicy.updateMany({
        where: {
          organizationId: { in: applications.map((application) => application.organizationId) },
          proxyApplicationId: { in: applications.map((application) => application.applicationId) },
        },
        data: {
          activationStatus: "FAILED",
          activationError: acknowledgement.errorCode.slice(0, 300),
          activeVersion: null,
        },
      });
      await updatePerApplicationState(
        transaction,
        acknowledgement,
        generation,
        manifestHash,
        "FAILED",
        acknowledgement.errorCode,
        null,
        null,
        null,
      );
      generationForNotification = generation;
      pendingNotifications.push(
        ...(await updateTlsCertificateStates(
          transaction,
          tlsCertificates,
          acknowledgement,
          generation,
          manifestHash,
          "FAILED",
          acknowledgement.errorCode,
        )),
      );
      return;
    }
    const retryDue = !state.nextRetryAt || state.nextRetryAt <= now;
    if (!changed && !retryDue && state.status !== "PENDING") {
      const unavailable = acknowledgement === null;
      const nextStatus = unavailable ? "RUNTIME_UNAVAILABLE" : "RETRY_SCHEDULED";
      await updatePerApplicationState(
        transaction,
        acknowledgement,
        generation,
        manifestHash,
        nextStatus,
        acknowledgement?.errorCode ?? null,
        null,
        state.nextRetryAt,
        null,
      );
      await updateTlsCertificateStates(
        transaction,
        tlsCertificates,
        acknowledgement,
        generation,
        manifestHash,
        nextStatus,
        acknowledgement?.errorCode ?? null,
      );
      return;
    }
    if (!changed && state.attemptCount >= maxRetries) {
      const failureCode = acknowledgement?.errorCode ?? "synchronization_retries_exhausted";
      await transaction.apiSecurityPolicy.updateMany({
        where: {
          organizationId: { in: applications.map((application) => application.organizationId) },
          proxyApplicationId: { in: applications.map((application) => application.applicationId) },
          status: "PENDING",
          desiredHash: { in: applications.map((application) => application.hash) },
        },
        data: { status: "FAILED", failureCode },
      });
      await transaction.apiSchema.updateMany({
        where: {
          organizationId: { in: applications.map((application) => application.organizationId) },
          proxyApplicationId: { in: applications.map((application) => application.applicationId) },
          status: "PENDING",
          desiredHash: { in: applications.map((application) => application.hash) },
        },
        data: { status: "FAILED", failureCode },
      });
      await updatePerApplicationState(
        transaction,
        acknowledgement,
        generation,
        manifestHash,
        "FAILED",
        failureCode,
        null,
        null,
        null,
      );
      generationForNotification = generation;
      pendingNotifications.push(
        ...(await updateTlsCertificateStates(
          transaction,
          tlsCertificates,
          acknowledgement,
          generation,
          manifestHash,
          "FAILED",
          failureCode,
        )),
      );
      return;
    }

    const attemptNumber = changed ? 1 : state.attemptCount + 1;
    const retryAt = new Date(
      now.getTime() + calculateProxySynchronizationRetryDelay(attemptNumber),
    );
    try {
      await writeProxySyncFile(directory, "manifest.json", manifest);
    } catch (error) {
      const errorCode = "runtime_sync_channel_unavailable";
      await updatePerApplicationState(
        transaction,
        acknowledgement,
        generation,
        manifestHash,
        "RUNTIME_UNAVAILABLE",
        errorCode,
        now,
        retryAt,
        attemptNumber,
      );
      await updateTlsCertificateStates(
        transaction,
        tlsCertificates,
        acknowledgement,
        generation,
        manifestHash,
        "RUNTIME_UNAVAILABLE",
        errorCode,
      );
      log("error", "Proxy runtime manifest could not be published", {
        errorType: error instanceof Error ? error.name : "UnknownError",
      });
      return;
    }

    await updatePerApplicationState(
      transaction,
      acknowledgement,
      generation,
      manifestHash,
      "SYNCHRONIZING",
      null,
      now,
      retryAt,
      attemptNumber,
    );
    await updateTlsCertificateStates(
      transaction,
      tlsCertificates,
      acknowledgement,
      generation,
      manifestHash,
      "SYNCHRONIZING",
      null,
    );
  });

  for (const notification of pendingNotifications) {
    await dispatchTlsLifecycleNotification(server, {
      organizationId: notification.organizationId,
      certificateId: notification.certificateId,
      primaryHostname: notification.primaryHostname,
      event: "certificate_activation_failed",
      status: notification.status,
      activationStatus: "FAILED",
      failureCode: notification.failureCode,
      failureMessageRedacted:
        "Proxy runtime did not activate the certificate; currently active certificates remain unchanged",
      fingerprintSha256: notification.fingerprintSha256,
      notAfter: notification.notAfter,
      requestId: `proxy-sync:${generationForNotification}`,
    });
  }
}

export function startProxySynchronizationWorker(
  server: FastifyInstance,
  directory: string,
  intervalMs: number,
  maxRetries: number,
): { readonly stop: () => Promise<void> } {
  let stopping = false;
  let inFlight: Promise<void> | null = null;

  const tick = (): void => {
    if (stopping || inFlight) return;
    inFlight = runSweep(server, directory, maxRetries)
      .catch((error: unknown) => {
        log("error", "Proxy synchronization worker sweep failed", {
          errorType: error instanceof Error ? error.name : "UnknownError",
          ...(error instanceof Prisma.PrismaClientKnownRequestError
            ? { errorCode: error.code }
            : {}),
        });
      })
      .finally(() => {
        inFlight = null;
      });
  };
  tick();
  const timer = setInterval(tick, intervalMs);
  timer.unref();
  log("info", "Proxy synchronization worker started", {
    intervalMs,
    maxRetries,
  });

  return {
    stop: async () => {
      stopping = true;
      if (timer) clearInterval(timer);
      await inFlight;
    },
  };
}
