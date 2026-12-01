import type { Prisma } from "./generated/prisma/client.js";
import { canonicalJson, configurationHash } from "./canonical-json.js";
import {
  parseProxyConfiguration,
  systemOriginAddressResolver,
  validateResolvedOriginAddresses,
  getProxyRouteOrigins,
  type OriginAddressResolver,
  type ProxyConfiguration,
} from "./proxy-config.js";
import { ProxyConfigurationError } from "./proxy-config.js";

export class ProxyControlError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "ProxyControlError";
  }
}

export { canonicalJson, configurationHash } from "./canonical-json.js";

function secretReferenceIsValid(value: string | null): boolean {
  if (value === null) return true;
  return /^(vault|secret|env):\/\/[A-Za-z0-9._:/-]+$/.test(value);
}

export async function generateProxyApplicationConfiguration(
  database: Prisma.TransactionClient,
  organizationId: string,
  proxyApplicationId: string,
  resolver: OriginAddressResolver = systemOriginAddressResolver,
): Promise<{ readonly configuration: ProxyConfiguration; readonly canonical: string }> {
  const application = await database.proxyApplication.findFirst({
    where: {
      id: proxyApplicationId,
      organizationId,
      archivedAt: null,
      status: { not: "ARCHIVED" },
    },
    include: {
      hostnames: true,
      origins: true,
    },
  });
  if (!application) {
    throw new ProxyControlError("proxy_application_not_found", "Proxy application was not found");
  }

  const hostnames = application.hostnames
    .filter((hostname) =>
      hostname.status === "ENABLED" &&
      hostname.enabled &&
      hostname.verificationStatus === "VERIFIED" &&
      hostname.removedAt === null &&
      hostname.organizationId === organizationId,
    )
    .sort((left, right) => left.hostname.localeCompare(right.hostname));
  if (hostnames.length === 0) {
    throw new ProxyControlError("no_eligible_hostname", "The application has no eligible enabled hostname");
  }

  const origins = application.origins
    .filter((origin) =>
      origin.enabled &&
      origin.removedAt === null &&
      origin.organizationId === organizationId,
    )
    .sort((left, right) =>
      left.priority - right.priority ||
      left.originHostname.localeCompare(right.originHostname) ||
      left.originPort - right.originPort ||
      left.id.localeCompare(right.id),
    );
  if (origins.length === 0) {
    throw new ProxyControlError("no_usable_origin", "The application has no enabled origin");
  }
  if (origins.length > 50) {
    throw new ProxyControlError(
      "too_many_origins",
      "A proxy application cannot configure more than 50 enabled origins",
    );
  }
  for (const origin of origins) {
    if (!secretReferenceIsValid(origin.secretReference)) {
      throw new ProxyControlError("invalid_secret_reference", "Origin secret reference is invalid");
    }
    if (origin.protocol === "HTTPS" && !origin.tlsVerification) {
      throw new ProxyControlError("tls_verification_disabled", "HTTPS origins require TLS verification");
    }
  }

  let configuration: ProxyConfiguration;
  try {
    configuration = parseProxyConfiguration({
      mode: "production",
      listen: { host: "127.0.0.1", port: 3080 },
      allowNonLoopbackBind: false,
      allowedLocalOriginAddresses: [],
      maxRequestBodyBytes: 1 * 1024 * 1024,
      maxHeaderSizeBytes: 16 * 1024,
      maxConcurrentRequests: 100,
      gracefulShutdownTimeoutMs: 5_000,
      routes: hostnames.map((hostname) => ({
        applicationId: application.id,
        organizationId: application.organizationId,
        hostname: hostname.hostname,
        enabled: true,
        routing: {
          loadBalancingPolicy: application.loadBalancingPolicy,
          healthAwareRouting: application.healthAwareRouting,
          allowDegradedOrigins: application.allowDegradedOrigins,
          allowUnknownOrigins: application.allowUnknownOrigins,
          staleHealthPolicy: application.staleHealthPolicy,
          healthMaxStalenessMs: application.healthMaxStalenessMs,
          failoverEnabled: application.failoverEnabled,
          maxFailoverAttempts: application.maxFailoverAttempts,
          failoverTimeoutMs: application.failoverTimeoutMs,
        },
        cache: {
          enabled: application.cacheEnabled,
          defaultTtlSeconds: application.cacheDefaultTtlSeconds,
          maxTtlSeconds: application.cacheMaxTtlSeconds,
          bypassPathPrefixes: application.cacheBypassPathPrefixes,
          bypassQueryKeys: application.cacheBypassQueryKeys,
        },
        origins: origins.map((origin) => ({
          originId: origin.id,
          originProtocol: origin.protocol.toLowerCase(),
          originHostname: origin.originHostname,
          originPort: origin.originPort,
          enabled: true,
          priority: origin.priority,
          weight: origin.weight,
          tlsVerification: origin.tlsVerification,
          connectTimeoutMs: origin.connectTimeoutMs,
          responseTimeoutMs: origin.responseTimeoutMs,
          requestTimeoutMs: origin.requestTimeoutMs,
          originBasePath: origin.originBasePath,
        })),
      })),
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Configuration validation failed";
    throw new ProxyControlError("invalid_configuration", message);
  }

  for (const route of configuration.routes) {
    for (const origin of getProxyRouteOrigins(route)) {
      try {
        await validateResolvedOriginAddresses(configuration, route, resolver, origin);
      } catch (error) {
        const message = error instanceof ProxyConfigurationError
          ? error.message
          : "Origin address validation failed";
        throw new ProxyControlError("invalid_origin", message);
      }
    }
  }

  const canonical = canonicalJson(configuration);
  return { configuration, canonical };
}

export interface CreatedProxyConfigurationVersion {
  readonly id: string;
  readonly version: number;
  readonly snapshotHash: string;
  readonly snapshotJson: ProxyConfiguration;
  readonly validationStatus: "VALID";
}

export async function createProxyConfigurationVersion(
  database: Prisma.TransactionClient,
  organizationId: string,
  proxyApplicationId: string,
  createdById: string,
): Promise<CreatedProxyConfigurationVersion> {
  await database.$queryRaw`
    SELECT "id"
    FROM "ProxyApplication"
    WHERE "id" = ${proxyApplicationId}
      AND "organizationId" = ${organizationId}
    FOR UPDATE
  `;
  const application = await database.proxyApplication.findFirst({
    where: { id: proxyApplicationId, organizationId, archivedAt: null },
  });
  if (!application) {
    throw new ProxyControlError("proxy_application_not_found", "Proxy application was not found");
  }

  const generated = await generateProxyApplicationConfiguration(
    database,
    organizationId,
    proxyApplicationId,
  );
  const snapshotHash = configurationHash(generated.configuration);

  const latest = await database.proxyConfigurationVersion.aggregate({
    where: { organizationId, proxyApplicationId },
    _max: { version: true },
  });
  const version = (latest._max.version ?? 0) + 1;

  const created = await database.proxyConfigurationVersion.create({
    data: {
      organizationId,
      proxyApplicationId,
      projectId: application.projectId,
      version,
      snapshotJson: generated.configuration as Prisma.InputJsonObject,
      snapshotHash,
      validationStatus: "VALID",
      createdById,
    },
  });
  return {
    id: created.id,
    version: created.version,
    snapshotHash: created.snapshotHash,
    snapshotJson: generated.configuration,
    validationStatus: "VALID",
  };
}

export interface ActivationResult {
  readonly status: "SUCCEEDED" | "FAILED";
  readonly configurationVersionId: string | null;
  readonly previousConfigurationVersionId: string | null;
  readonly errorCode: string | null;
}

async function activateVersion(
  database: Prisma.TransactionClient,
  organizationId: string,
  proxyApplicationId: string,
  configurationVersionId: string | null,
  kind: "ACTIVATE" | "ROLLBACK" | "DEACTIVATE",
  createdById: string,
  requestId: string,
): Promise<ActivationResult> {
  await database.$queryRaw`
    SELECT "id"
    FROM "ProxyApplication"
    WHERE "id" = ${proxyApplicationId}
      AND "organizationId" = ${organizationId}
    FOR UPDATE
  `;
  const application = await database.proxyApplication.findFirst({
    where: { id: proxyApplicationId, organizationId, archivedAt: null },
  });
  if (!application) {
    throw new ProxyControlError("proxy_application_not_found", "Proxy application was not found");
  }
  const previousId = application.activeConfigurationVersionId;

  if (kind === "DEACTIVATE") {
    await database.proxyApplication.update({
      where: { id: application.id },
      data: { activeConfigurationVersionId: null, status: "DISABLED" },
    });
    await database.proxyActivation.create({
      data: {
        organizationId,
        proxyApplicationId,
        configurationVersionId: null,
        previousConfigurationVersionId: previousId,
        kind,
        status: "SUCCEEDED",
        requestId,
        createdById,
      },
    });
    await database.proxySynchronization.upsert({
      where: { proxyApplicationId },
      create: {
        organizationId,
        proxyApplicationId,
        status: "PENDING",
      },
      update: {
        desiredVersionId: null,
        desiredVersion: null,
        desiredHash: null,
        status: "PENDING",
        attemptCount: 0,
        nextRetryAt: null,
        errorCode: null,
      },
    });
    return {
      status: "SUCCEEDED",
      configurationVersionId: null,
      previousConfigurationVersionId: previousId,
      errorCode: null,
    };
  }

  if (!configurationVersionId) {
    throw new ProxyControlError("invalid_configuration_version", "Configuration version is required");
  }
  const version = await database.proxyConfigurationVersion.findFirst({
    where: {
      id: configurationVersionId,
      organizationId,
      proxyApplicationId,
    },
  });
  if (!version) {
    throw new ProxyControlError("configuration_version_not_found", "Configuration version was not found");
  }
  let errorCode: string | null = null;
  if (version.validationStatus !== "VALID") {
    errorCode = "invalid_configuration_version";
  } else {
    const snapshot = version.snapshotJson as unknown;
    if (configurationHash(snapshot) !== version.snapshotHash) {
      errorCode = "snapshot_hash_mismatch";
    } else {
      try {
        parseProxyConfiguration(snapshot);
      } catch {
        errorCode = "invalid_runtime_snapshot";
      }
    }
  }
  if (errorCode) {
    await database.proxyActivation.create({
      data: {
        organizationId,
        proxyApplicationId,
        configurationVersionId: version.id,
        previousConfigurationVersionId: previousId,
        kind,
        status: "FAILED",
        requestId,
        errorCode,
        createdById,
      },
    });
    return {
      status: "FAILED",
      configurationVersionId: version.id,
      previousConfigurationVersionId: previousId,
      errorCode,
    };
  }

  await database.proxyApplication.update({
    where: { id: application.id },
    data: {
      activeConfigurationVersionId: version.id,
      status: "ACTIVE",
    },
  });
  await database.proxyActivation.create({
    data: {
      organizationId,
      proxyApplicationId,
      configurationVersionId: version.id,
      previousConfigurationVersionId: previousId,
      kind,
      status: "SUCCEEDED",
      requestId,
      createdById,
    },
  });
  await database.proxySynchronization.upsert({
    where: { proxyApplicationId },
    create: {
      organizationId,
      proxyApplicationId,
      desiredVersionId: version.id,
      desiredVersion: version.version,
      desiredHash: version.snapshotHash,
      status: "PENDING",
    },
    update: {
      desiredVersionId: version.id,
      desiredVersion: version.version,
      desiredHash: version.snapshotHash,
      status: "PENDING",
      attemptCount: 0,
      nextRetryAt: null,
      errorCode: null,
    },
  });
  return {
    status: "SUCCEEDED",
    configurationVersionId: version.id,
    previousConfigurationVersionId: previousId,
    errorCode: null,
  };
}

export function activateProxyConfigurationVersion(
  database: Prisma.TransactionClient,
  organizationId: string,
  proxyApplicationId: string,
  configurationVersionId: string,
  createdById: string,
  requestId: string,
): Promise<ActivationResult> {
  return activateVersion(
    database,
    organizationId,
    proxyApplicationId,
    configurationVersionId,
    "ACTIVATE",
    createdById,
    requestId,
  );
}

export function rollbackProxyConfigurationVersion(
  database: Prisma.TransactionClient,
  organizationId: string,
  proxyApplicationId: string,
  configurationVersionId: string,
  createdById: string,
  requestId: string,
): Promise<ActivationResult> {
  return activateVersion(
    database,
    organizationId,
    proxyApplicationId,
    configurationVersionId,
    "ROLLBACK",
    createdById,
    requestId,
  );
}

export function deactivateProxyApplication(
  database: Prisma.TransactionClient,
  organizationId: string,
  proxyApplicationId: string,
  createdById: string,
  requestId: string,
): Promise<ActivationResult> {
  return activateVersion(
    database,
    organizationId,
    proxyApplicationId,
    null,
    "DEACTIVATE",
    createdById,
    requestId,
  );
}
