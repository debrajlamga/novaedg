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
import { parseStoredFirewallRules } from "./firewall-policy.js";
import { parseOpenApiSpec, type ApiOperation } from "./api-security.js";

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

export interface ProxyControlOptions {
  readonly resolver?: OriginAddressResolver;
  readonly localDevelopmentOriginAddresses?: readonly string[];
}

function secretReferenceIsValid(value: string | null): boolean {
  if (value === null) return true;
  return /^(vault|secret|env):\/\/[A-Za-z0-9._:/-]+$/.test(value);
}

export async function generateProxyApplicationConfiguration(
  database: Prisma.TransactionClient,
  organizationId: string,
  proxyApplicationId: string,
  options: ProxyControlOptions = {},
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
  const wafPolicies = await database.wafPolicy.findMany({
    where: {
      organizationId,
      proxyApplicationId,
    },
    include: {
      customRules: {
        where: { deletedAt: null, enabled: true },
        orderBy: [{ priority: "asc" }, { name: "asc" }],
      },
    },
  });
  const rateLimitPolicies = await database.rateLimitPolicy.findMany({
    where: { organizationId, proxyApplicationId, enabled: true },
    orderBy: [{ priority: "asc" }, { id: "asc" }],
  });
  const ddosPolicies = await database.ddosProtectionPolicy.findMany({
    where: { organizationId, proxyApplicationId },
    orderBy: [{ hostname: "asc" }, { id: "asc" }],
  });
  const botPolicies = await database.botManagementPolicy.findMany({
    where: { organizationId, proxyApplicationId },
    orderBy: [{ hostname: "asc" }, { id: "asc" }],
  });
  const firewallPolicies = await database.firewallPolicy.findMany({
    where: { organizationId, proxyApplicationId },
    orderBy: [{ hostname: "asc" }, { id: "asc" }],
  });
  const apiSchemas = await database.apiSchema.findMany({
    where: { organizationId, proxyApplicationId, enabled: true, status: { in: ["ACTIVE", "PENDING"] } },
    orderBy: [{ hostname: "asc" }, { name: "asc" }, { version: "desc" }],
  });
  const apiSecurityPolicies = await database.apiSecurityPolicy.findMany({
    where: { organizationId, proxyApplicationId, status: { in: ["ACTIVE", "PENDING"] } },
    orderBy: [{ hostname: "asc" }, { id: "asc" }],
  });
  const managedRules = await database.wafManagedRule.findMany({
    where: { enabled: true, deletedAt: null },
    orderBy: [{ priority: "asc" }, { id: "asc" }],
  });
  // Origin shield policy is control-plane data only: the snapshot carries
  // region policy references, never an endpoint URL or credential. Endpoint
  // addressing is operator deployment configuration on each proxy node.
  const originShields = await database.cdnOriginShield.findMany({
    where: {
      organizationId,
      proxyApplicationId,
      status: "ACTIVE",
    },
    orderBy: [{ regionId: "asc" }],
  });
  for (const origin of origins) {
    if (!secretReferenceIsValid(origin.secretReference)) {
      throw new ProxyControlError("invalid_secret_reference", "Origin secret reference is invalid");
    }
    if (origin.protocol === "HTTPS" && !origin.tlsVerification) {
      throw new ProxyControlError("tls_verification_disabled", "HTTPS origins require TLS verification");
    }
  }

  const localDevelopmentOriginAddresses =
    options.localDevelopmentOriginAddresses ?? [];
  const appPolicy = wafPolicies.find((policy) =>
    policy.hostname === null,
  );
  const policyForHostname = (hostname: string) =>
    wafPolicies.find((policy) => policy.hostname === hostname) ?? appPolicy;
  const apiSchemaOperationsByHostname = new Map<string, ApiOperation[]>();
  for (const hostname of hostnames) {
    const operationsByKey = new Map<string, ApiOperation>();
    for (const schema of apiSchemas.filter((item) => item.hostname === hostname.hostname)) {
      let parsed: ReturnType<typeof parseOpenApiSpec>;
      try {
        parsed = parseOpenApiSpec(JSON.stringify(schema.specification), "JSON");
      } catch (error) {
        throw new ProxyControlError(
          "invalid_active_api_schema",
          error instanceof Error ? error.message : "An enabled API schema is invalid",
        );
      }
      for (const operation of parsed.operations) {
        const key = `${operation.method}:${operation.path}`;
        if (operationsByKey.has(key)) {
          throw new ProxyControlError(
            "duplicate_api_operation",
            `More than one enabled API schema defines ${operation.method} ${operation.path}`,
          );
        }
        operationsByKey.set(key, operation);
      }
    }
    apiSchemaOperationsByHostname.set(hostname.hostname, [...operationsByKey.values()]);
  }
  const runtimeRulesForPolicy = (policy: typeof appPolicy) => {
    if (!policy) return [];
    const rules: Array<{
      readonly id: string;
      readonly version: number;
      readonly category: "SQLI" | "XSS" | "PATH_TRAVERSAL" | "COMMAND_INJECTION" | "LFI" | "RFI" | "MALICIOUS_HEADER" | "PROTOCOL_ANOMALY" | "SUSPICIOUS_METHOD" | "MALFORMED_ENCODING";
      readonly action: "BLOCK" | "ALLOW" | "LOG";
      readonly priority: number;
      readonly literals: readonly string[];
    }> = [];
    for (const rule of managedRules) {
      if (rule.action === "CHALLENGE") {
        throw new ProxyControlError(
          "unsupported_waf_action",
          "Managed WAF rules with the CHALLENGE action are not supported by the proxy runtime",
        );
      }
      if (
        (policy.managedSensitivity === "LOW" && rule.priority > 120) ||
        (policy.managedSensitivity === "STANDARD" && rule.priority > 150)
      ) continue;
      rules.push({
        id: rule.id,
        version: rule.version,
        category: rule.category,
        action: rule.action as "BLOCK" | "ALLOW" | "LOG",
        priority: rule.priority,
        literals: rule.literals,
      });
    }
    for (const rule of policy.customRules) {
      if (rule.action === "CHALLENGE") {
        throw new ProxyControlError(
          "unsupported_waf_action",
          "Custom WAF rules with the CHALLENGE action are not supported by the proxy runtime; disable or delete the rule",
        );
      }
      rules.push({
        id: rule.id,
        version: rule.version,
        category: rule.category,
        action: rule.action as "BLOCK" | "ALLOW" | "LOG",
        priority: rule.priority,
        literals: [rule.literal],
      });
    }
    return rules;
  };
  let configuration: ProxyConfiguration;
  try {
    configuration = parseProxyConfiguration({
      mode: localDevelopmentOriginAddresses.length > 0
        ? "local-development"
        : "production",
      listen: { host: "127.0.0.1", port: 3080 },
      allowNonLoopbackBind: false,
      allowedLocalOriginAddresses: localDevelopmentOriginAddresses,
      maxRequestBodyBytes: 1 * 1024 * 1024,
      maxHeaderSizeBytes: 16 * 1024,
      maxConcurrentRequests: 100,
      gracefulShutdownTimeoutMs: 5_000,
      routes: hostnames.map((hostname) => ({
        applicationId: application.id,
        organizationId: application.organizationId,
        hostname: hostname.hostname,
        enabled: true,
        ...(originShields.length > 0
          ? {
            shield: {
              organizationId: application.organizationId,
              applicationId: application.id,
              hostname: hostname.hostname,
              policies: originShields.map((shield) => ({
                regionId: shield.regionId,
                deduplicateOriginRequests: shield.deduplicateOriginRequests,
                fillConcurrency: shield.fillConcurrency,
              })),
            },
          }
          : {}),
        waf: (() => {
          const policy = policyForHostname(hostname.hostname);
          return {
            enabled: policy?.enabled ?? false,
            maxInspectionBodyBytes: policy?.maxInspectionBodyBytes ?? 65_536,
            rules: runtimeRulesForPolicy(policy),
          };
        })(),
        rateLimits: rateLimitPolicies
          .filter((policy) => policy.hostname === null || policy.hostname === hostname.hostname)
          .map((policy) => ({
            id: policy.id,
            organizationId: policy.organizationId,
            proxyApplicationId: policy.proxyApplicationId!,
            hostname: policy.hostname,
            endpointPattern: policy.endpointPattern,
            methods: policy.methods,
            scopeTypes: policy.scopeTypes,
            algorithm: policy.algorithm,
            action: policy.action,
            priority: policy.priority,
            version: policy.version,
            requestLimit: policy.requestLimit,
            windowMs: policy.windowMs,
            bucketCapacity: policy.bucketCapacity,
            refillPerSecond: policy.refillPerSecond === null ? null : Number(policy.refillPerSecond),
          })),
        ...(() => {
          const policy = ddosPolicies.find((item) => item.hostname === hostname.hostname);
          if (!policy) return {};
          return {
            ddosProtection: {
              id: policy.id,
              organizationId: policy.organizationId,
              proxyApplicationId: policy.proxyApplicationId,
              hostname: policy.hostname,
              enabled: policy.enabled,
              emergencyMode: policy.emergencyMode,
              sensitivity: policy.sensitivity,
              windowMs: policy.windowMs,
              requestThreshold: policy.requestThreshold,
              expensiveRequestThreshold: policy.expensiveRequestThreshold,
              expensiveEndpointPrefixes: policy.expensiveEndpointPrefixes,
              baselineMultiplier: Number(policy.baselineMultiplier),
              baselineLearningWindows: policy.baselineLearningWindows,
              baselineMinimumRequests: policy.baselineMinimumRequests,
              methodDeviationPercent: policy.methodDeviationPercent,
              sourceConcentrationPercent: policy.sourceConcentrationPercent,
              sourceConcentrationDeviationPercent:
                policy.sourceConcentrationDeviationPercent,
              sourceConcentrationMinimumRequests:
                policy.sourceConcentrationMinimumRequests,
              slowRequestTimeoutMs: policy.slowRequestTimeoutMs,
              suspiciousUserAgentPatterns:
                policy.suspiciousUserAgentPatterns,
              suspiciousHeaderNames: policy.suspiciousHeaderNames,
              mitigationAction: policy.mitigationAction,
              mitigationDurationSeconds: policy.mitigationDurationSeconds,
              maxInflightOriginRequests: policy.maxInflightOriginRequests,
              version: policy.version,
            },
          };
        })(),
        ...(() => {
          const policy = botPolicies.find((item) => item.hostname === hostname.hostname) ??
            botPolicies.find((item) => item.hostname === null);
          if (!policy) return {};
          return {
            botManagement: {
              id: policy.id,
              organizationId: policy.organizationId,
              proxyApplicationId: policy.proxyApplicationId,
              hostname: policy.hostname,
              enabled: policy.enabled,
              defaultAction: policy.defaultAction,
              rules: policy.rules,
              frequencyLimit: policy.frequencyLimit,
              burstIntervalMs: policy.burstIntervalMs,
              mitigationSeconds: policy.mitigationSeconds,
              version: policy.version,
            },
          };
        })(),
        ...(() => {
          const applicationPolicy = firewallPolicies.find((policy) => policy.hostname === "");
          const hostnamePolicy = firewallPolicies.find((policy) => policy.hostname === hostname.hostname);
          const applicablePolicies = [applicationPolicy, hostnamePolicy]
            .filter((policy): policy is NonNullable<typeof policy> =>
              policy !== undefined && policy.enabled,
            );
          if (applicablePolicies.length === 0) return {};
          const defaultPolicy = hostnamePolicy && hostnamePolicy.enabled
            ? hostnamePolicy
            : applicationPolicy && applicationPolicy.enabled
              ? applicationPolicy
              : null;
          if (!defaultPolicy) return {};
          return {
            firewall: {
              enabled: true,
              organizationId,
              proxyApplicationId,
              hostname: hostname.hostname,
              defaultAction: defaultPolicy.defaultAction,
              defaultPolicyId: defaultPolicy.id,
              defaultPolicyVersion: defaultPolicy.version,
              rules: applicablePolicies.flatMap((policy) =>
                parseStoredFirewallRules(policy.rules)
                  .filter((rule) => rule.enabled)
                  .map((rule) => ({
                    id: rule.id,
                    policyId: policy.id,
                    policyHostname: policy.hostname === "" ? null : policy.hostname,
                    policyVersion: policy.version,
                    priority: rule.priority,
                    network: rule.network,
                    action: rule.action,
                    startsAt: rule.startsAt,
                    expiresAt: rule.expiresAt,
                  })),
              ),
            },
          };
        })(),
        ...(() => {
          const policy = apiSecurityPolicies.find((item) => item.hostname === hostname.hostname);
          if (!policy) return {};
          const operations = apiSchemaOperationsByHostname.get(hostname.hostname) ?? [];
          return {
            apiSecurity: {
              enabled: policy.enabled,
              organizationId,
              proxyApplicationId,
              hostname: hostname.hostname,
              mode: policy.mode,
              maxRequestBodyBytes: policy.maxRequestBodyBytes,
              invalidRequestThreshold: policy.invalidRequestThreshold,
              invalidRequestWindowMs: policy.invalidRequestWindowMs,
              endpointRequestThreshold: policy.endpointRequestThreshold,
              endpointWindowMs: policy.endpointWindowMs,
              authFailureThreshold: policy.authFailureThreshold,
              authFailureWindowMs: policy.authFailureWindowMs,
              expensivePathPrefixes: policy.expensivePathPrefixes,
              policyId: policy.id,
              policyVersion: policy.version,
              operations,
            },
          };
        })(),
        apiSchemaOperations: apiSchemaOperationsByHostname.get(hostname.hostname) ?? [],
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
          browserTtlSeconds: application.cacheBrowserTtlSeconds ?? null,
          queryStringMode: application.cacheQueryStringMode === "IGNORE_ALL"
            ? "IGNORE_ALL"
            : "INCLUDE_SORTED",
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
        await validateResolvedOriginAddresses(
          configuration,
          route,
          options.resolver ?? systemOriginAddressResolver,
          origin,
        );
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
  options: ProxyControlOptions = {},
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
    options,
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
