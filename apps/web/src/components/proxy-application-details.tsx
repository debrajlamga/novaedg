"use client";

import Link from "next/link";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useDashboard } from "@/components/dashboard-context";
import { apiJson, apiRequest } from "@/lib/api";
import {
  proxyDesiredMatchesRuntime,
  proxyApplicationHasUnsavedChanges,
  proxyHttpsTlsIsValid,
  proxyStatusLabel,
  type ProxySyncStatus,
} from "@/lib/proxy-dashboard";

interface ProxyHostname {
  readonly id: string;
  readonly hostname: string;
  readonly status: "PENDING" | "ENABLED" | "DISABLED" | "REMOVED";
  readonly verificationStatus: "PENDING" | "VERIFIED" | "FAILED" | "EXPIRED";
  readonly enabled: boolean;
  readonly createdAt: string;
}

interface ProxyOrigin {
  readonly id: string;
  readonly originHostname: string;
  readonly originPort: number;
  readonly protocol: "HTTP" | "HTTPS";
  readonly priority: number;
  readonly weight: number;
  readonly enabled: boolean;
  readonly tlsVerification: boolean;
  readonly connectTimeoutMs: number;
  readonly responseTimeoutMs: number;
  readonly requestTimeoutMs: number;
  readonly originBasePath: string;
  readonly secretReferenceConfigured: boolean;
  readonly monitoringEnabled: boolean;
  readonly monitorIntervalMs: number;
  readonly monitorTimeoutMs: number;
  readonly healthCheckPath: string;
  readonly expectedStatusCodes: readonly number[];
  readonly failureThreshold: number;
  readonly recoveryThreshold: number;
  readonly healthStatus: "UNKNOWN" | "HEALTHY" | "DEGRADED" | "UNHEALTHY" | "DISABLED";
  readonly lastCheckAt: string | null;
  readonly lastSuccessAt: string | null;
  readonly lastFailureAt: string | null;
  readonly consecutiveFailures: number;
  readonly consecutiveSuccesses: number;
  readonly failureReason: string | null;
  readonly responseTimeMs: number | null;
  readonly nextCheckAt: string | null;
  readonly healthJobStatus: "ENABLED" | "DISABLED";
}

interface OriginHealthSummary {
  readonly totalOrigins: number;
  readonly healthy: number;
  readonly degraded: number;
  readonly unhealthy: number;
  readonly unknown: number;
  readonly disabled: number;
}

interface RecentOriginFailure {
  readonly id: string;
  readonly outcome: "FAILED" | "TIMEOUT";
  readonly httpStatusCode: number | null;
  readonly responseTimeMs: number;
  readonly failureCategory: string | null;
  readonly safeErrorSummary: string | null;
  readonly attemptType: "SCHEDULED" | "MANUAL";
  readonly createdAt: string;
  readonly origin: {
    readonly id: string;
    readonly originHostname: string;
    readonly originPort: number;
    readonly protocol: "HTTP" | "HTTPS";
  };
}

interface OriginHealthAttempt {
  readonly id: string;
  readonly outcome: "SUCCEEDED" | "FAILED" | "TIMEOUT";
  readonly attemptType: "SCHEDULED" | "MANUAL";
  readonly configurationVersion: number;
  readonly httpStatusCode: number | null;
  readonly responseTimeMs: number;
  readonly failureCategory: string | null;
  readonly safeErrorSummary: string | null;
  readonly createdAt: string;
}

interface Synchronization {
  readonly desired: { readonly versionId: string; readonly version: number; readonly hash: string } | null;
  readonly runtime: { readonly version: number | null; readonly hash: string | null; readonly generation: number };
  readonly status: ProxySyncStatus;
  readonly attempts: number;
  readonly lastAttemptAt: string | null;
  readonly lastSuccessAt: string | null;
  readonly nextRetryAt: string | null;
  readonly runtimeGeneration: number;
  readonly runtimeManifestHash: string | null;
  readonly desiredGeneration: number;
  readonly desiredManifestHash: string | null;
  readonly runtimeHealth: ProxySyncStatus;
  readonly errorCode: string | null;
}

interface ProxyCacheSettings {
  readonly enabled: boolean;
  readonly defaultTtlSeconds: number;
  readonly maxTtlSeconds: number;
  readonly browserTtlSeconds?: number | null;
  readonly queryStringMode?: "INCLUDE_SORTED" | "IGNORE_ALL";
  readonly bypassPathPrefixes: readonly string[];
  readonly bypassQueryKeys: readonly string[];
}

interface ProxyCacheMetrics {
  readonly maximumBytes: number;
  readonly maximumObjectBytes: number;
  readonly entries: number;
  readonly bytes: number;
  readonly hits: number;
  readonly misses: number;
  readonly bypasses: number;
  readonly expired: number;
  readonly stored: number;
  readonly evictions: number;
  readonly storageErrors: number;
}

interface ProxyCacheStatus {
  readonly desired: ProxyCacheSettings;
  readonly activeConfiguration: {
    readonly version: number;
    readonly hash: string;
    readonly cache: ProxyCacheSettings | null;
  } | null;
  readonly runtime: {
    readonly available: boolean;
    readonly synchronized: boolean;
    readonly version: number | null;
    readonly hash: string | null;
    readonly cache: ProxyCacheSettings | null;
    readonly storageAvailable: boolean | null;
    readonly metrics: ProxyCacheMetrics | null;
    readonly errorCode: string | null;
    readonly synchronizationStatus: string | null;
  };
}

interface ProxyCachePurge {
  readonly id: string;
  readonly scope: "URL" | "PREFIX" | "HOSTNAME" | "APPLICATION";
  readonly hostname: string | null;
  readonly status: "PENDING" | "SUCCEEDED" | "FAILED";
  readonly entriesRemoved: number | null;
  readonly bytesRemoved: number | null;
  readonly errorCode: string | null;
  readonly createdAt: string;
  readonly completedAt: string | null;
}

interface ActiveRoutingSettings {
  readonly loadBalancingPolicy: "ROUND_ROBIN" | "WEIGHTED_ROUND_ROBIN" | "PRIORITY";
  readonly healthAwareRouting: boolean;
  readonly allowDegradedOrigins: boolean;
  readonly allowUnknownOrigins: boolean;
  readonly staleHealthPolicy: "EXCLUDE" | "ALLOW";
  readonly healthMaxStalenessMs: number;
  readonly failoverEnabled: boolean;
  readonly maxFailoverAttempts: number;
  readonly failoverTimeoutMs: number;
  readonly originIds: readonly string[];
  readonly originKeys: readonly string[];
  readonly hostnames: readonly string[];
}

interface ConfigurationPreview {
  readonly configuration: {
    readonly mode: string;
    readonly listen: { readonly host: string; readonly port: number };
    readonly routes: readonly (
      | {
        readonly hostname: string;
        readonly enabled: boolean;
        readonly routing: Pick<ActiveRoutingSettings, "loadBalancingPolicy">;
        readonly origins: readonly {
          readonly originId?: string;
          readonly originProtocol: "http" | "https";
          readonly originHostname: string;
          readonly originPort: number;
          readonly priority: number;
          readonly weight: number;
          readonly requestTimeoutMs: number;
          readonly originBasePath: string;
        }[];
      }
      | {
        readonly hostname: string;
        readonly enabled: boolean;
        readonly originProtocol: "http" | "https";
        readonly originHostname: string;
        readonly originPort: number;
        readonly requestTimeoutMs: number;
        readonly originBasePath: string;
      }
    )[];
  };
  readonly snapshotHash: string;
  readonly valid: boolean;
}

interface ConfigurationVersion {
  readonly id: string;
  readonly version: number;
  readonly snapshotHash: string;
  readonly validationStatus: "VALID" | "INVALID";
  readonly createdAt: string;
  readonly createdById: string | null;
}

interface ActivationHistory {
  readonly id: string;
  readonly kind: "ACTIVATE" | "ROLLBACK" | "DEACTIVATE";
  readonly status: "SUCCEEDED" | "FAILED";
  readonly configurationVersionId: string | null;
  readonly previousConfigurationVersionId: string | null;
  readonly errorCode: string | null;
  readonly createdAt: string;
  readonly createdById: string | null;
}

export function ProxyApplicationDetails({
  applicationId,
}: {
  readonly applicationId: string;
}) {
  const { organizations, selectedOrganizationId } = useDashboard();
  const selectedOrganization = organizations.find(
    (organization) => organization.id === selectedOrganizationId,
  );
  const canManage = ["owner", "admin", "developer"].includes(
    selectedOrganization?.role ?? "",
  );
  const canActivate = ["owner", "admin"].includes(selectedOrganization?.role ?? "");

  const [application, setApplication] = useState<{
    readonly id: string;
    readonly name: string;
    readonly slug: string;
    readonly description: string | null;
    readonly status: "DRAFT" | "ACTIVE" | "DISABLED" | "ARCHIVED";
    readonly loadBalancingPolicy: "ROUND_ROBIN" | "WEIGHTED_ROUND_ROBIN" | "PRIORITY";
    readonly healthAwareRouting: boolean;
    readonly allowDegradedOrigins: boolean;
    readonly allowUnknownOrigins: boolean;
    readonly staleHealthPolicy: "EXCLUDE" | "ALLOW";
    readonly healthMaxStalenessMs: number;
    readonly failoverEnabled: boolean;
    readonly maxFailoverAttempts: number;
    readonly failoverTimeoutMs: number;
    readonly cacheEnabled: boolean;
    readonly cacheDefaultTtlSeconds: number;
    readonly cacheMaxTtlSeconds: number;
    readonly cacheBrowserTtlSeconds: number | null;
    readonly cacheQueryStringMode: "INCLUDE_SORTED" | "IGNORE_ALL";
    readonly cacheBypassPathPrefixes: readonly string[];
    readonly cacheBypassQueryKeys: readonly string[];
    readonly activeConfigurationVersion: {
      readonly id: string;
      readonly version: number;
      readonly snapshotHash: string;
    } | null;
    readonly organizationId: string;
    readonly projectId: string | null;
    readonly createdAt: string;
    readonly updatedAt: string;
  } | null>(null);
  const [hostnames, setHostnames] = useState<readonly ProxyHostname[]>([]);
  const [origins, setOrigins] = useState<readonly ProxyOrigin[]>([]);
  const [healthSummary, setHealthSummary] = useState<OriginHealthSummary | null>(null);
  const [recentHealthFailures, setRecentHealthFailures] = useState<readonly RecentOriginFailure[]>([]);
  const [healthHistoryOriginId, setHealthHistoryOriginId] = useState("");
  const [healthAttempts, setHealthAttempts] = useState<readonly OriginHealthAttempt[]>([]);
  const [healthHistoryCursor, setHealthHistoryCursor] = useState<string | null>(null);
  const [healthHistoryLoading, setHealthHistoryLoading] = useState(false);
  const [synchronization, setSynchronization] = useState<Synchronization | null>(null);
  const [cacheStatus, setCacheStatus] = useState<ProxyCacheStatus | null>(null);
  const [cachePurge, setCachePurge] = useState<ProxyCachePurge | null>(null);
  const [activeRoutingSettings, setActiveRoutingSettings] = useState<ActiveRoutingSettings | null>(null);
  const [preview, setPreview] = useState<ConfigurationPreview | null>(null);
  const [versions, setVersions] = useState<readonly ConfigurationVersion[]>([]);
  const [history, setHistory] = useState<readonly ActivationHistory[]>([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [hostnameName, setHostnameName] = useState("");
  const [originHostname, setOriginHostname] = useState("");
  const [originPort, setOriginPort] = useState("443");
  const [originProtocol, setOriginProtocol] = useState<"HTTP" | "HTTPS">("HTTPS");
  const [originPriority, setOriginPriority] = useState("100");
  const [originWeight, setOriginWeight] = useState("100");
  const [tlsVerification, setTlsVerification] = useState(true);
  const [requestTimeoutMs, setRequestTimeoutMs] = useState("60000");
  const [originBasePath, setOriginBasePath] = useState("");
  const [secretReference, setSecretReference] = useState("");
  const [editingApplication, setEditingApplication] = useState(false);
  const [applicationName, setApplicationName] = useState("");
  const [applicationSlug, setApplicationSlug] = useState("");
  const [applicationDescription, setApplicationDescription] = useState("");
  const [loadBalancingPolicy, setLoadBalancingPolicy] = useState<ActiveRoutingSettings["loadBalancingPolicy"]>("ROUND_ROBIN");
  const [healthAwareRouting, setHealthAwareRouting] = useState(true);
  const [allowDegradedOrigins, setAllowDegradedOrigins] = useState(false);
  const [allowUnknownOrigins, setAllowUnknownOrigins] = useState(false);
  const [staleHealthPolicy, setStaleHealthPolicy] = useState<"EXCLUDE" | "ALLOW">("EXCLUDE");
  const [healthMaxStalenessMs, setHealthMaxStalenessMs] = useState("900000");
  const [failoverEnabled, setFailoverEnabled] = useState(true);
  const [maxFailoverAttempts, setMaxFailoverAttempts] = useState("3");
  const [failoverTimeoutMs, setFailoverTimeoutMs] = useState("10000");
  const [cacheEnabled, setCacheEnabled] = useState(false);
  const [cacheDefaultTtlSeconds, setCacheDefaultTtlSeconds] = useState("60");
  const [cacheMaxTtlSeconds, setCacheMaxTtlSeconds] = useState("3600");
  const [cacheBrowserTtlSeconds, setCacheBrowserTtlSeconds] = useState("");
  const [cacheQueryStringMode, setCacheQueryStringMode] = useState<"INCLUDE_SORTED" | "IGNORE_ALL">("INCLUDE_SORTED");
  const [cacheBypassPathPrefixes, setCacheBypassPathPrefixes] = useState("");
  const [cacheBypassQueryKeys, setCacheBypassQueryKeys] = useState("");
  const [cachePurgeScope, setCachePurgeScope] = useState<"URL" | "PREFIX" | "HOSTNAME" | "APPLICATION">("URL");
  const [cachePurgeUrl, setCachePurgeUrl] = useState("");
  const [cachePurgeHostname, setCachePurgeHostname] = useState("");
  const [cachePurgePrefix, setCachePurgePrefix] = useState("");
  const [editingHostnameId, setEditingHostnameId] = useState("");
  const [editingHostname, setEditingHostname] = useState("");
  const [editingHostnameEnabled, setEditingHostnameEnabled] = useState(false);
  const [editingOriginId, setEditingOriginId] = useState("");
  const [editingOriginHostname, setEditingOriginHostname] = useState("");
  const [editingOriginPort, setEditingOriginPort] = useState("443");
  const [editingOriginProtocol, setEditingOriginProtocol] = useState<"HTTP" | "HTTPS">("HTTPS");
  const [editingTlsVerification, setEditingTlsVerification] = useState(true);
  const [editingConnectTimeout, setEditingConnectTimeout] = useState("5000");
  const [editingResponseTimeout, setEditingResponseTimeout] = useState("30000");
  const [editingRequestTimeout, setEditingRequestTimeout] = useState("60000");
  const [editingOriginBasePath, setEditingOriginBasePath] = useState("");
  const [editingSecretReference, setEditingSecretReference] = useState("");
  const [editingOriginPriority, setEditingOriginPriority] = useState("100");
  const [editingOriginWeight, setEditingOriginWeight] = useState("100");
  const [editingOriginEnabled, setEditingOriginEnabled] = useState(true);
  const activeVersionAcknowledged = Boolean(
    application?.activeConfigurationVersion &&
    synchronization?.status === "SYNCHRONIZED" &&
    synchronization.runtimeHealth === "SYNCHRONIZED" &&
    synchronization.runtime.version === application.activeConfigurationVersion.version &&
    synchronization.runtime.hash === application.activeConfigurationVersion.snapshotHash &&
    synchronization.desiredManifestHash !== null &&
    synchronization.desiredManifestHash === synchronization.runtimeManifestHash,
  );

  function originTrafficEligibility(origin: ProxyOrigin): string {
    if (!application || application.status !== "ACTIVE") return "Application inactive";
    if (!activeRoutingSettings || !application.activeConfigurationVersion) {
      return "No active configuration";
    }
    if (
      !activeVersionAcknowledged
    ) {
      return "Runtime not acknowledged";
    }
    const originKey = `${origin.protocol.toLowerCase()}|${origin.originHostname}|${origin.originPort}|${origin.originBasePath}`;
    if (
      !activeRoutingSettings.originIds.includes(origin.id) &&
      !activeRoutingSettings.originKeys.includes(originKey)
    ) {
      return "Not in active version";
    }
    const hasEligibleHostname = hostnames.some((hostname) =>
      activeRoutingSettings.hostnames.includes(hostname.hostname) &&
      hostname.status === "ENABLED" &&
      hostname.verificationStatus === "VERIFIED" &&
      hostname.enabled,
    );
    if (!hasEligibleHostname) return "No verified active hostname";
    if (!origin.enabled) return "Disabled";
    if (!activeRoutingSettings.healthAwareRouting) return "Eligible";
    if (!origin.monitoringEnabled) return "Monitoring off";
    if (origin.healthStatus === "DISABLED" || origin.healthStatus === "UNHEALTHY") {
      return origin.healthStatus;
    }
    if (origin.healthStatus === "UNKNOWN") {
      return activeRoutingSettings.allowUnknownOrigins
        ? "Eligible (unknown allowed)"
        : "Unknown health";
    }
    const checkedAt = origin.lastCheckAt ? Date.parse(origin.lastCheckAt) : Number.NaN;
    const ageMs = Date.now() - checkedAt;
    const healthIsStale = !Number.isFinite(ageMs) ||
      ageMs < 0 ||
      ageMs > activeRoutingSettings.healthMaxStalenessMs;
    if (healthIsStale && activeRoutingSettings.staleHealthPolicy === "EXCLUDE") {
      return "Health stale";
    }
    if (origin.healthStatus === "DEGRADED" && !activeRoutingSettings.allowDegradedOrigins) {
      return "Degraded";
    }
    return "Eligible";
  }

  const loadData = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [applicationResult, hostnameResult, originResult, syncResult, cacheResult, versionResult, historyResult, healthSummaryResult, healthOriginsResult] =
        await Promise.all([
          apiRequest<{
            application: typeof application;
            activeRoutingSettings: ActiveRoutingSettings | null;
          }>(`/proxy-applications/${applicationId}`),
          apiRequest<{ hostnames: ProxyHostname[] }>(`/proxy-applications/${applicationId}/hostnames`),
          apiRequest<{ origins: ProxyOrigin[] }>(`/proxy-applications/${applicationId}/origins`),
          apiRequest<{ synchronization: Synchronization }>(`/proxy-applications/${applicationId}/config/synchronization`),
          apiRequest<ProxyCacheStatus>(`/proxy-applications/${applicationId}/cache/status`),
          apiRequest<{ versions: ConfigurationVersion[] }>(`/proxy-applications/${applicationId}/config/versions`),
          apiRequest<{ activations: ActivationHistory[] }>(`/proxy-applications/${applicationId}/config/activations`),
          apiRequest<{ summary: OriginHealthSummary; recentFailures: RecentOriginFailure[] }>(`/proxy-applications/${applicationId}/origin-health`),
          apiRequest<{ origins: ProxyOrigin[] }>(`/proxy-applications/${applicationId}/origins/health?limit=50`),
        ]);
      setApplication(applicationResult.application);
      setActiveRoutingSettings(applicationResult.activeRoutingSettings);
      setApplicationName(applicationResult.application?.name ?? "");
      setApplicationSlug(applicationResult.application?.slug ?? "");
      setApplicationDescription(applicationResult.application?.description ?? "");
      setLoadBalancingPolicy(applicationResult.application?.loadBalancingPolicy ?? "ROUND_ROBIN");
      setHealthAwareRouting(applicationResult.application?.healthAwareRouting ?? true);
      setAllowDegradedOrigins(applicationResult.application?.allowDegradedOrigins ?? false);
      setAllowUnknownOrigins(applicationResult.application?.allowUnknownOrigins ?? false);
      setStaleHealthPolicy(applicationResult.application?.staleHealthPolicy ?? "EXCLUDE");
      setHealthMaxStalenessMs(String(applicationResult.application?.healthMaxStalenessMs ?? 900000));
      setFailoverEnabled(applicationResult.application?.failoverEnabled ?? true);
      setMaxFailoverAttempts(String(applicationResult.application?.maxFailoverAttempts ?? 3));
      setFailoverTimeoutMs(String(applicationResult.application?.failoverTimeoutMs ?? 10000));
      setCacheEnabled(applicationResult.application?.cacheEnabled ?? false);
      setCacheDefaultTtlSeconds(String(applicationResult.application?.cacheDefaultTtlSeconds ?? 60));
      setCacheMaxTtlSeconds(String(applicationResult.application?.cacheMaxTtlSeconds ?? 3600));
      setCacheBrowserTtlSeconds(
        applicationResult.application?.cacheBrowserTtlSeconds !== null &&
          applicationResult.application?.cacheBrowserTtlSeconds !== undefined
          ? String(applicationResult.application.cacheBrowserTtlSeconds)
          : "",
      );
      setCacheQueryStringMode(
        applicationResult.application?.cacheQueryStringMode === "IGNORE_ALL"
          ? "IGNORE_ALL"
          : "INCLUDE_SORTED",
      );
      setCacheBypassPathPrefixes((applicationResult.application?.cacheBypassPathPrefixes ?? []).join("\n"));
      setCacheBypassQueryKeys((applicationResult.application?.cacheBypassQueryKeys ?? []).join("\n"));
      setHostnames(hostnameResult.hostnames);
      setOrigins(originResult.origins);
      setHealthSummary(healthSummaryResult.summary);
      setRecentHealthFailures(healthSummaryResult.recentFailures);
      setHealthHistoryOriginId((current) =>
        healthOriginsResult.origins.some((origin) => origin.id === current) ? current : "",
      );
      setSynchronization(syncResult.synchronization);
      setCacheStatus(cacheResult);
      setVersions(versionResult.versions);
      setHistory(historyResult.activations);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load the proxy application.");
    } finally {
      setLoading(false);
    }
  }, [applicationId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  useEffect(() => {
    if (!synchronization) return;
    if (["SYNCHRONIZED", "FAILED", "RUNTIME_UNAVAILABLE"].includes(synchronization.status)) return;
    let attempts = 0;
    const timer = window.setInterval(() => {
      attempts += 1;
      void apiRequest<{ synchronization: Synchronization }>(
        `/proxy-applications/${applicationId}/config/synchronization`,
      ).then((result) => {
        setSynchronization(result.synchronization);
      }).catch(() => undefined);
      if (attempts >= 10) window.clearInterval(timer);
    }, 2_000);
    return () => window.clearInterval(timer);
  }, [applicationId, synchronization?.status]);

  useEffect(() => {
    if (!cachePurge || cachePurge.status !== "PENDING") return;
    let requestInFlight = false;
    let timer = 0;
    const refresh = async (): Promise<void> => {
      if (requestInFlight) return;
      requestInFlight = true;
      try {
        const result = await apiRequest<{ purge: ProxyCachePurge }>(
          `/proxy-applications/${applicationId}/cache/purges/${cachePurge.id}`,
        );
        setCachePurge(result.purge);
        if (result.purge.status === "SUCCEEDED") {
          setNotice(
            `Runtime confirmed purge: ${result.purge.entriesRemoved ?? 0} entries removed.`,
          );
          const cacheResult = await apiRequest<ProxyCacheStatus>(
            `/proxy-applications/${applicationId}/cache/status`,
          );
          setCacheStatus(cacheResult);
        } else if (result.purge.status === "FAILED") {
          setError(`Cache purge failed: ${result.purge.errorCode ?? "runtime_failure"}.`);
        }
      } catch (reason) {
        window.clearInterval(timer);
        setError(
          reason instanceof Error
            ? reason.message
            : "Could not refresh cache purge status.",
        );
      } finally {
        requestInFlight = false;
      }
    };
    timer = window.setInterval(() => void refresh(), 2_000);
    return () => window.clearInterval(timer);
  }, [applicationId, cachePurge?.id, cachePurge?.status]);

  function cancelApplicationEdit() {
    const routingSettingsChanged = application !== null && (
      application.loadBalancingPolicy !== loadBalancingPolicy ||
      application.healthAwareRouting !== healthAwareRouting ||
      application.allowDegradedOrigins !== allowDegradedOrigins ||
      application.allowUnknownOrigins !== allowUnknownOrigins ||
      application.staleHealthPolicy !== staleHealthPolicy ||
      application.healthMaxStalenessMs !== Number(healthMaxStalenessMs) ||
      application.failoverEnabled !== failoverEnabled ||
      application.maxFailoverAttempts !== Number(maxFailoverAttempts) ||
      application.failoverTimeoutMs !== Number(failoverTimeoutMs)
    );
    if (
      application &&
      (routingSettingsChanged || proxyApplicationHasUnsavedChanges(
        application,
        {
          name: applicationName,
          slug: applicationSlug,
          description: applicationDescription,
        },
      )) &&
      !window.confirm("Discard unsaved application changes?")
    ) return;
    setApplicationName(application?.name ?? "");
    setApplicationSlug(application?.slug ?? "");
    setApplicationDescription(application?.description ?? "");
    setLoadBalancingPolicy(application?.loadBalancingPolicy ?? "ROUND_ROBIN");
    setHealthAwareRouting(application?.healthAwareRouting ?? true);
    setAllowDegradedOrigins(application?.allowDegradedOrigins ?? false);
    setAllowUnknownOrigins(application?.allowUnknownOrigins ?? false);
    setStaleHealthPolicy(application?.staleHealthPolicy ?? "EXCLUDE");
    setHealthMaxStalenessMs(String(application?.healthMaxStalenessMs ?? 900000));
    setFailoverEnabled(application?.failoverEnabled ?? true);
    setMaxFailoverAttempts(String(application?.maxFailoverAttempts ?? 3));
    setFailoverTimeoutMs(String(application?.failoverTimeoutMs ?? 10000));
    setCacheEnabled(application?.cacheEnabled ?? false);
    setCacheDefaultTtlSeconds(String(application?.cacheDefaultTtlSeconds ?? 60));
    setCacheMaxTtlSeconds(String(application?.cacheMaxTtlSeconds ?? 3600));
    setCacheBrowserTtlSeconds(
      application?.cacheBrowserTtlSeconds !== null &&
        application?.cacheBrowserTtlSeconds !== undefined
        ? String(application.cacheBrowserTtlSeconds)
        : "",
    );
    setCacheQueryStringMode(
      application?.cacheQueryStringMode === "IGNORE_ALL"
        ? "IGNORE_ALL"
        : "INCLUDE_SORTED",
    );
    setCacheBypassPathPrefixes((application?.cacheBypassPathPrefixes ?? []).join("\n"));
    setCacheBypassQueryKeys((application?.cacheBypassQueryKeys ?? []).join("\n"));
    setEditingApplication(false);
  }

  async function saveApplication(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const stalenessMs = Number(healthMaxStalenessMs);
    const attemptLimit = Number(maxFailoverAttempts);
    const timeoutBudgetMs = Number(failoverTimeoutMs);
    const defaultTtl = Number(cacheDefaultTtlSeconds);
    const maximumTtl = Number(cacheMaxTtlSeconds);
    const browserTtlTrimmed = cacheBrowserTtlSeconds.trim();
    const browserTtl = browserTtlTrimmed === "" ? null : Number(browserTtlTrimmed);
    if (
      browserTtl !== null &&
      (!Number.isInteger(browserTtl) || browserTtl < 0 || browserTtl > 31_536_000)
    ) {
      setError("Browser cache TTL must be blank or a whole number between 0 and 31536000.");
      return;
    }
    const bypassPathPrefixes = cacheBypassPathPrefixes
      .split("\n")
      .map((value) => value.trim())
      .filter(Boolean);
    const bypassQueryKeys = cacheBypassQueryKeys
      .split("\n")
      .map((value) => value.trim())
      .filter(Boolean);
    if (
      !Number.isInteger(stalenessMs) || stalenessMs < 30_000 || stalenessMs > 86_400_000 ||
      !Number.isInteger(attemptLimit) || attemptLimit < 1 || attemptLimit > 5 ||
      !Number.isInteger(timeoutBudgetMs) || timeoutBudgetMs < 250 || timeoutBudgetMs > 120_000 ||
      !Number.isInteger(defaultTtl) || defaultTtl < 1 || defaultTtl > 31_536_000 ||
      !Number.isInteger(maximumTtl) || maximumTtl < defaultTtl || maximumTtl > 31_536_000 ||
      new Set(bypassPathPrefixes).size !== bypassPathPrefixes.length ||
      new Set(bypassQueryKeys).size !== bypassQueryKeys.length
    ) {
      setError("Check health, failover, cache TTL, and unique cache bypass rule limits.");
      return;
    }
    setSubmitting("application");
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}`,
        apiJson("PATCH", {
          name: applicationName,
          slug: applicationSlug,
          description: applicationDescription || null,
          loadBalancingPolicy,
          healthAwareRouting,
          allowDegradedOrigins,
          allowUnknownOrigins,
          staleHealthPolicy,
          healthMaxStalenessMs: stalenessMs,
          failoverEnabled,
          maxFailoverAttempts: attemptLimit,
          failoverTimeoutMs: timeoutBudgetMs,
          cacheEnabled,
          cacheDefaultTtlSeconds: defaultTtl,
          cacheMaxTtlSeconds: maximumTtl,
          cacheBrowserTtlSeconds: browserTtl,
          cacheQueryStringMode,
          cacheBypassPathPrefixes: bypassPathPrefixes,
          cacheBypassQueryKeys: bypassQueryKeys,
        }),
      );
      setEditingApplication(false);
      setNotice("Desired application and cache settings saved. Preview, create, and activate a configuration version to apply them.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update the proxy application.");
    } finally {
      setSubmitting("");
    }
  }

  function beginHostnameEdit(hostname: ProxyHostname) {
    setEditingHostnameId(hostname.id);
    setEditingHostname(hostname.hostname);
    setEditingHostnameEnabled(hostname.enabled);
  }

  function cancelHostnameEdit(confirmDiscard: boolean | unknown = true) {
    if (confirmDiscard && editingHostnameId && !window.confirm("Discard unsaved hostname changes?")) return;
    setEditingHostnameId("");
    setEditingHostname("");
    setEditingHostnameEnabled(false);
  }

  async function saveHostname(event: FormEvent<HTMLFormElement>, hostname: ProxyHostname) {
    event.preventDefault();
    setSubmitting(hostname.id);
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/hostnames/${hostname.id}`,
        apiJson("PATCH", {
          hostname: editingHostname,
          enabled: editingHostnameEnabled,
        }),
      );
      cancelHostnameEdit(false);
      setNotice("Hostname settings saved. Create and activate a new configuration version to change the runtime.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update the hostname.");
    } finally {
      setSubmitting("");
    }
  }

  async function addHostname(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting("hostname");
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/hostnames`,
        apiJson("POST", { hostname: hostnameName }),
      );
      setHostnameName("");
      setNotice("Hostname added. It remains pending until backend verification marks it verified.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not add the hostname.");
    } finally {
      setSubmitting("");
    }
  }

  async function removeHostname(hostname: ProxyHostname) {
    if (!window.confirm(`Remove ${hostname.hostname} from this application?`)) return;
    setSubmitting(hostname.id);
    setError("");
    try {
      await apiRequest(`/proxy-applications/${applicationId}/hostnames/${hostname.id}`, apiJson("DELETE"));
      setNotice("Hostname removed.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not remove the hostname.");
    } finally {
      setSubmitting("");
    }
  }

  async function submitOrigin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const priority = Number(originPriority);
    const weight = Number(originWeight);
    if (
      !Number.isInteger(priority) || priority < 0 || priority > 1000 ||
      !Number.isInteger(weight) || weight < 1 || weight > 1000
    ) {
      setError("Priority must be 0–1000 and weight must be 1–1000.");
      return;
    }
    setSubmitting("origin");
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/origins`,
        apiJson("POST", {
          originHostname,
          originPort: Number(originPort),
          protocol: originProtocol,
          priority,
          weight,
          enabled: true,
          tlsVerification,
          requestTimeoutMs: Number(requestTimeoutMs),
          originBasePath: originBasePath || "",
          ...(secretReference ? { secretReference } : {}),
        }),
      );
      setOriginHostname("");
      setOriginPort("443");
      setOriginPriority("100");
      setOriginWeight("100");
      setRequestTimeoutMs("60000");
      setOriginBasePath("");
      setSecretReference("");
      setNotice("Origin added with server-side validation.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not add the origin.");
    } finally {
      setSubmitting("");
    }
  }

  async function removeOrigin(origin: ProxyOrigin) {
    if (!window.confirm(`Remove origin ${origin.originHostname}:${origin.originPort}?`)) return;
    setSubmitting(origin.id);
    setError("");
    try {
      await apiRequest(`/proxy-applications/${applicationId}/origins/${origin.id}`, apiJson("DELETE"));
      setNotice("Origin removed.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not remove the origin.");
    } finally {
      setSubmitting("");
    }
  }

  async function saveHealthConfiguration(
    event: FormEvent<HTMLFormElement>,
    origin: ProxyOrigin,
  ) {
    event.preventDefault();
    const formData = new FormData(event.currentTarget);
    const statusCodeText = String(formData.get("expectedStatusCodes") ?? "");
    const statusCodes = statusCodeText.split(",").map((value) => value.trim());
    if (
      statusCodes.length < 1 ||
      statusCodes.length > 10 ||
      statusCodes.some((value) => !/^[0-9]{3}$/.test(value)) ||
      new Set(statusCodes).size !== statusCodes.length
    ) {
      setError("Enter 1–10 unique HTTP status codes separated by commas.");
      return;
    }
    const monitoringEnabled = formData.get("monitoringEnabled") === "true";
    if (origin.monitoringEnabled && !monitoringEnabled &&
      !window.confirm("Disable monitoring for this origin? Its monitoring history will be retained.")) return;
    setSubmitting(`health-${origin.id}`);
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/origins/${origin.id}/health`,
        apiJson("PATCH", {
          monitoringEnabled,
          monitorIntervalMs: Number(formData.get("monitorIntervalMs")),
          monitorTimeoutMs: Number(formData.get("monitorTimeoutMs")),
          healthCheckPath: String(formData.get("healthCheckPath") ?? ""),
          expectedStatusCodes: statusCodes.map(Number),
          failureThreshold: Number(formData.get("failureThreshold")),
          recoveryThreshold: Number(formData.get("recoveryThreshold")),
        }),
      );
      setNotice("Origin monitoring settings saved. A new check is scheduled only when monitoring is enabled.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update origin monitoring.");
    } finally {
      setSubmitting("");
    }
  }

  async function triggerOriginHealthCheck(origin: ProxyOrigin) {
    setSubmitting(`health-check-${origin.id}`);
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/origins/${origin.id}/health/check`,
        apiJson("POST"),
      );
      setNotice("Manual health check queued. The displayed status changes only after the worker records a completed check.");
      window.setTimeout(() => void loadData(), 2_500);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not queue a manual health check.");
    } finally {
      setSubmitting("");
    }
  }

  async function loadOriginHealthHistory(origin: ProxyOrigin, cursor?: string) {
    setHealthHistoryLoading(true);
    setError("");
    try {
      const query = new URLSearchParams({ limit: "20" });
      if (cursor) query.set("cursor", cursor);
      const result = await apiRequest<{
        attempts: OriginHealthAttempt[];
        pagination: { nextCursor: string | null };
      }>(`/proxy-applications/${applicationId}/origins/${origin.id}/health/history?${query}`);
      setHealthHistoryOriginId(origin.id);
      setHealthAttempts((current) => cursor ? [...current, ...result.attempts] : result.attempts);
      setHealthHistoryCursor(result.pagination.nextCursor);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load origin health history.");
    } finally {
      setHealthHistoryLoading(false);
    }
  }

  function beginOriginEdit(origin: ProxyOrigin) {
    setEditingOriginId(origin.id);
    setEditingOriginHostname(origin.originHostname);
    setEditingOriginPort(String(origin.originPort));
    setEditingOriginProtocol(origin.protocol);
    setEditingOriginPriority(String(origin.priority));
    setEditingOriginWeight(String(origin.weight));
    setEditingOriginEnabled(origin.enabled);
    setEditingTlsVerification(origin.tlsVerification);
    setEditingConnectTimeout(String(origin.connectTimeoutMs));
    setEditingResponseTimeout(String(origin.responseTimeoutMs));
    setEditingRequestTimeout(String(origin.requestTimeoutMs));
    setEditingOriginBasePath(origin.originBasePath);
    setEditingSecretReference("");
  }

  function cancelOriginEdit(confirmDiscard: boolean | unknown = true) {
    if (confirmDiscard && editingOriginId && !window.confirm("Discard unsaved origin changes?")) return;
    setEditingOriginId("");
    setEditingOriginHostname("");
    setEditingOriginPort("443");
    setEditingOriginProtocol("HTTPS");
    setEditingOriginPriority("100");
    setEditingOriginWeight("100");
    setEditingOriginEnabled(true);
    setEditingTlsVerification(true);
    setEditingConnectTimeout("5000");
    setEditingResponseTimeout("30000");
    setEditingRequestTimeout("60000");
    setEditingOriginBasePath("");
    setEditingSecretReference("");
  }

  async function saveOrigin(event: FormEvent<HTMLFormElement>, origin: ProxyOrigin) {
    event.preventDefault();
    if (!proxyHttpsTlsIsValid(editingOriginProtocol, editingTlsVerification)) {
      setError("HTTPS origins require TLS verification.");
      return;
    }
    const priority = Number(editingOriginPriority);
    const weight = Number(editingOriginWeight);
    if (
      !Number.isInteger(priority) || priority < 0 || priority > 1000 ||
      !Number.isInteger(weight) || weight < 1 || weight > 1000
    ) {
      setError("Priority must be 0–1000 and weight must be 1–1000.");
      return;
    }
    setSubmitting(origin.id);
    setError("");
    setNotice("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/origins/${origin.id}`,
        apiJson("PATCH", {
          originHostname: editingOriginHostname,
          originPort: Number(editingOriginPort),
          protocol: editingOriginProtocol,
          priority,
          weight,
          enabled: editingOriginEnabled,
          tlsVerification: editingTlsVerification,
          connectTimeoutMs: Number(editingConnectTimeout),
          responseTimeoutMs: Number(editingResponseTimeout),
          requestTimeoutMs: Number(editingRequestTimeout),
          originBasePath: editingOriginBasePath,
          ...(editingSecretReference ? { secretReference: editingSecretReference } : {}),
        }),
      );
      cancelOriginEdit(false);
      setNotice("Origin settings saved. Create and activate a new configuration version to change the runtime.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not update the origin.");
    } finally {
      setSubmitting("");
    }
  }

  async function previewConfiguration() {
    setSubmitting("preview");
    setError("");
    setNotice("");
    try {
      const result = await apiRequest<ConfigurationPreview>(
        `/proxy-applications/${applicationId}/config/preview`,
        apiJson("POST"),
      );
      setPreview(result);
      setNotice("Configuration preview generated. It has not activated or changed the runtime.");
    } catch (reason) {
      setPreview(null);
      setError(reason instanceof Error ? reason.message : "Configuration preview failed validation.");
    } finally {
      setSubmitting("");
    }
  }

  async function createVersion() {
    setSubmitting("version");
    setError("");
    try {
      const result = await apiRequest<{ version: ConfigurationVersion }>(
        `/proxy-applications/${applicationId}/config/versions`,
        apiJson("POST"),
      );
      setNotice(`Configuration version v${result.version.version} created.`);
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not create a configuration version.");
    } finally {
      setSubmitting("");
    }
  }

  async function activateVersion(version: ConfigurationVersion) {
    if (!window.confirm(`Activate configuration version v${version.version}? Runtime synchronization will happen separately.`)) return;
    setSubmitting(version.id);
    setError("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/config/activate`,
        apiJson("POST", { configurationVersionId: version.id }),
      );
      setNotice(`Control-plane activation succeeded. Runtime synchronization is now reported separately.`);
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Configuration activation failed.");
    } finally {
      setSubmitting("");
    }
  }

  async function retrySynchronization() {
    setSubmitting("retry");
    setError("");
    try {
      await apiRequest(
        `/proxy-applications/${applicationId}/config/synchronization/retry`,
        apiJson("POST"),
      );
      setNotice("Synchronization retry requested.");
      await loadData();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not retry runtime synchronization.");
    } finally {
      setSubmitting("");
    }
  }

  async function submitCachePurge(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const targetDescription = cachePurgeScope === "APPLICATION"
      ? "every cached response for this application"
      : cachePurgeScope === "PREFIX"
        ? `cached responses matching ${cachePurgePrefix.trim()} on ${cachePurgeHostname.trim()}`
        : `every cached response for ${cachePurgeHostname.trim()}`;
    if (
      cachePurgeScope !== "URL" &&
      !window.confirm(`Confirm purge of ${targetDescription}?`)
    ) return;
    const body = cachePurgeScope === "URL"
      ? { scope: "URL" as const, url: cachePurgeUrl.trim() }
      : cachePurgeScope === "PREFIX"
        ? {
          scope: "PREFIX" as const,
          hostname: cachePurgeHostname.trim(),
          pathPrefix: cachePurgePrefix.trim(),
        }
        : cachePurgeScope === "HOSTNAME"
          ? { scope: "HOSTNAME" as const, hostname: cachePurgeHostname.trim() }
          : { scope: "APPLICATION" as const };
    setSubmitting("cache-purge");
    setError("");
    setNotice("");
    try {
      const result = await apiRequest<{ purge: ProxyCachePurge }>(
        `/proxy-applications/${applicationId}/cache/purges`,
        apiJson("POST", body),
      );
      setCachePurge(result.purge);
      setNotice(
        result.purge.status === "PENDING"
          ? "Purge queued. Success is reported only after the runtime confirms deletion."
          : `Purge ${result.purge.status.toLowerCase()}.`,
      );
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not request the cache purge.");
    } finally {
      setSubmitting("");
    }
  }

  async function refreshCachePurgeStatus() {
    if (!cachePurge) return;
    setSubmitting("cache-purge-status");
    setError("");
    try {
      const result = await apiRequest<{ purge: ProxyCachePurge }>(
        `/proxy-applications/${applicationId}/cache/purges/${cachePurge.id}`,
      );
      setCachePurge(result.purge);
      if (result.purge.status === "SUCCEEDED") {
        const cacheResult = await apiRequest<ProxyCacheStatus>(
          `/proxy-applications/${applicationId}/cache/status`,
        );
        setCacheStatus(cacheResult);
      }
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not refresh cache purge status.");
    } finally {
      setSubmitting("");
    }
  }

  if (loading) {
    return (
      <div className="dashboard-page">
        <p role="status">Loading proxy application…</p>
      </div>
    );
  }

  if (!application) {
    return (
      <div className="dashboard-page">
        <Link className="button button--outline button--small" href="/dashboard/proxy">Back to Proxy</Link>
        {error && <p className="form-alert" role="alert">{error}</p>}
      </div>
    );
  }

  const mismatch = !proxyDesiredMatchesRuntime(
    synchronization?.desired?.version,
    synchronization?.runtime.version,
    synchronization?.desired?.hash,
    synchronization?.runtime.hash,
  ) || Boolean(
    synchronization &&
    (
      synchronization.runtimeHealth !== "SYNCHRONIZED" ||
      synchronization.desiredManifestHash === null ||
      synchronization.desiredManifestHash !== synchronization.runtimeManifestHash
    ),
  );

  return (
    <div className="dashboard-page">
      <div className="dashboard-page__heading proxy-title">
        <div>
          <p className="eyebrow">PROXY APPLICATION</p>
          <h1>{application.name}</h1>
          <p><code>{application.slug}</code> · <code>{application.id}</code></p>
        </div>
        <span className="dashboard-badge">{application.status}</span>
      </div>
      <Link className="button button--outline button--small proxy-back" href="/dashboard/proxy">Back to applications</Link>
      {error && <p className="form-alert" role="alert">{error}</p>}
      {notice && <p className="form-success" role="status">{notice}</p>}

      <section className="dashboard-card">
        <div className="dashboard-card__heading">
          <div>
            <h2>Origin health monitoring</h2>
            <p className="dashboard-note">Health checks are independent of proxy traffic and do not change runtime routing or synchronization.</p>
          </div>
          <button
            className="button button--outline button--small"
            type="button"
            onClick={() => void loadData()}
            disabled={loading}
          >
            {loading ? "Refreshing…" : "Refresh"}
          </button>
        </div>
        {healthSummary ? (
          <div className="proxy-health-summary">
            <div className="proxy-health-stat"><span>Total configured origins</span><strong>{healthSummary.totalOrigins}</strong></div>
            <div className="proxy-health-stat proxy-health-stat--healthy"><span>Healthy</span><strong>{healthSummary.healthy}</strong></div>
            <div className="proxy-health-stat proxy-health-stat--degraded"><span>Degraded</span><strong>{healthSummary.degraded}</strong></div>
            <div className="proxy-health-stat proxy-health-stat--unhealthy"><span>Unhealthy</span><strong>{healthSummary.unhealthy}</strong></div>
            <div className="proxy-health-stat"><span>Unknown</span><strong>{healthSummary.unknown}</strong></div>
            <div className="proxy-health-stat"><span>Monitoring disabled</span><strong>{healthSummary.disabled}</strong></div>
          </div>
        ) : (
          <p role="status">Origin health summary is unavailable.</p>
        )}
        <h3 className="proxy-health-subheading">Recent monitoring failures (24 hours)</h3>
        {recentHealthFailures.length === 0 ? (
          <div className="dashboard-empty"><p>No recorded origin monitoring failures in the last 24 hours.</p></div>
        ) : (
          <div className="dashboard-table-wrap">
            <table className="dashboard-table proxy-table">
              <thead><tr><th>Origin</th><th>Result</th><th>Reason</th><th>Response time</th><th>Attempt</th><th>Time</th></tr></thead>
              <tbody>{recentHealthFailures.map((failure) => (
                <tr key={failure.id}>
                  <td><code>{failure.origin.protocol.toLowerCase()}://{failure.origin.originHostname}:{failure.origin.originPort}</code></td>
                  <td>{failure.outcome}{failure.httpStatusCode ? ` (${failure.httpStatusCode})` : ""}</td>
                  <td>{failure.safeErrorSummary ?? failure.failureCategory ?? "Check failed"}</td>
                  <td>{failure.responseTimeMs} ms</td>
                  <td>{failure.attemptType}</td>
                  <td>{new Date(failure.createdAt).toLocaleString()}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </section>

      <section className="dashboard-card">
        <div className="dashboard-card__heading">
          <h2>Application settings</h2>
          {canManage && !editingApplication && application.status !== "ARCHIVED" && (
            <button className="button button--outline button--small" type="button" onClick={() => setEditingApplication(true)}>
              Edit
            </button>
          )}
        </div>
        {canManage && editingApplication ? (
            <form className="dashboard-form" onSubmit={saveApplication}>
              <label>
                Name
                <input value={applicationName} onChange={(event) => setApplicationName(event.target.value)} required />
              </label>
              <label>
                Slug
                <input value={applicationSlug} onChange={(event) => setApplicationSlug(event.target.value.toLowerCase())} pattern="[a-z0-9](?:[a-z0-9]|-(?:[a-z0-9]|-)*[a-z0-9])*" required />
              </label>
              <label>
                Description
                <textarea value={applicationDescription} onChange={(event) => setApplicationDescription(event.target.value)} />
              </label>
              <label>
                Load-balancing policy
                <select value={loadBalancingPolicy} onChange={(event) => setLoadBalancingPolicy(event.target.value as ActiveRoutingSettings["loadBalancingPolicy"])}>
                  <option value="ROUND_ROBIN">Round robin</option>
                  <option value="WEIGHTED_ROUND_ROBIN">Weighted round robin</option>
                  <option value="PRIORITY">Priority</option>
                </select>
              </label>
              <label>
                Health-aware routing
                <select value={healthAwareRouting ? "true" : "false"} onChange={(event) => setHealthAwareRouting(event.target.value === "true")}>
                  <option value="true">Enabled (conservative)</option>
                  <option value="false">Disabled</option>
                </select>
              </label>
              <label>
                Allow degraded origins
                <select value={allowDegradedOrigins ? "true" : "false"} onChange={(event) => setAllowDegradedOrigins(event.target.value === "true")}>
                  <option value="false">No</option>
                  <option value="true">Yes</option>
                </select>
              </label>
              <label>
                Allow unknown health
                <select value={allowUnknownOrigins ? "true" : "false"} onChange={(event) => setAllowUnknownOrigins(event.target.value === "true")}>
                  <option value="false">No</option>
                  <option value="true">Yes</option>
                </select>
              </label>
              <label>
                Stale health evidence
                <select value={staleHealthPolicy} onChange={(event) => setStaleHealthPolicy(event.target.value as "EXCLUDE" | "ALLOW")}>
                  <option value="EXCLUDE">Exclude</option>
                  <option value="ALLOW">Allow (only otherwise eligible states)</option>
                </select>
              </label>
              <label>
                Maximum health age (milliseconds)
                <input type="number" min="30000" max="86400000" step="1" value={healthMaxStalenessMs} onChange={(event) => setHealthMaxStalenessMs(event.target.value)} required />
              </label>
              <p className="dashboard-note">Health-aware routing excludes origins without enabled monitoring evidence. Configure and run origin checks, or explicitly disable health-aware routing; this setting does not start monitoring jobs.</p>
              <label>
                Failover
                <select value={failoverEnabled ? "true" : "false"} onChange={(event) => setFailoverEnabled(event.target.value === "true")}>
                  <option value="true">Enabled</option>
                  <option value="false">Disabled</option>
                </select>
              </label>
              <label>
                Maximum origin attempts
                <input type="number" min="1" max="5" step="1" value={maxFailoverAttempts} onChange={(event) => setMaxFailoverAttempts(event.target.value)} required />
              </label>
              <label>
                Failover timeout budget (milliseconds)
                <input type="number" min="250" max="120000" step="1" value={failoverTimeoutMs} onChange={(event) => setFailoverTimeoutMs(event.target.value)} required />
              </label>
              <label>
                Response caching
                <select value={cacheEnabled ? "true" : "false"} onChange={(event) => setCacheEnabled(event.target.value === "true")}>
                  <option value="false">Disabled</option>
                  <option value="true">Enabled</option>
                </select>
              </label>
              <label>
                Default cache TTL (seconds)
                <input type="number" min="1" max="31536000" step="1" value={cacheDefaultTtlSeconds} onChange={(event) => setCacheDefaultTtlSeconds(event.target.value)} required />
              </label>
              <label>
                Maximum cache TTL (seconds)
                <input type="number" min="1" max="31536000" step="1" value={cacheMaxTtlSeconds} onChange={(event) => setCacheMaxTtlSeconds(event.target.value)} required />
              </label>
              <label>
                Browser cache TTL override (seconds, optional)
                <input type="number" min="0" max="31536000" step="1" value={cacheBrowserTtlSeconds} onChange={(event) => setCacheBrowserTtlSeconds(event.target.value)} placeholder="Respect origin Cache-Control" />
              </label>
              <label>
                Query-string cache key mode
                <select value={cacheQueryStringMode} onChange={(event) => setCacheQueryStringMode(event.target.value as "INCLUDE_SORTED" | "IGNORE_ALL")}>
                  <option value="INCLUDE_SORTED">Include sorted query parameters</option>
                  <option value="IGNORE_ALL">Ignore all query parameters</option>
                </select>
              </label>
              <label>
                Cache-bypass path prefixes (one per line)
                <textarea value={cacheBypassPathPrefixes} onChange={(event) => setCacheBypassPathPrefixes(event.target.value)} rows={3} placeholder="/account&#10;/api/private" />
              </label>
              <label>
                Cache-bypass query keys (one per line)
                <textarea value={cacheBypassQueryKeys} onChange={(event) => setCacheBypassQueryKeys(event.target.value)} rows={3} placeholder="preview&#10;token" />
              </label>
              <p className="dashboard-note">Authorization and cookie requests, sensitive responses, unsafe methods, and private/no-store responses always bypass cache. Origin freshness directives are respected and capped by the maximum TTL. Settings reach the proxy only after configuration activation and runtime acknowledgement.</p>
              <p className="dashboard-note">Least-connections is not supported. Desired settings become active only after preview, version creation, and activation.</p>
              <div className="proxy-edit-actions">
                <button className="button button--primary" type="submit" disabled={submitting === "application"}>
                  {submitting === "application" ? "Saving…" : "Save"}
                </button>
                <button className="button button--outline" type="button" onClick={cancelApplicationEdit} disabled={submitting === "application"}>
                  Cancel
                </button>
              </div>
            </form>
        ) : (
            <dl className="dashboard-details">
              <div><dt>Name</dt><dd>{application.name}</dd></div>
              <div><dt>Slug</dt><dd><code>{application.slug}</code></dd></div>
              <div><dt>Description</dt><dd>{application.description || "None"}</dd></div>
              <div><dt>Desired load-balancing policy</dt><dd>{loadBalancingPolicy.replaceAll("_", " ")}</dd></div>
              <div><dt>Acknowledged runtime policy</dt><dd>{activeVersionAcknowledged ? activeRoutingSettings?.loadBalancingPolicy.replaceAll("_", " ") ?? "Unknown" : application.activeConfigurationVersion ? "Unknown (runtime not acknowledged)" : "No active configuration"}</dd></div>
              <div><dt>Desired health-aware routing</dt><dd>{healthAwareRouting ? "Enabled" : "Disabled"}</dd></div>
              <div><dt>Acknowledged health-aware routing</dt><dd>{activeVersionAcknowledged && activeRoutingSettings ? activeRoutingSettings.healthAwareRouting ? "Enabled" : "Disabled" : "Unknown"}</dd></div>
              <div><dt>Desired failover</dt><dd>{failoverEnabled ? `Enabled · up to ${maxFailoverAttempts} attempts` : "Disabled"}</dd></div>
              <div><dt>Acknowledged failover</dt><dd>{activeVersionAcknowledged && activeRoutingSettings ? activeRoutingSettings.failoverEnabled ? `Enabled · up to ${activeRoutingSettings.maxFailoverAttempts} attempts` : "Disabled" : "Unknown"}</dd></div>
              <div><dt>Desired response cache</dt><dd>{application.cacheEnabled ? `Enabled · default ${application.cacheDefaultTtlSeconds}s · max ${application.cacheMaxTtlSeconds}s` : "Disabled"}</dd></div>
              <div><dt>Cache bypass rules</dt><dd>{application.cacheBypassPathPrefixes.length + application.cacheBypassQueryKeys.length} configured</dd></div>
              <div><dt>Active config version</dt><dd>{application.activeConfigurationVersion ? `v${application.activeConfigurationVersion.version}` : "None"}</dd></div>
              <div><dt>Updated</dt><dd>{new Date(application.updatedAt).toLocaleString()}</dd></div>
            </dl>
        )}
      </section>

      <section className="dashboard-card proxy-runtime-card">
        <div className="dashboard-card__heading">
          <h2>Runtime synchronization</h2>
          <span className={`dashboard-badge proxy-status--${synchronization?.status?.toLowerCase() ?? "unknown"}`}>
            {proxyStatusLabel(synchronization?.status)}
          </span>
        </div>
        {synchronization ? (
          <>
            {synchronization.errorCode === "runtime_sync_not_configured" && (
              <p className="dashboard-note">Runtime synchronization is not configured. Set the same private <code>PROXY_SYNC_DIR</code> for the API worker and proxy process to enable it.</p>
            )}
            {mismatch && (
              <p className="dashboard-note dashboard-note--warning">Desired configuration and acknowledged runtime configuration do not match.</p>
            )}
            <dl className="dashboard-details">
              <div><dt>Desired version</dt><dd>{synchronization.desired ? `v${synchronization.desired.version}` : "None"}</dd></div>
              <div><dt>Desired hash</dt><dd><code>{synchronization.desired?.hash ?? "None"}</code></dd></div>
              <div><dt>Actual runtime version</dt><dd>{synchronization.runtime.version ? `v${synchronization.runtime.version}` : "Unknown"}</dd></div>
              <div><dt>Actual runtime hash</dt><dd><code>{synchronization.runtime.hash ?? "Unknown"}</code></dd></div>
              <div><dt>Runtime generation</dt><dd>{synchronization.runtimeGeneration}</dd></div>
              <div><dt>Last attempt</dt><dd>{synchronization.lastAttemptAt ? new Date(synchronization.lastAttemptAt).toLocaleString() : "Never"}</dd></div>
              <div><dt>Last success</dt><dd>{synchronization.lastSuccessAt ? new Date(synchronization.lastSuccessAt).toLocaleString() : "Never"}</dd></div>
              <div><dt>Next retry</dt><dd>{synchronization.nextRetryAt ? new Date(synchronization.nextRetryAt).toLocaleString() : "None"}</dd></div>
              <div><dt>Retry count</dt><dd>{synchronization.attempts}</dd></div>
              <div><dt>Failure reason</dt><dd>{synchronization.errorCode ?? "None"}</dd></div>
            </dl>
            {canActivate && (
              <button
                className="button button--outline"
                type="button"
                onClick={() => void retrySynchronization()}
                disabled={submitting === "retry" || synchronization.errorCode === "runtime_sync_not_configured"}
              >
                {submitting === "retry" ? "Requesting…" : "Retry synchronization"}
              </button>
            )}
          </>
        ) : (
          <p role="status">Runtime status is unavailable.</p>
        )}
      </section>

      <section className="dashboard-card proxy-runtime-card">
        <div className="dashboard-card__heading">
          <div>
            <h2>Response cache and purge</h2>
            <p className="dashboard-note">Usage and active settings come from the proxy runtime acknowledgement, not from desired configuration.</p>
          </div>
          <button
            className="button button--outline button--small"
            type="button"
            onClick={() => void loadData()}
            disabled={loading}
          >
            {loading ? "Refreshing…" : "Refresh"}
          </button>
        </div>
        {cacheStatus ? (
          <>
            <dl className="dashboard-details">
              <div><dt>Desired cache</dt><dd>{cacheStatus.desired.enabled ? `Enabled · ${cacheStatus.desired.defaultTtlSeconds}s default · ${cacheStatus.desired.maxTtlSeconds}s maximum` : "Disabled"}</dd></div>
              <div><dt>Active configuration</dt><dd>{cacheStatus.activeConfiguration ? `v${cacheStatus.activeConfiguration.version} · ${cacheStatus.activeConfiguration.cache?.enabled ? "enabled" : "disabled"}` : "None"}</dd></div>
              <div><dt>Runtime cache</dt><dd>{cacheStatus.runtime.synchronized ? cacheStatus.runtime.cache?.enabled ? "Synchronized and enabled" : "Synchronized and disabled" : cacheStatus.runtime.available ? "Runtime configuration mismatch" : "Runtime unavailable"}</dd></div>
              <div><dt>Runtime version / hash</dt><dd>{cacheStatus.runtime.version ? `v${cacheStatus.runtime.version} · ${cacheStatus.runtime.hash}` : "Unknown"}</dd></div>
              <div><dt>Cache storage</dt><dd>{cacheStatus.runtime.storageAvailable === true ? "Available" : cacheStatus.runtime.storageAvailable === false ? "Not configured" : "Unknown"}</dd></div>
            </dl>
            {cacheStatus.runtime.storageAvailable === false &&
              cacheStatus.runtime.synchronized &&
              cacheStatus.runtime.cache?.enabled && (
                <p className="dashboard-note dashboard-note--warning">The proxy has no local cache storage configured; cache requests bypass storage. Configure private <code>PROXY_CACHE_DIR</code> on the proxy process.</p>
              )}
            {cacheStatus.runtime.errorCode && (
              <p className="dashboard-note dashboard-note--warning">Runtime status: <code>{cacheStatus.runtime.errorCode}</code></p>
            )}
            {cacheStatus.runtime.metrics ? (
              <div className="proxy-health-summary">
                <div className="proxy-health-stat"><span>Entries</span><strong>{cacheStatus.runtime.metrics.entries.toLocaleString()}</strong></div>
                <div className="proxy-health-stat"><span>Stored / capacity bytes</span><strong>{cacheStatus.runtime.metrics.bytes.toLocaleString()} / {cacheStatus.runtime.metrics.maximumBytes.toLocaleString()}</strong></div>
                <div className="proxy-health-stat"><span>Maximum object bytes</span><strong>{cacheStatus.runtime.metrics.maximumObjectBytes.toLocaleString()}</strong></div>
                <div className="proxy-health-stat"><span>Hits</span><strong>{cacheStatus.runtime.metrics.hits.toLocaleString()}</strong></div>
                <div className="proxy-health-stat"><span>Misses</span><strong>{cacheStatus.runtime.metrics.misses.toLocaleString()}</strong></div>
                <div className="proxy-health-stat"><span>Bypasses</span><strong>{cacheStatus.runtime.metrics.bypasses.toLocaleString()}</strong></div>
                <div className="proxy-health-stat"><span>Expired</span><strong>{cacheStatus.runtime.metrics.expired.toLocaleString()}</strong></div>
                <div className="proxy-health-stat"><span>Evictions</span><strong>{cacheStatus.runtime.metrics.evictions.toLocaleString()}</strong></div>
                <div className="proxy-health-stat"><span>Storage errors</span><strong>{cacheStatus.runtime.metrics.storageErrors.toLocaleString()}</strong></div>
              </div>
            ) : (
              <p className="dashboard-note">Live cache metrics are unavailable until a fresh acknowledgement matches the active configuration.</p>
            )}
          </>
        ) : (
          <p role="status">Cache runtime status is unavailable.</p>
        )}

        {canManage && (
          <form className="dashboard-form proxy-cache-purge-form" onSubmit={submitCachePurge}>
            <label>
              Purge scope
              <select value={cachePurgeScope} onChange={(event) => setCachePurgeScope(event.target.value as typeof cachePurgeScope)}>
                <option value="URL">Exact URL</option>
                <option value="PREFIX">Path prefix</option>
                <option value="HOSTNAME">Hostname</option>
                <option value="APPLICATION">Entire application</option>
              </select>
            </label>
            {cachePurgeScope === "URL" ? (
              <label>
                Exact URL
                <input type="url" value={cachePurgeUrl} onChange={(event) => setCachePurgeUrl(event.target.value)} placeholder="https://app.example.test/path?key=value" required />
              </label>
            ) : cachePurgeScope === "PREFIX" ? (
              <>
                <label>
                  Application hostname
                  <select value={cachePurgeHostname} onChange={(event) => setCachePurgeHostname(event.target.value)} required>
                    <option value="">Select a hostname</option>
                    {hostnames.filter((hostname) => hostname.status !== "REMOVED").map((hostname) => (
                      <option key={hostname.id} value={hostname.hostname}>{hostname.hostname}</option>
                    ))}
                  </select>
                </label>
                <label>
                  Path prefix
                  <input type="text" value={cachePurgePrefix} onChange={(event) => setCachePurgePrefix(event.target.value)} placeholder="/assets" required />
                </label>
              </>
            ) : cachePurgeScope === "HOSTNAME" ? (
              <label>
                Application hostname
                <select value={cachePurgeHostname} onChange={(event) => setCachePurgeHostname(event.target.value)} required>
                  <option value="">Select a hostname</option>
                  {hostnames.filter((hostname) => hostname.status !== "REMOVED").map((hostname) => (
                    <option key={hostname.id} value={hostname.hostname}>{hostname.hostname}</option>
                  ))}
                </select>
              </label>
            ) : (
              <p className="dashboard-note">This removes every cache entry belonging to the application.</p>
            )}
            <button className="button button--outline" type="submit" disabled={submitting === "cache-purge"}>
              {submitting === "cache-purge" ? "Requesting…" : "Request purge"}
            </button>
          </form>
        )}
        {cachePurge && (
          <div className="proxy-cache-purge-status" role="status">
            <dl className="dashboard-details">
              <div><dt>Latest purge</dt><dd>{cachePurge.scope} · {cachePurge.status}</dd></div>
              <div><dt>Entries deleted</dt><dd>{cachePurge.entriesRemoved ?? "Awaiting runtime"}</dd></div>
              <div><dt>Bytes deleted</dt><dd>{cachePurge.bytesRemoved ?? "Awaiting runtime"}</dd></div>
              {cachePurge.errorCode && <div><dt>Failure reason</dt><dd><code>{cachePurge.errorCode}</code></dd></div>}
            </dl>
            {cachePurge.status !== "PENDING" && (
              <button
                className="button button--outline button--small"
                type="button"
                onClick={() => void refreshCachePurgeStatus()}
                disabled={submitting === "cache-purge-status"}
              >
                {submitting === "cache-purge-status" ? "Refreshing…" : "Refresh purge status"}
              </button>
            )}
          </div>
        )}
      </section>

      <div className="proxy-two-column">
        <section className="dashboard-card">
          <div className="dashboard-card__heading"><h2>Hostnames</h2></div>
          {canManage && (
            <form className="dashboard-form" onSubmit={addHostname}>
              <label>
                Hostname
                <input value={hostnameName} onChange={(event) => setHostnameName(event.target.value)} placeholder="app.example.test" required />
              </label>
              <button className="button button--primary" type="submit" disabled={submitting === "hostname"}>
                {submitting === "hostname" ? "Adding…" : "Add hostname"}
              </button>
            </form>
          )}
          {hostnames.length === 0 ? (
            <div className="dashboard-empty"><h3>No hostnames</h3><p>New hostnames remain pending until verified by a backend ownership process.</p></div>
          ) : (
            <div className="dashboard-table-wrap">
              <table className="dashboard-table proxy-table">
                <thead><tr><th>Hostname</th><th>Status</th><th>Verification</th><th></th></tr></thead>
                <tbody>{hostnames.map((hostname) => (
                  <tr key={hostname.id}>
                    <td><code>{hostname.hostname}</code></td>
                    <td>{hostname.status}</td>
                    <td>{hostname.verificationStatus}</td>
                    <td>
                      {canManage && (
                        <div className="proxy-row-actions">
                          <button className="button button--outline button--small" type="button" onClick={() => beginHostnameEdit(hostname)} disabled={submitting === hostname.id}>Edit</button>
                          <button className="button button--outline button--small dns-danger-action" type="button" onClick={() => void removeHostname(hostname)} disabled={submitting === hostname.id}>Remove</button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          )}
          {editingHostnameId && (
            <form className="dashboard-form proxy-edit-form" onSubmit={(event) => {
              const hostname = hostnames.find((entry) => entry.id === editingHostnameId);
              if (hostname) void saveHostname(event, hostname);
            }}>
              <h3>Edit hostname</h3>
              <label>
                Hostname
                <input value={editingHostname} onChange={(event) => setEditingHostname(event.target.value)} required />
              </label>
              <label>
                Enabled
                <select value={editingHostnameEnabled ? "true" : "false"} onChange={(event) => setEditingHostnameEnabled(event.target.value === "true")}>
                  <option value="false">Disabled</option>
                  <option value="true" disabled={hostnames.find((entry) => entry.id === editingHostnameId)?.verificationStatus !== "VERIFIED"}>Enabled (requires verification)</option>
                </select>
              </label>
              <div className="proxy-edit-actions">
                <button className="button button--primary" type="submit" disabled={submitting === editingHostnameId}>Save</button>
                <button className="button button--outline" type="button" onClick={cancelHostnameEdit} disabled={submitting === editingHostnameId}>Cancel</button>
              </div>
            </form>
          )}
        </section>

        <section className="dashboard-card">
          <div className="dashboard-card__heading"><h2>Origins</h2></div>
          <p className="dashboard-note">Traffic eligibility reflects the acknowledged runtime configuration and current monitoring state. Request-level exclusions are temporary and process-local; persisted request analytics are available on the Analytics dashboard.</p>
          {canManage && (
            <form className="dashboard-form" onSubmit={submitOrigin}>
              <label>
                Origin hostname
                <input value={originHostname} onChange={(event) => setOriginHostname(event.target.value)} placeholder="origin.example.test" required />
              </label>
              <label>
                Port
                <input type="number" min="1" max="65535" value={originPort} onChange={(event) => setOriginPort(event.target.value)} required />
              </label>
              <label>
                Protocol
                <select value={originProtocol} onChange={(event) => setOriginProtocol(event.target.value as "HTTP" | "HTTPS")}>
                  <option value="HTTPS">HTTPS</option>
                  <option value="HTTP">HTTP</option>
                </select>
              </label>
              <label>
                Priority (lower numbers are preferred)
                <input type="number" min="0" max="1000" step="1" value={originPriority} onChange={(event) => setOriginPriority(event.target.value)} required />
              </label>
              <label>
                Weight (relative share)
                <input type="number" min="1" max="1000" step="1" value={originWeight} onChange={(event) => setOriginWeight(event.target.value)} required />
              </label>
              <label>
                Request timeout (milliseconds)
                <input type="number" min="100" max="120000" value={requestTimeoutMs} onChange={(event) => setRequestTimeoutMs(event.target.value)} required />
              </label>
              <label>
                Origin base path
                <input value={originBasePath} onChange={(event) => setOriginBasePath(event.target.value)} placeholder="/optional/path" />
              </label>
              <label>
                TLS verification
                <select value={tlsVerification ? "true" : "false"} onChange={(event) => setTlsVerification(event.target.value === "true")}>
                  <option value="true">Enabled</option>
                  <option value="false" disabled={originProtocol === "HTTPS"}>Disabled (not allowed for HTTPS)</option>
                </select>
              </label>
              <label>
                Approved secret reference (optional)
                <input value={secretReference} onChange={(event) => setSecretReference(event.target.value)} placeholder="vault://approved/path" />
              </label>
              <button className="button button--primary" type="submit" disabled={submitting === "origin"}>
                {submitting === "origin" ? "Adding…" : "Add origin"}
              </button>
            </form>
          )}
          {origins.length === 0 ? (
            <div className="dashboard-empty"><h3>No origins</h3><p>Add an origin to configure load balancing and failover.</p></div>
          ) : (
            <div className="dashboard-table-wrap">
              <table className="dashboard-table proxy-table">
                <thead><tr><th>Origin</th><th>Protocol</th><th>Priority</th><th>Weight</th><th>Health</th><th>Traffic eligibility</th><th>Enabled</th><th>Timeout</th><th>TLS</th><th>Secret</th><th></th></tr></thead>
                <tbody>{origins.map((origin) => (
                  <tr key={origin.id}>
                    <td><code>{origin.originHostname}:{origin.originPort}</code><br /><code>{origin.originBasePath || "/"}</code></td>
                    <td>{origin.protocol}</td>
                    <td>{origin.priority}</td>
                    <td>{origin.weight}</td>
                    <td>{origin.healthStatus}<br /><small>{origin.lastCheckAt ? new Date(origin.lastCheckAt).toLocaleString() : "Never checked"}</small></td>
                    <td>{originTrafficEligibility(origin)}</td>
                    <td>{origin.enabled ? "Enabled" : "Disabled"}</td>
                    <td>{origin.requestTimeoutMs} ms</td>
                    <td>{origin.tlsVerification ? "Verified" : "Disabled"}</td>
                    <td>{origin.secretReferenceConfigured ? "Configured" : "None"}</td>
                    <td>
                      {canManage && (
                        <div className="proxy-row-actions">
                          <button className="button button--outline button--small" type="button" onClick={() => beginOriginEdit(origin)} disabled={submitting === origin.id}>Edit</button>
                          <button className="button button--outline button--small dns-danger-action" type="button" onClick={() => void removeOrigin(origin)} disabled={submitting === origin.id}>Remove</button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          )}
          {editingOriginId && (
            <form className="dashboard-form proxy-edit-form" onSubmit={(event) => {
              const origin = origins.find((entry) => entry.id === editingOriginId);
              if (origin) void saveOrigin(event, origin);
            }}>
              <h3>Edit origin</h3>
              <label>
                Origin hostname
                <input value={editingOriginHostname} onChange={(event) => setEditingOriginHostname(event.target.value)} required />
              </label>
              <label>
                Port
                <input type="number" min="1" max="65535" value={editingOriginPort} onChange={(event) => setEditingOriginPort(event.target.value)} required />
              </label>
              <label>
                Protocol
                <select value={editingOriginProtocol} onChange={(event) => {
                  const protocol = event.target.value as "HTTP" | "HTTPS";
                  setEditingOriginProtocol(protocol);
                  if (protocol === "HTTPS") setEditingTlsVerification(true);
                }}>
                  <option value="HTTPS">HTTPS</option>
                  <option value="HTTP">HTTP</option>
                </select>
              </label>
              <label>
                Priority (lower numbers are preferred)
                <input type="number" min="0" max="1000" step="1" value={editingOriginPriority} onChange={(event) => setEditingOriginPriority(event.target.value)} required />
              </label>
              <label>
                Weight (relative share)
                <input type="number" min="1" max="1000" step="1" value={editingOriginWeight} onChange={(event) => setEditingOriginWeight(event.target.value)} required />
              </label>
              <label>
                Enabled
                <select value={editingOriginEnabled ? "true" : "false"} onChange={(event) => setEditingOriginEnabled(event.target.value === "true")}>
                  <option value="true">Enabled</option>
                  <option value="false">Disabled</option>
                </select>
              </label>
              <label>
                Connect timeout (milliseconds)
                <input type="number" min="100" max="120000" value={editingConnectTimeout} onChange={(event) => setEditingConnectTimeout(event.target.value)} required />
              </label>
              <label>
                Response timeout (milliseconds)
                <input type="number" min="100" max="300000" value={editingResponseTimeout} onChange={(event) => setEditingResponseTimeout(event.target.value)} required />
              </label>
              <label>
                Request timeout (milliseconds)
                <input type="number" min="100" max="120000" value={editingRequestTimeout} onChange={(event) => setEditingRequestTimeout(event.target.value)} required />
              </label>
              <label>
                Origin base path
                <input value={editingOriginBasePath} onChange={(event) => setEditingOriginBasePath(event.target.value)} />
              </label>
              <label>
                TLS verification
                <select value={editingTlsVerification ? "true" : "false"} onChange={(event) => setEditingTlsVerification(event.target.value === "true")}>
                  <option value="true">Enabled</option>
                  <option value="false" disabled={editingOriginProtocol === "HTTPS"}>Disabled (not allowed for HTTPS)</option>
                </select>
              </label>
              <label>
                Replace approved secret reference (optional)
                <input value={editingSecretReference} onChange={(event) => setEditingSecretReference(event.target.value)} placeholder="vault://approved/path" />
              </label>
              <div className="proxy-edit-actions">
                <button className="button button--primary" type="submit" disabled={submitting === editingOriginId}>Save</button>
                <button className="button button--outline" type="button" onClick={cancelOriginEdit} disabled={submitting === editingOriginId}>Cancel</button>
              </div>
              <p className="dashboard-note">Priority, weight, timeout, protocol, and hostname changes require a new activated version. Disabling an origin is synchronized dynamically; re-enabling requires a version that includes it.</p>
            </form>
          )}
        </section>
      </div>

      <section className="dashboard-card">
        <div className="dashboard-card__heading">
          <h2>Origin health details and controls</h2>
          <span className="dashboard-badge">Monitoring status, not runtime status</span>
        </div>
        {origins.length === 0 ? (
          <div className="dashboard-empty"><h3>No configured origins</h3><p>Add an origin before configuring independent health checks.</p></div>
        ) : (
          <div className="proxy-origin-health-list">
            {origins.map((origin) => {
              const statusLabel = !origin.monitoringEnabled && origin.healthStatus === "UNKNOWN"
                ? "UNKNOWN · MONITORING OFF"
                : origin.healthStatus;
              const historyExpanded = healthHistoryOriginId === origin.id;
              return (
                <article className="proxy-origin-health" key={origin.id}>
                  <div className="proxy-origin-health__heading">
                    <div>
                      <h3><code>{origin.protocol.toLowerCase()}://{origin.originHostname}:{origin.originPort}</code></h3>
                      <p>Monitoring {origin.monitoringEnabled ? "enabled" : "disabled"} · Runtime origin {origin.enabled ? "enabled" : "disabled"}</p>
                    </div>
                    <span className={`dashboard-badge proxy-health--${origin.healthStatus.toLowerCase()}`}>{statusLabel}</span>
                  </div>
                  <dl className="dashboard-details">
                    <div><dt>Last check</dt><dd>{origin.lastCheckAt ? new Date(origin.lastCheckAt).toLocaleString() : "Never"}</dd></div>
                    <div><dt>Last successful check</dt><dd>{origin.lastSuccessAt ? new Date(origin.lastSuccessAt).toLocaleString() : "Never"}</dd></div>
                    <div><dt>Last failed check</dt><dd>{origin.lastFailureAt ? new Date(origin.lastFailureAt).toLocaleString() : "Never"}</dd></div>
                    <div><dt>Response time</dt><dd>{origin.responseTimeMs === null ? "Not measured" : `${origin.responseTimeMs} ms`}</dd></div>
                    <div><dt>Consecutive failures / successes</dt><dd>{origin.consecutiveFailures} / {origin.consecutiveSuccesses}</dd></div>
                    <div><dt>Failure reason</dt><dd>{origin.failureReason ?? "None"}</dd></div>
                    <div><dt>Next scheduled check</dt><dd>{origin.nextCheckAt ? new Date(origin.nextCheckAt).toLocaleString() : "Not scheduled"}</dd></div>
                  </dl>
                  <div className="proxy-origin-health__actions">
                    {canManage && (
                      <button
                        className="button button--outline button--small"
                        type="button"
                        onClick={() => void triggerOriginHealthCheck(origin)}
                        disabled={!origin.monitoringEnabled || submitting === `health-check-${origin.id}`}
                      >
                        {submitting === `health-check-${origin.id}` ? "Queueing…" : "Check now"}
                      </button>
                    )}
                    <button
                      className="button button--outline button--small"
                      type="button"
                      onClick={() => {
                        if (historyExpanded) {
                          setHealthHistoryOriginId("");
                          setHealthAttempts([]);
                          setHealthHistoryCursor(null);
                        } else {
                          void loadOriginHealthHistory(origin);
                        }
                      }}
                      disabled={healthHistoryLoading}
                    >
                      {historyExpanded ? "Hide history" : "Recent history"}
                    </button>
                  </div>
                  {canManage && (
                    <details className="proxy-monitoring-config">
                      <summary>Monitoring configuration</summary>
                      <form className="dashboard-form proxy-monitoring-form" onSubmit={(event) => void saveHealthConfiguration(event, origin)}>
                        <label>
                          Monitoring
                          <select name="monitoringEnabled" defaultValue={String(origin.monitoringEnabled)}>
                            <option value="true">Enabled</option>
                            <option value="false">Disabled</option>
                          </select>
                        </label>
                        <label>
                          Interval (milliseconds; 30 seconds to 24 hours)
                          <input name="monitorIntervalMs" type="number" min="30000" max="86400000" defaultValue={origin.monitorIntervalMs} required />
                        </label>
                        <label>
                          Timeout (milliseconds; 250 to 10000)
                          <input name="monitorTimeoutMs" type="number" min="250" max="10000" defaultValue={origin.monitorTimeoutMs} required />
                        </label>
                        <label>
                          Health-check path
                          <input name="healthCheckPath" defaultValue={origin.healthCheckPath} maxLength={512} required />
                        </label>
                        <label>
                          Expected HTTP status codes (comma-separated)
                          <input name="expectedStatusCodes" defaultValue={origin.expectedStatusCodes.join(", ")} maxLength={40} required />
                        </label>
                        <label>
                          Consecutive failures before unhealthy
                          <input name="failureThreshold" type="number" min="1" max="10" defaultValue={origin.failureThreshold} required />
                        </label>
                        <label>
                          Consecutive successes before recovery
                          <input name="recoveryThreshold" type="number" min="1" max="10" defaultValue={origin.recoveryThreshold} required />
                        </label>
                        <button className="button button--primary" type="submit" disabled={submitting === `health-${origin.id}`}>
                          {submitting === `health-${origin.id}` ? "Saving…" : "Save monitoring"}
                        </button>
                      </form>
                    </details>
                  )}
                  {historyExpanded && (
                    <div className="proxy-health-history">
                      {healthAttempts.length === 0 ? (
                        <p>{healthHistoryLoading ? "Loading monitoring history…" : "No completed health checks are recorded yet."}</p>
                      ) : (
                        <div className="dashboard-table-wrap">
                          <table className="dashboard-table proxy-table">
                            <thead><tr><th>Result</th><th>HTTP status</th><th>Response time</th><th>Reason</th><th>Attempt</th><th>Configuration</th><th>Time</th></tr></thead>
                            <tbody>{healthAttempts.map((attempt) => (
                              <tr key={attempt.id}>
                                <td>{attempt.outcome}</td>
                                <td>{attempt.httpStatusCode ?? "—"}</td>
                                <td>{attempt.responseTimeMs} ms</td>
                                <td>{attempt.safeErrorSummary ?? "None"}</td>
                                <td>{attempt.attemptType}</td>
                                <td>v{attempt.configurationVersion}</td>
                                <td>{new Date(attempt.createdAt).toLocaleString()}</td>
                              </tr>
                            ))}</tbody>
                          </table>
                        </div>
                      )}
                      {healthHistoryCursor && (
                        <button className="button button--outline button--small dns-load-more" type="button" onClick={() => void loadOriginHealthHistory(origin, healthHistoryCursor)} disabled={healthHistoryLoading}>
                          {healthHistoryLoading ? "Loading…" : "Load more history"}
                        </button>
                      )}
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        )}
      </section>

      <section className="dashboard-card">
        <div className="dashboard-card__heading">
          <h2>Configuration preview and version</h2>
          <div className="dns-toolbar">
            <button className="button button--outline" type="button" onClick={() => void previewConfiguration()} disabled={submitting === "preview"}>{submitting === "preview" ? "Previewing…" : "Preview"}</button>
            {canManage && <button className="button button--primary" type="button" onClick={() => void createVersion()} disabled={submitting === "version"}>{submitting === "version" ? "Creating…" : "Create version"}</button>}
          </div>
        </div>
        {preview ? (
          <div>
            <p className="dashboard-note">Preview only. Hash: <code>{preview.snapshotHash}</code></p>
            <div className="dashboard-table-wrap">
              <table className="dashboard-table proxy-table">
                <thead><tr><th>Hostname</th><th>Policy</th><th>Origin</th><th>Priority / weight</th><th>Timeout</th><th>Base path</th></tr></thead>
                <tbody>{preview.configuration.routes.flatMap((route) => {
                  if ("origins" in route) {
                    return route.origins.map((origin) => (
                      <tr key={`${route.hostname}:${origin.originId ?? `${origin.originHostname}:${origin.originPort}`}`}>
                        <td><code>{route.hostname}</code></td>
                        <td>{route.routing.loadBalancingPolicy}</td>
                        <td><code>{origin.originProtocol}://{origin.originHostname}:{origin.originPort}</code></td>
                        <td>{origin.priority} / {origin.weight}</td>
                        <td>{origin.requestTimeoutMs} ms</td>
                        <td><code>{origin.originBasePath || "/"}</code></td>
                      </tr>
                    ));
                  }
                  return [(
                    <tr key={route.hostname}>
                      <td><code>{route.hostname}</code></td>
                      <td>—</td>
                      <td><code>{route.originProtocol}://{route.originHostname}:{route.originPort}</code></td>
                      <td>—</td>
                      <td>{route.requestTimeoutMs} ms</td>
                      <td><code>{route.originBasePath || "/"}</code></td>
                    </tr>
                  )];
                })}</tbody>
              </table>
            </div>
          </div>
        ) : (
          <p>Preview the current control-plane configuration before creating an immutable version.</p>
        )}
      </section>

      <section className="dashboard-card">
        <div className="dashboard-card__heading"><h2>Configuration history</h2></div>
        {versions.length === 0 ? (
          <div className="dashboard-empty"><h3>No configuration versions</h3><p>Create a version after preview and validation.</p></div>
        ) : (
          <div className="dashboard-table-wrap">
            <table className="dashboard-table proxy-table">
              <thead><tr><th>Version</th><th>Hash</th><th>Validation</th><th>Created</th><th>Action</th></tr></thead>
              <tbody>{versions.map((version) => (
                <tr key={version.id}>
                  <td>v{version.version}</td>
                  <td><code>{version.snapshotHash.slice(0, 16)}…</code></td>
                  <td>{version.validationStatus}</td>
                  <td>{new Date(version.createdAt).toLocaleString()}</td>
                  <td>{canActivate && <button className="button button--outline button--small" type="button" onClick={() => void activateVersion(version)} disabled={submitting === version.id || version.validationStatus !== "VALID"}>{submitting === version.id ? "Activating…" : "Activate"}</button>}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </section>

      <section className="dashboard-card">
        <div className="dashboard-card__heading"><h2>Activation history</h2></div>
        {history.length === 0 ? (
          <p>No activation attempts recorded.</p>
        ) : (
          <div className="dashboard-table-wrap">
            <table className="dashboard-table proxy-table">
              <thead><tr><th>Kind</th><th>Result</th><th>Configuration</th><th>Error</th><th>Time</th></tr></thead>
              <tbody>{history.map((entry) => (
                <tr key={entry.id}>
                  <td>{entry.kind}</td>
                  <td>{entry.status}</td>
                  <td><code>{entry.configurationVersionId ?? "None"}</code></td>
                  <td>{entry.errorCode ?? "None"}</td>
                  <td>{new Date(entry.createdAt).toLocaleString()}</td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
