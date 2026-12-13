import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { requireSession } from "./auth.js";
import { projectWriteRoles, requireOrganizationMember } from "./authorization.js";
import { createRateLimit, recordAudit, sendApiError } from "./common.js";
import { configurationHash } from "./canonical-json.js";
import {
  getProxyRouteCacheSettings,
  normalizeProxyHostname,
  parseProxyConfiguration,
  ProxyConfigurationError,
} from "./proxy-config.js";
import {
  parseProxyRuntimeAcknowledgement,
  readProxySyncFile,
} from "./proxy-sync-protocol.js";
import { normalizeCacheRequestTarget } from "./proxy-cache-store.js";

const appParamsSchema = z.object({ id: z.uuid() });
const purgeParamsSchema = z.object({ id: z.uuid(), purgeId: z.uuid() });

const purgeBodySchema = z.discriminatedUnion("scope", [
  z.object({
    scope: z.literal("URL"),
    url: z.string().trim().min(1).max(4_096),
  }).strict(),
  z.object({
    scope: z.literal("PREFIX"),
    hostname: z.string().trim().min(1).max(253),
    pathPrefix: z.string().trim().min(1).max(2_048),
  }).strict(),
  z.object({
    scope: z.literal("HOSTNAME"),
    hostname: z.string().trim().min(1).max(253),
  }).strict(),
  z.object({
    scope: z.literal("APPLICATION"),
  }).strict(),
]);

function parsePurgeUrl(value: string): {
  readonly hostname: string;
  readonly requestTarget: string;
} {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new ProxyConfigurationError("Purge URL is invalid");
  }
  if (
    !["http:", "https:"].includes(url.protocol) ||
    url.username !== "" ||
    url.password !== "" ||
    url.hash !== "" ||
    value.includes("#")
  ) {
    throw new ProxyConfigurationError("Purge URL is invalid");
  }
  const hostname = normalizeProxyHostname(url.hostname);
  const targetMatch = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*(.*)$/.exec(value);
  let requestTarget = targetMatch?.[1] ?? "";
  if (!requestTarget) requestTarget = "/";
  else if (requestTarget.startsWith("?")) requestTarget = `/${requestTarget}`;
  if (
    !requestTarget.startsWith("/") ||
    requestTarget.startsWith("//") ||
    requestTarget.length > 2_048 ||
    requestTarget.includes("#") ||
    requestTarget.includes("\\") ||
    /[\u0000-\u0020\u007f]/.test(requestTarget)
  ) {
    throw new ProxyConfigurationError("Purge URL path is invalid");
  }
  return { hostname, requestTarget };
}

function actualCacheSettings(
  snapshot: unknown,
  expectedHash: string,
): ReturnType<typeof getProxyRouteCacheSettings> | null {
  if (configurationHash(snapshot) !== expectedHash) {
    throw new Error("Active proxy configuration snapshot hash does not match");
  }
  const configuration = parseProxyConfiguration(snapshot);
  const settings = getProxyRouteCacheSettings(configuration.routes[0]!);
  if (configuration.routes.some((route) =>
    JSON.stringify(getProxyRouteCacheSettings(route)) !== JSON.stringify(settings),
  )) {
    throw new Error("Active proxy cache settings are inconsistent");
  }
  return settings;
}

export async function registerProxyCacheRoutes(
  server: FastifyInstance,
): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.get(
    "/proxy-applications/:id/cache/status",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Proxy"],
        summary: "Read proxy cache configuration and runtime status",
        params: appParamsSchema,
      },
    },
    async (request, reply) => {
      const application = await server.prisma.proxyApplication.findFirst({
        where: { id: request.params.id, archivedAt: null },
        include: {
          activeConfigurationVersion: {
            select: { version: true, snapshotHash: true, snapshotJson: true },
          },
          synchronization: {
            select: { status: true, desiredVersion: true, runtimeVersion: true },
          },
        },
      });
      if (!application) {
        return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        application.organizationId,
      );
      if (!member) return;

      let acknowledgement: ReturnType<typeof parseProxyRuntimeAcknowledgement> | null = null;
      let runtimeErrorCode: string | null = null;
      if (!server.appConfig.proxySyncDirectory) {
        runtimeErrorCode = "runtime_sync_not_configured";
      } else {
        try {
          const raw = await readProxySyncFile(
            server.appConfig.proxySyncDirectory,
            "acknowledgement.json",
          );
          if (raw === null) {
            runtimeErrorCode = "runtime_acknowledgement_unavailable";
          } else {
            const parsed = parseProxyRuntimeAcknowledgement(raw);
            const heartbeatAgeMs = Date.now() - Date.parse(parsed.updatedAt);
            if (heartbeatAgeMs < 0 || heartbeatAgeMs > 10_000) {
              runtimeErrorCode = "runtime_acknowledgement_stale";
            } else {
              acknowledgement = parsed;
            }
          }
        } catch (error) {
          runtimeErrorCode = "runtime_acknowledgement_invalid";
          request.log.error({
            requestId: request.id,
            errorType: error instanceof Error ? error.name : "UnknownError",
          }, "Proxy cache runtime acknowledgement could not be read");
        }
      }

      const activeVersion = application.activeConfigurationVersion;
      const desiredActiveCacheSettings = activeVersion
        ? actualCacheSettings(activeVersion.snapshotJson, activeVersion.snapshotHash)
        : null;
      const runtimeApplication = acknowledgement?.applications.find(
        (entry) => entry.applicationId === application.id &&
          entry.organizationId === application.organizationId,
      ) ?? null;
      const synchronized = Boolean(
        activeVersion &&
        acknowledgement?.errorCode === null &&
        runtimeApplication &&
        runtimeApplication.version === activeVersion.version &&
        runtimeApplication.hash === activeVersion.snapshotHash,
      );
      const runtimeCache = acknowledgement?.cacheMetrics?.find(
        (entry) => entry.applicationId === application.id &&
          entry.organizationId === application.organizationId,
      ) ?? null;
      return reply.send({
        desired: {
          enabled: application.cacheEnabled,
          defaultTtlSeconds: application.cacheDefaultTtlSeconds,
          maxTtlSeconds: application.cacheMaxTtlSeconds,
          browserTtlSeconds: application.cacheBrowserTtlSeconds,
          queryStringMode: application.cacheQueryStringMode === "IGNORE_ALL"
            ? "IGNORE_ALL"
            : "INCLUDE_SORTED",
          bypassPathPrefixes: application.cacheBypassPathPrefixes,
          bypassQueryKeys: application.cacheBypassQueryKeys,
        },
        activeConfiguration: activeVersion
          ? {
            version: activeVersion.version,
            hash: activeVersion.snapshotHash,
            cache: desiredActiveCacheSettings,
          }
          : null,
        runtime: {
          available: acknowledgement !== null,
          synchronized,
          version: runtimeApplication?.version ?? null,
          hash: runtimeApplication?.hash ?? null,
          cache: synchronized
            ? runtimeCache?.settings ?? desiredActiveCacheSettings
            : null,
          storageAvailable: synchronized && runtimeCache
            ? runtimeCache.metrics !== null
            : null,
          metrics: synchronized ? runtimeCache?.metrics ?? null : null,
          errorCode: runtimeErrorCode,
          synchronizationStatus: application.synchronization?.status ?? null,
        },
      });
    },
  );

  app.post(
    "/proxy-applications/:id/cache/purges",
    {
      preHandler: [requireSession, createRateLimit(30, 60_000)],
      schema: {
        tags: ["Proxy"],
        summary: "Request an acknowledged proxy cache purge",
        params: appParamsSchema,
        body: purgeBodySchema,
      },
    },
    async (request, reply) => {
      const application = await server.prisma.proxyApplication.findFirst({
        where: { id: request.params.id, archivedAt: null },
        select: { id: true, organizationId: true },
      });
      if (!application) {
        return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        application.organizationId,
        projectWriteRoles,
      );
      if (!member) return;
      if (!server.appConfig.proxySyncDirectory) {
        return sendApiError(
          reply,
          request.id,
          503,
          "runtime_sync_not_configured",
          "Runtime synchronization is not configured",
        );
      }

      let hostname: string | null = null;
      let requestTarget: string | null = null;
      try {
        if (request.body.scope === "URL") {
          const parsed = parsePurgeUrl(request.body.url);
          hostname = parsed.hostname;
          requestTarget = normalizeCacheRequestTarget(parsed.requestTarget);
        } else if (request.body.scope === "PREFIX") {
          hostname = normalizeProxyHostname(request.body.hostname);
          const prefix = request.body.pathPrefix;
          if (
            !prefix.startsWith("/") ||
            prefix.startsWith("//") ||
            prefix.includes("?") ||
            prefix.includes("#") ||
            prefix.includes("\\") ||
            /[\u0000-\u0020\u007f]/.test(prefix)
          ) {
            throw new ProxyConfigurationError("Purge path prefix is invalid");
          }
          requestTarget = normalizeCacheRequestTarget(prefix);
        } else if (request.body.scope === "HOSTNAME") {
          hostname = normalizeProxyHostname(request.body.hostname);
        }
      } catch {
        return sendApiError(
          reply,
          request.id,
          400,
          "invalid_purge_target",
          "Cache purge target is invalid",
        );
      }

      if (hostname) {
        const attachedHostname = await server.prisma.proxyHostname.findFirst({
          where: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            hostname,
            removedAt: null,
          },
          select: { id: true },
        });
        if (!attachedHostname) {
          return sendApiError(
            reply,
            request.id,
            404,
            "hostname_not_found",
            "Hostname is not attached to this proxy application",
          );
        }
      }

      const pendingCount = await server.prisma.proxyCachePurgeRequest.count({
        where: {
          organizationId: application.organizationId,
          proxyApplicationId: application.id,
          status: "PENDING",
        },
      });
      if (pendingCount >= 100) {
        return sendApiError(
          reply,
          request.id,
          429,
          "purge_queue_full",
          "Too many cache purges are awaiting runtime acknowledgement",
        );
      }

      const scope = request.body.scope;
      const purge = await server.prisma.$transaction(async (transaction) => {
        const created = await transaction.proxyCachePurgeRequest.create({
          data: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            createdById: member.userId,
            scope,
            hostname,
            requestTarget,
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: application.organizationId,
          action: "proxy_cache.purge_requested",
          resourceType: "proxy_application",
          resourceId: application.id,
          requestId: request.id,
          metadata: {
            purgeId: created.id,
            scope: created.scope,
            hostname: created.hostname,
          },
        });
        return created;
      });
      return reply.code(202).send({
        purge: {
          id: purge.id,
          scope: purge.scope,
          hostname: purge.hostname,
          status: purge.status,
          entriesRemoved: null,
          bytesRemoved: null,
          errorCode: null,
          createdAt: purge.createdAt,
          completedAt: null,
        },
      });
    },
  );

  app.get(
    "/proxy-applications/:id/cache/purges/:purgeId",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Proxy"],
        summary: "Read acknowledged cache purge status",
        params: purgeParamsSchema,
      },
    },
    async (request, reply) => {
      const application = await server.prisma.proxyApplication.findFirst({
        where: { id: request.params.id },
        select: { id: true, organizationId: true },
      });
      if (!application) {
        return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        application.organizationId,
      );
      if (!member) return;
      const purge = await server.prisma.proxyCachePurgeRequest.findFirst({
        where: {
          id: request.params.purgeId,
          organizationId: application.organizationId,
          proxyApplicationId: application.id,
        },
      });
      if (!purge) {
        return sendApiError(reply, request.id, 404, "not_found", "Cache purge request not found");
      }
      return reply.send({
        purge: {
          id: purge.id,
          scope: purge.scope,
          hostname: purge.hostname,
          status: purge.status,
          entriesRemoved: purge.entriesRemoved,
          bytesRemoved: purge.bytesRemoved === null
            ? null
            : Number(purge.bytesRemoved),
          errorCode: purge.errorCode,
          createdAt: purge.createdAt,
          completedAt: purge.completedAt,
        },
      });
    },
  );
}
