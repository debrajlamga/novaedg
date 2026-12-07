import Fastify, { type FastifyInstance } from "fastify";
import cookie from "@fastify/cookie";
import cors from "@fastify/cors";
import helmet from "@fastify/helmet";
import jwt from "@fastify/jwt";
import swagger from "@fastify/swagger";
import {
  jsonSchemaTransform,
  serializerCompiler,
  validatorCompiler,
} from "fastify-type-provider-zod";
import type { PrismaClient } from "./generated/prisma/client.js";
import type { AppConfig } from "./config.js";
import { ACCESS_COOKIE, REFRESH_COOKIE } from "./security.js";
import { registerApiKeyRoutes } from "./api-key-routes.js";
import { registerAuthRoutes } from "./auth-routes.js";
import { sendApiError, logSafeError } from "./common.js";
import { registerOrganizationRoutes } from "./organization-routes.js";
import { registerProjectRoutes } from "./project-routes.js";
import { registerDnsRoutes } from "./dns-routes.js";
import { registerDomainRoutes } from "./domain-routes.js";
import { registerInfrastructureRoutes } from "./infrastructure-routes.js";
import {
  AuthoritativeDnsServer,
  AuthoritativeZoneManager,
} from "./authoritative-dns.js";
import { registerAuthoritativeDnsRoutes } from "./authoritative-dns-routes.js";
import { registerDnssecRoutes } from "./dnssec-routes.js";
import { registerProxyControlRoutes } from "./proxy-control-routes.js";
import { registerProxyManagementRoutes } from "./proxy-management-routes.js";
import { registerProxyCacheRoutes } from "./proxy-cache-routes.js";
import { registerProxyOriginHealthRoutes } from "./proxy-origin-health-routes.js";
import { registerProxyAnalyticsRoutes } from "./proxy-analytics-routes.js";
import { registerTlsCertificateRoutes } from "./tls-certificate-routes.js";
import { registerWafRoutes } from "./waf-routes.js";
import { registerRateLimitRoutes } from "./rate-limit-routes.js";
import { registerDdosRoutes } from "./ddos-routes.js";
import { registerBotManagementRoutes } from "./bot-management-routes.js";
import { registerFirewallRoutes } from "./firewall-routes.js";
import { registerApiSecurityRoutes } from "./api-security-routes.js";
import { registerJobQueueRoutes } from "./job-queue-routes.js";
import { registerEmailRoutes } from "./email-routes.js";
import { registerSupportRoutes } from "./support-routes.js";
import { resolveAuthentication } from "./auth.js";
import { evaluateRateLimit, PostgresRateLimitStorage, type RateLimitPolicyConfig } from "./rate-limit-engine.js";
import {
  createServiceMetrics,
  instrumentFastifyServer,
} from "./metrics.js";
import { isClamAvReady } from "./support-attachment-scanner.js";

const drainingServers = new WeakSet<FastifyInstance>();

export function markServerDraining(server: FastifyInstance): void {
  drainingServers.add(server);
}

export function createAppServer(
  config: AppConfig,
  prisma: PrismaClient,
  service: "api" | "worker" = "api",
): FastifyInstance {
  const server = Fastify({
    trustProxy: false,
    bodyLimit: 1 * 1024 * 1024,
    routerOptions: {
      maxParamLength: 1_024,
    },
    connectionTimeout: 10_000,
    keepAliveTimeout: 5_000,
    requestTimeout: 30_000,
    logger: {
      level: config.nodeEnv === "test" ? "error" : config.logLevel,
      redact: {
        paths: [
          "req.headers.authorization",
          "req.headers.cookie",
          "req.body.password",
          "req.body.newPassword",
          "req.body.refreshToken",
          "req.body.token",
          "req.body.code",
          "req.body.apiKey",
          "req.body.smtpPassword",
          "req.body.otp",
          "req.body.zoneFile",
          "req.body.content",
        ],
        censor: "[REDACTED]",
      },
    },
  });
  server.decorate("prisma", prisma);
  server.decorate("appConfig", config);
  const authoritativeZoneManager =
    new AuthoritativeZoneManager(prisma);
  const authoritativeDnsServer = new AuthoritativeDnsServer(
    authoritativeZoneManager,
    config.authoritativeDnsHost,
    config.authoritativeDnsHost,
    config.authoritativeDnsPort,
    config.authoritativeDnsPort,
  );
  if (config.metricsEnabled) {
    instrumentFastifyServer(
      server,
      createServiceMetrics(service, config.instanceId, prisma, {
        attachmentScannerReady: () => isClamAvReady({
          host: config.clamAvHost,
          port: config.clamAvPort,
          timeoutMs: Math.min(config.clamAvTimeoutMs, 1_000),
        }),
        authoritativeDnsStatus: () => config.authoritativeDnsEnabled
          ? authoritativeDnsServer.getStatus()
          : null,
      }),
    );
  }
  server.decorate("authoritativeZoneManager", authoritativeZoneManager);
  server.decorate("authoritativeDnsServer", authoritativeDnsServer);
  server.decorateRequest("auth", null);
  server.setValidatorCompiler(validatorCompiler);
  server.setSerializerCompiler(serializerCompiler);

  server.register(cookie);
  server.register(cors, {
    origin: [...config.allowedOrigins],
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  });
  server.register(helmet);
  server.register(jwt, { secret: config.jwtSecret });
  const rateLimitStorage = new PostgresRateLimitStorage(prisma);
  server.addHook("onRequest", async (request, reply) => {
    if (!request.url.startsWith("/api/v1/") || request.method === "OPTIONS") return;
    const auth = await resolveAuthentication(server, request);
    if (auth) request.auth = auth;
    const params = request.params as Record<string, unknown>;
    const query = request.query as Record<string, unknown>;
    if (!auth) return;
    const explicitOrganizationId = [params.organizationId, params.orgId, query.organizationId]
      .find((value): value is string => typeof value === "string");
    let organizationIds: string[];
    if (auth.kind === "api-key") {
      organizationIds = [auth.organizationId];
    } else {
      let organizationId = explicitOrganizationId;
      if (!organizationId && typeof params.applicationId === "string") {
        organizationId = (await prisma.proxyApplication.findFirst({
          where: { id: params.applicationId, archivedAt: null },
          select: { organizationId: true },
        }))?.organizationId;
      }
      if (organizationId) {
        const membership = await prisma.organizationMember.findFirst({
          where: { organizationId, userId: auth.userId },
          select: { organizationId: true },
        });
        if (!membership) return;
        organizationIds = [organizationId];
      } else {
        const memberships = await prisma.organizationMember.findMany({
          where: { userId: auth.userId },
          select: { organizationId: true },
          orderBy: { organizationId: "asc" },
          take: 501,
        });
        if (memberships.length > 500) {
          return sendApiError(reply, request.id, 503, "rate_limit_configuration_exceeded", "Request protection is temporarily unavailable");
        }
        organizationIds = memberships.map((membership) => membership.organizationId);
      }
    }
    if (organizationIds.length === 0) return;
    const endpoint = request.routeOptions.url ?? request.url.split("?", 1)[0]!;
    const policies = await prisma.rateLimitPolicy.findMany({
      where: {
        organizationId: { in: organizationIds },
        proxyApplicationId: null,
        enabled: true,
        activationStatus: "ACTIVE",
        activeVersion: { not: null },
        OR: [{ endpointPattern: null }, { endpointPattern: endpoint }],
      },
      orderBy: [{ priority: "asc" }, { id: "asc" }],
      take: 501,
    });
    if (policies.length > 500) {
      return sendApiError(reply, request.id, 503, "rate_limit_configuration_exceeded", "Request protection is temporarily unavailable");
    }
    const identity = {
      ...(auth?.kind === "session" ? { userId: auth.userId } : {}),
      ...(auth?.kind === "api-key" ? { userId: auth.userId, apiKeyId: auth.apiKeyId } : {}),
      sourceIp: request.ip,
      organizationId: organizationIds[0]!,
      endpoint,
    };
    for (const policy of policies) {
      if (policy.methods.length > 0 && !policy.methods.includes(request.method)) continue;
      const policyConfig: RateLimitPolicyConfig = {
        id: policy.id,
        organizationId: policy.organizationId,
        proxyApplicationId: policy.proxyApplicationId,
        hostname: policy.hostname,
        endpointPattern: policy.endpointPattern,
        methods: policy.methods,
        scopeTypes: policy.scopeTypes,
        algorithm: policy.algorithm,
        action: policy.action,
        priority: policy.priority,
        version: policy.activeVersion ?? policy.version,
        requestLimit: policy.requestLimit,
        windowMs: policy.windowMs,
        bucketCapacity: policy.bucketCapacity,
        refillPerSecond: policy.refillPerSecond === null ? null : Number(policy.refillPerSecond),
      };
      const scopedIdentity = {
        ...identity,
        organizationId: policy.organizationId,
      };
      try {
        const decision = await evaluateRateLimit(
          policyConfig,
          scopedIdentity,
          config.jwtSecret,
          rateLimitStorage,
        );
        if (!decision) continue;
        const resetSeconds = Math.max(0, Math.ceil((decision.resetAt.getTime() - Date.now()) / 1000));
        reply.header("RateLimit-Limit", String(decision.limit));
        reply.header("RateLimit-Remaining", String(decision.remaining));
        reply.header("RateLimit-Reset", String(resetSeconds));
        await rateLimitStorage.maybeCleanup(new Date(), 86_400_000);
        if (!decision.allowed) {
          await prisma.rateLimitEvent.create({
            data: {
              organizationId: policy.organizationId,
              policyId: policy.id,
              policyVersion: policy.version,
              scopeType: decision.scopeType,
              action: policy.action,
              exceeded: true,
              endpoint: endpoint.slice(0, 512),
              method: request.method.slice(0, 16),
              correlationId: request.id.slice(0, 100),
              limitValue: decision.limit,
              remaining: decision.remaining,
            },
          });
          if (policy.action === "BLOCK") {
            const retryAfterSeconds = Math.max(1, Math.ceil((decision.retryAfterAt.getTime() - Date.now()) / 1000));
            reply.header("Retry-After", String(retryAfterSeconds));
            return sendApiError(reply, request.id, 429, "rate_limited", "Too many requests");
          }
        }
      } catch (error) {
        logSafeError(server, request.id, error);
        return sendApiError(reply, request.id, 503, "rate_limit_unavailable", "Request protection is temporarily unavailable");
      }
    }
  });
  server.register(swagger, {
    openapi: {
      info: {
        title: "NOVAEDGE API",
        description: "Versioned account, workspace, DNS control-plane and domain-management API. NOVAEDGE does not operate public authoritative DNS infrastructure or register domains.",
        version: "1.0.0",
      },
      servers: [{ url: "/" }],
      components: {
        securitySchemes: {
          sessionCookie: {
            type: "apiKey",
            in: "cookie",
            name: ACCESS_COOKIE,
          },
          scopedApiKey: {
            type: "http",
            scheme: "bearer",
            description: "One-time issued scoped API key",
          },
        },
      },
    },
    transform: jsonSchemaTransform,
  });

  server.addHook("onRequest", async (request, reply) => {
    reply.header("x-request-id", request.id);
    const unsafeMethod = ["POST", "PUT", "PATCH", "DELETE"].includes(request.method);
    const hasSessionCookie =
      Boolean(request.cookies[ACCESS_COOKIE]) ||
      Boolean(request.cookies[REFRESH_COOKIE]);
    if (unsafeMethod && hasSessionCookie) {
      const origin = request.headers.origin;
      if (!origin || !config.allowedOrigins.includes(origin)) {
        sendApiError(
          reply,
          request.id,
          403,
          "origin_not_allowed",
          "An allowed Origin is required for cookie-authenticated requests",
        );
      }
    }
  });

  server.setErrorHandler((error, request, reply) => {
    const hasValidationErrors =
      error instanceof Error &&
      "validation" in error &&
      Array.isArray(error.validation);
    const errorStatusCode =
      error instanceof Error &&
      "statusCode" in error &&
      typeof error.statusCode === "number"
        ? error.statusCode
        : 500;
    const statusCode =
      hasValidationErrors || errorStatusCode === 400
        ? 400
        : errorStatusCode >= 400 && errorStatusCode < 500
          ? errorStatusCode
          : 500;
    if (statusCode >= 500) {
      logSafeError(server, request.id, error);
    }
    const code = statusCode === 400 ? "invalid_request" : "request_failed";
    const message =
      statusCode >= 500
        ? "Internal server error"
        : statusCode === 400
          ? "Request validation failed"
          : "Request could not be completed";
    sendApiError(reply, request.id, statusCode, code, message);
  });

  server.setNotFoundHandler((request, reply) => {
    if (request.url.startsWith("/api/v1/")) {
      return sendApiError(
        reply,
        request.id,
        404,
        "not_found",
        "API route not found",
      );
    }
    return reply.code(404).send({ error: "Not found" });
  });

  server.get(
    "/health/live",
    { schema: { hide: true } },
    async () => ({ status: "ok", instanceId: config.instanceId }),
  );
  server.get(
    "/api/v1/health/live",
    { schema: { tags: ["Health"], summary: "Check process liveness" } },
    async () => ({ status: "ok", instanceId: config.instanceId }),
  );

  const readinessHandler = async (
    _request: unknown,
    reply: import("fastify").FastifyReply,
  ): Promise<{ status: string; instanceId: string; attachmentScanner?: string } | void> => {
    if (drainingServers.has(server)) {
      reply.code(503).send({ status: "draining", instanceId: config.instanceId });
      return;
    }
    try {
      await prisma.$queryRaw`SELECT 1`;
    } catch (error) {
      logSafeError(server, reply.request.id, error);
      reply.code(503).send({
        status: "not_ready",
        instanceId: config.instanceId,
        dependency: "database",
      });
      return;
    }
    try {
      const attachmentScannerReady = await isClamAvReady({
        host: config.clamAvHost,
        port: config.clamAvPort,
        timeoutMs: Math.min(config.clamAvTimeoutMs, 1_000),
      });
      if (attachmentScannerReady) {
        return {
          status: "ready",
          instanceId: config.instanceId,
          attachmentScanner: "ready",
        };
      }
      reply.code(503).send({
        status: "not_ready",
        instanceId: config.instanceId,
        dependency: "attachment_scanner",
        attachmentScanner: "unavailable",
      });
    } catch (error) {
      logSafeError(server, reply.request.id, error);
      reply.code(503).send({
        status: "not_ready",
        instanceId: config.instanceId,
        dependency: "attachment_scanner",
        attachmentScanner: "unavailable",
      });
    }
  };
  server.get("/health/ready", { schema: { hide: true } }, readinessHandler);
  server.get(
    "/api/v1/health/ready",
    { schema: { tags: ["Health"], summary: "Check database and attachment scanner readiness" } },
    readinessHandler,
  );
  server.get(
    "/health/worker",
    { schema: { hide: true } },
    async () => ({
      status: config.workerEnabled ? "enabled" : "disabled",
      concurrency: config.workerConcurrency,
      pollIntervalMs: config.workerPollInterval,
      maxRetries: config.workerMaxRetries,
    }),
  );

  server.register(registerAuthRoutes, { prefix: "/api/v1/auth" });
  server.register(registerOrganizationRoutes, { prefix: "/api/v1/organizations" });
  server.register(registerProjectRoutes, { prefix: "/api/v1" });
  server.register(registerApiKeyRoutes, { prefix: "/api/v1" });
  server.register(registerDnsRoutes, { prefix: "/api/v1" });
  server.register(registerDomainRoutes, { prefix: "/api/v1" });
  server.register(registerInfrastructureRoutes, { prefix: "/api/v1" });
  server.register(registerAuthoritativeDnsRoutes, { prefix: "/api/v1" });
  server.register(registerDnssecRoutes, { prefix: "/api/v1" });
  server.register(registerProxyControlRoutes, { prefix: "/api/v1" });
  server.register(registerProxyManagementRoutes, { prefix: "/api/v1" });
  server.register(registerProxyCacheRoutes, { prefix: "/api/v1" });
  server.register(registerProxyOriginHealthRoutes, { prefix: "/api/v1" });
  server.register(registerProxyAnalyticsRoutes, { prefix: "/api/v1" });
  server.register(registerWafRoutes, { prefix: "/api/v1" });
  server.register(registerRateLimitRoutes, { prefix: "/api/v1" });
  server.register(registerDdosRoutes, { prefix: "/api/v1" });
  server.register(registerBotManagementRoutes, { prefix: "/api/v1" });
  server.register(registerFirewallRoutes, { prefix: "/api/v1" });
  server.register(registerApiSecurityRoutes, { prefix: "/api/v1" });
  server.register(registerJobQueueRoutes, { prefix: "/api/v1" });
  server.register(registerEmailRoutes, { prefix: "/api/v1" });
  server.register(registerSupportRoutes, { prefix: "/api/v1" });
  server.register(registerTlsCertificateRoutes);

  server.addHook("onReady", async () => {
    if (!config.authoritativeDnsEnabled) return;
    await authoritativeZoneManager.reloadAll();
    await authoritativeDnsServer.start();
  });

  server.get(
    "/api/v1/openapi.json",
    { schema: { hide: true } },
    async () => server.swagger(),
  );

  server.addHook("onClose", async () => {
    await authoritativeDnsServer.stop();
    await prisma.$disconnect();
  });

  return server;
}
