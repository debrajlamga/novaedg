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

export function createAppServer(
  config: AppConfig,
  prisma: PrismaClient,
): FastifyInstance {
  const server = Fastify({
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
          "req.body.apiKey",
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
  server.decorate("authoritativeZoneManager", authoritativeZoneManager);
  server.decorate("authoritativeDnsServer", authoritativeDnsServer);
  server.decorateRequest("auth", null);
  server.setValidatorCompiler(validatorCompiler);
  server.setSerializerCompiler(serializerCompiler);

  server.register(cookie);
  server.register(cors, {
    origin: [...config.allowedOrigins],
    credentials: true,
    methods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
  });
  server.register(helmet);
  server.register(jwt, { secret: config.jwtSecret });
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
    async () => ({ status: "ok" }),
  );
  server.get(
    "/api/v1/health/live",
    { schema: { tags: ["Health"], summary: "Check process liveness" } },
    async () => ({ status: "ok" }),
  );

  const readinessHandler = async (
    _request: unknown,
    reply: import("fastify").FastifyReply,
  ): Promise<{ status: string } | void> => {
    try {
      await prisma.$queryRaw`SELECT 1`;
      return { status: "ready" };
    } catch (error) {
      logSafeError(server, reply.request.id, error);
      reply.code(503).send({ status: "not_ready" });
    }
  };
  server.get("/health/ready", { schema: { hide: true } }, readinessHandler);
  server.get(
    "/api/v1/health/ready",
    { schema: { tags: ["Health"], summary: "Check database readiness" } },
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
