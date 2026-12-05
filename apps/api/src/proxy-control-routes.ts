import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { Prisma } from "./generated/prisma/client.js";
import { requireSession } from "./auth.js";
import {
  elevatedOrganizationRoles,
  projectWriteRoles,
  requireOrganizationMember,
} from "./authorization.js";
import { recordAudit, sendApiError, createRateLimit } from "./common.js";
import {
  createProxyConfigurationVersion,
  activateProxyConfigurationVersion,
  deactivateProxyApplication,
  generateProxyApplicationConfiguration,
  configurationHash,
  rollbackProxyConfigurationVersion,
  ProxyControlError,
} from "./proxy-control.js";

async function retryProxyControlTransaction<T>(
  operation: () => Promise<T>,
): Promise<T> {
  for (let attempt = 0; ; attempt += 1) {
    try {
      return await operation();
    } catch (error) {
      if (
        !(error instanceof Prisma.PrismaClientKnownRequestError) ||
        error.code !== "P2034" ||
        attempt === 2
      ) {
        throw error;
      }
      await new Promise((resolve) => setTimeout(resolve, 10 * (attempt + 1)));
    }
  }
}

async function findProxyApplication(
  server: FastifyInstance,
  proxyApplicationId: string,
): Promise<{ readonly id: string; readonly organizationId: string } | null> {
  return server.prisma.proxyApplication.findFirst({
    where: { id: proxyApplicationId, archivedAt: null },
    select: { id: true, organizationId: true },
  });
}

export async function registerProxyControlRoutes(
  server: FastifyInstance,
): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();
  const paramsSchema = z.object({ id: z.uuid() });
  const versionParamsSchema = z.object({
    id: z.uuid(),
    versionId: z.uuid(),
  });
  const rollbackSchema = z.object({ configurationVersionId: z.uuid() });

  app.post(
    "/proxy-applications/:id/config/preview",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Proxy"],
        summary: "Preview a proxy application configuration",
        params: paramsSchema,
      },
    },
    async (request, reply) => {
      const application = await findProxyApplication(server, request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId);
      if (!member) return;
      try {
        const result = await server.prisma.$transaction((transaction) =>
          generateProxyApplicationConfiguration(
            transaction,
            application.organizationId,
            application.id,
            {
              localDevelopmentOriginAddresses:
                server.appConfig.proxyLocalDevelopmentOriginAddresses,
            },
          ),
        );
        return reply.send({
          configuration: result.configuration,
          snapshotHash: configurationHash(result.configuration),
          valid: true,
        });
      } catch (error) {
        if (error instanceof ProxyControlError) {
          return sendApiError(reply, request.id, 400, error.code, error.message);
        }
        throw error;
      }
    },
  );

  app.post(
    "/proxy-applications/:id/config/validate",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Proxy"],
        summary: "Validate a proxy application configuration",
        params: paramsSchema,
      },
    },
    async (request, reply) => {
      const application = await findProxyApplication(server, request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId);
      if (!member) return;
      try {
        const result = await server.prisma.$transaction((transaction) =>
          generateProxyApplicationConfiguration(
            transaction,
            application.organizationId,
            application.id,
            {
              localDevelopmentOriginAddresses:
                server.appConfig.proxyLocalDevelopmentOriginAddresses,
            },
          ),
        );
        return reply.send({
          valid: true,
          snapshotHash: configurationHash(result.configuration),
        });
      } catch (error) {
        if (error instanceof ProxyControlError) {
          return reply.code(400).send({
            valid: false,
            error: { code: error.code, message: error.message, requestId: request.id },
          });
        }
        throw error;
      }
    },
  );

  app.post(
    "/proxy-applications/:id/config/versions",
    {
      preHandler: [requireSession, createRateLimit(10, 60_000)],
      schema: {
        tags: ["Proxy"],
        summary: "Create an immutable proxy configuration version",
        params: paramsSchema,
      },
    },
    async (request, reply) => {
      const application = await findProxyApplication(server, request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(
        request,
        reply,
        application.organizationId,
        projectWriteRoles,
      );
      if (!member) return;
      try {
        const created = await server.prisma.$transaction(async (transaction) => {
          const version = await createProxyConfigurationVersion(
            transaction,
            application.organizationId,
            application.id,
            member.userId,
            {
              localDevelopmentOriginAddresses:
                server.appConfig.proxyLocalDevelopmentOriginAddresses,
            },
          );
          await recordAudit(transaction, {
            actorId: member.userId,
            organizationId: application.organizationId,
            action: "proxy_configuration.created",
            resourceType: "proxy_configuration_version",
            resourceId: version.id,
            requestId: request.id,
            metadata: { proxyApplicationId: application.id, version: version.version, snapshotHash: version.snapshotHash },
          });
          return version;
        });
        return reply.code(201).send({ version: created });
      } catch (error) {
        if (error instanceof ProxyControlError) {
          return sendApiError(reply, request.id, 400, error.code, error.message);
        }
        throw error;
      }
    },
  );

  app.get(
    "/proxy-applications/:id/config/versions",
    {
      preHandler: requireSession,
      schema: { tags: ["Proxy"], summary: "List proxy configuration versions", params: paramsSchema },
    },
    async (request, reply) => {
      const application = await findProxyApplication(server, request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId);
      if (!member) return;
      const versions = await server.prisma.proxyConfigurationVersion.findMany({
        where: { organizationId: application.organizationId, proxyApplicationId: application.id },
        orderBy: { version: "desc" },
        select: {
          id: true,
          version: true,
          snapshotHash: true,
          validationStatus: true,
          validationErrors: true,
          createdAt: true,
          createdById: true,
        },
      });
      return reply.send({ versions });
    },
  );

  app.get(
    "/proxy-applications/:id/config/versions/:versionId",
    {
      preHandler: requireSession,
      schema: { tags: ["Proxy"], summary: "Retrieve a proxy configuration version", params: versionParamsSchema },
    },
    async (request, reply) => {
      const application = await findProxyApplication(server, request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId);
      if (!member) return;
      const version = await server.prisma.proxyConfigurationVersion.findFirst({
        where: {
          id: request.params.versionId,
          organizationId: application.organizationId,
          proxyApplicationId: application.id,
        },
        select: {
          id: true,
          version: true,
          snapshotJson: true,
          snapshotHash: true,
          validationStatus: true,
          validationErrors: true,
          createdAt: true,
          createdById: true,
        },
      });
      if (!version) return sendApiError(reply, request.id, 404, "not_found", "Configuration version not found");
      return reply.send({ version });
    },
  );

  app.post(
    "/proxy-applications/:id/config/activate",
    {
      preHandler: [requireSession, createRateLimit(5, 60_000)],
      schema: {
        tags: ["Proxy"],
        summary: "Activate an immutable proxy configuration version",
        params: paramsSchema,
        body: rollbackSchema,
      },
    },
    async (request, reply) => {
      const application = await findProxyApplication(server, request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(
        request,
        reply,
        application.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      try {
        const result = await retryProxyControlTransaction(() =>
          server.prisma.$transaction((transaction) =>
            activateProxyConfigurationVersion(
              transaction,
              application.organizationId,
              application.id,
              request.body.configurationVersionId,
              member.userId,
              request.id,
            ),
          ),
        );
        if (result.status === "FAILED") {
          return sendApiError(
            reply,
            request.id,
            409,
            result.errorCode ?? "activation_failed",
            "Configuration version could not be activated",
          );
        }
        await server.prisma.auditLog.create({
          data: {
            actorId: member.userId,
            organizationId: application.organizationId,
            action: "proxy_configuration.activated",
            resourceType: "proxy_configuration_version",
            resourceId: request.body.configurationVersionId,
            requestId: request.id,
            metadata: { proxyApplicationId: application.id },
          },
        });
        return reply.send({ activation: result });
      } catch (error) {
        if (error instanceof ProxyControlError) {
          return sendApiError(reply, request.id, 409, error.code, error.message);
        }
        throw error;
      }
    },
  );

  app.post(
    "/proxy-applications/:id/config/rollback",
    {
      preHandler: [requireSession, createRateLimit(5, 60_000)],
      schema: {
        tags: ["Proxy"],
        summary: "Rollback proxy control-plane configuration",
        params: paramsSchema,
        body: rollbackSchema,
      },
    },
    async (request, reply) => {
      const application = await findProxyApplication(server, request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(
        request,
        reply,
        application.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      try {
        const result = await retryProxyControlTransaction(() =>
          server.prisma.$transaction((transaction) =>
            rollbackProxyConfigurationVersion(
              transaction,
              application.organizationId,
              application.id,
              request.body.configurationVersionId,
              member.userId,
              request.id,
            ),
          ),
        );
        if (result.status === "FAILED") {
          return sendApiError(
            reply,
            request.id,
            409,
            result.errorCode ?? "rollback_failed",
            "Configuration version could not be rolled back",
          );
        }
        await server.prisma.auditLog.create({
          data: {
            actorId: member.userId,
            organizationId: application.organizationId,
            action: "proxy_configuration.rolled_back",
            resourceType: "proxy_configuration_version",
            resourceId: request.body.configurationVersionId,
            requestId: request.id,
            metadata: { proxyApplicationId: application.id },
          },
        });
        return reply.send({ activation: result });
      } catch (error) {
        if (error instanceof ProxyControlError) {
          return sendApiError(reply, request.id, 409, error.code, error.message);
        }
        throw error;
      }
    },
  );

  app.post(
    "/proxy-applications/:id/config/deactivate",
    {
      preHandler: [requireSession, createRateLimit(5, 60_000)],
      schema: { tags: ["Proxy"], summary: "Deactivate proxy control-plane configuration", params: paramsSchema },
    },
    async (request, reply) => {
      const application = await findProxyApplication(server, request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(
        request,
        reply,
        application.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const result = await server.prisma.$transaction((transaction) =>
        deactivateProxyApplication(
          transaction,
          application.organizationId,
          application.id,
          member.userId,
          request.id,
        ),
      );
      await server.prisma.auditLog.create({
        data: {
          actorId: member.userId,
          organizationId: application.organizationId,
          action: "proxy_configuration.deactivated",
          resourceType: "proxy_application",
          resourceId: application.id,
          requestId: request.id,
          metadata: { proxyApplicationId: application.id },
        },
      });
      return reply.send({ activation: result });
    },
  );

  app.get(
    "/proxy-applications/:id/config/active",
    {
      preHandler: requireSession,
      schema: { tags: ["Proxy"], summary: "Retrieve active proxy configuration", params: paramsSchema },
    },
    async (request, reply) => {
      const application = await server.prisma.proxyApplication.findFirst({
        where: { id: request.params.id, archivedAt: null },
        select: {
          id: true,
          organizationId: true,
          status: true,
          activeConfigurationVersionId: true,
          activeConfigurationVersion: {
            select: {
              id: true,
              version: true,
              snapshotHash: true,
              validationStatus: true,
              createdAt: true,
            },
          },
        },
      });
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId);
      if (!member) return;
      return reply.send({
        active: application.status === "ACTIVE" ? application.activeConfigurationVersion : null,
      });
    },
  );

  app.get(
    "/proxy-applications/:id/config/activations",
    {
      preHandler: requireSession,
      schema: { tags: ["Proxy"], summary: "List proxy configuration activation history", params: paramsSchema },
    },
    async (request, reply) => {
      const application = await findProxyApplication(server, request.params.id);
      if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
      const member = await requireOrganizationMember(request, reply, application.organizationId);
      if (!member) return;
      const activations = await server.prisma.proxyActivation.findMany({
        where: { organizationId: application.organizationId, proxyApplicationId: application.id },
        orderBy: { createdAt: "desc" },
        select: {
          id: true,
          kind: true,
          status: true,
          configurationVersionId: true,
          previousConfigurationVersionId: true,
          errorCode: true,
          requestId: true,
          createdAt: true,
          createdById: true,
        },
      });
      return reply.send({ activations });
    },
  );

  app.get(
    "/proxy-applications/:id/config/synchronization",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Proxy"],
        summary: "Read proxy runtime synchronization state",
        params: paramsSchema,
      },
    },
    async (request, reply) => {
      const application = await server.prisma.proxyApplication.findFirst({
        where: { id: request.params.id, archivedAt: null },
        select: {
          id: true,
          organizationId: true,
          status: true,
          activeConfigurationVersion: {
            select: { id: true, version: true, snapshotHash: true },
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

      const [sync, runtime] = await Promise.all([
        server.prisma.proxySynchronization.findUnique({
          where: { proxyApplicationId: application.id },
          select: {
            runtimeVersion: true,
            runtimeHash: true,
            runtimeGeneration: true,
            status: true,
            attemptCount: true,
            lastAttemptAt: true,
            lastSuccessAt: true,
            nextRetryAt: true,
            errorCode: true,
          },
        }),
        server.prisma.proxyRuntimeSyncState.findUnique({
          where: { id: 1 },
          select: {
            desiredGeneration: true,
            desiredManifestHash: true,
            runtimeGeneration: true,
            runtimeManifestHash: true,
            status: true,
            lastAttemptAt: true,
            lastSuccessAt: true,
            nextRetryAt: true,
            errorCode: true,
          },
        }),
      ]);
      const desired = application.status === "ACTIVE"
        ? application.activeConfigurationVersion
        : null;
      const status = !server.appConfig.proxySyncDirectory
        ? "RUNTIME_UNAVAILABLE"
        : sync?.status ?? (desired ? "PENDING" : "RUNTIME_UNAVAILABLE");
      return reply.send({
        synchronization: {
          desired: desired
            ? {
              versionId: desired.id,
              version: desired.version,
              hash: desired.snapshotHash,
            }
            : null,
          runtime: {
            version: sync?.runtimeVersion ?? null,
            hash: sync?.runtimeHash ?? null,
            generation: sync?.runtimeGeneration ?? 0,
          },
          status,
          attempts: sync?.attemptCount ?? 0,
          lastAttemptAt: sync?.lastAttemptAt ?? runtime?.lastAttemptAt ?? null,
          lastSuccessAt: sync?.lastSuccessAt ?? runtime?.lastSuccessAt ?? null,
          nextRetryAt: sync?.nextRetryAt ?? runtime?.nextRetryAt ?? null,
          runtimeGeneration: runtime?.runtimeGeneration ?? 0,
          runtimeManifestHash: runtime?.runtimeManifestHash ?? null,
          desiredGeneration: runtime?.desiredGeneration ?? 0,
          desiredManifestHash: runtime?.desiredManifestHash ?? null,
          runtimeHealth: server.appConfig.proxySyncDirectory
            ? runtime?.status ?? "RUNTIME_UNAVAILABLE"
            : "RUNTIME_UNAVAILABLE",
          errorCode: !server.appConfig.proxySyncDirectory
            ? "runtime_sync_not_configured"
            : sync?.errorCode ?? runtime?.errorCode ?? null,
        },
      });
    },
  );

  app.post(
    "/proxy-applications/:id/config/synchronization/retry",
    {
      preHandler: [requireSession, createRateLimit(5, 60_000)],
      schema: {
        tags: ["Proxy"],
        summary: "Retry proxy runtime synchronization",
        params: paramsSchema,
      },
    },
    async (request, reply) => {
      const application = await server.prisma.proxyApplication.findFirst({
        where: { id: request.params.id, archivedAt: null },
        select: {
          id: true,
          organizationId: true,
          activeConfigurationVersionId: true,
          activeConfigurationVersion: {
            select: { version: true, snapshotHash: true },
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
        elevatedOrganizationRoles,
      );
      if (!member) return;
      if (!server.appConfig.proxySyncDirectory) {
        return sendApiError(
          reply,
          request.id,
          503,
          "runtime_sync_not_configured",
          "Proxy runtime synchronization is not configured",
        );
      }

      await server.prisma.$transaction(async (transaction) => {
        await transaction.proxySynchronization.upsert({
          where: { proxyApplicationId: application.id },
          create: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            desiredVersionId: application.activeConfigurationVersionId,
            desiredVersion: application.activeConfigurationVersion?.version ?? null,
            desiredHash: application.activeConfigurationVersion?.snapshotHash ?? null,
            status: "PENDING",
          },
          update: {
            desiredVersionId: application.activeConfigurationVersionId,
            desiredVersion: application.activeConfigurationVersion?.version ?? null,
            desiredHash: application.activeConfigurationVersion?.snapshotHash ?? null,
            status: "PENDING",
            attemptCount: 0,
            nextRetryAt: null,
            errorCode: null,
          },
        });
        await transaction.proxyRuntimeSyncState.upsert({
          where: { id: 1 },
          create: { id: 1, status: "PENDING" },
          update: {
            status: "PENDING",
            attemptCount: 0,
            nextRetryAt: null,
            errorCode: null,
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: application.organizationId,
          action: "proxy_configuration.synchronization_retried",
          resourceType: "proxy_application",
          resourceId: application.id,
          requestId: request.id,
          metadata: { proxyApplicationId: application.id },
        });
      });
      return reply.code(202).send({
        synchronization: {
          status: "PENDING",
          desiredVersion: application.activeConfigurationVersion?.version ?? null,
        },
      });
    },
  );
}
