import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { requireSession } from "./auth.js";
import {
  elevatedOrganizationRoles,
  requireOrganizationMember,
} from "./authorization.js";
import { recordAudit, sendApiError } from "./common.js";
import { createOpaqueToken, digestToken } from "./security.js";

const createApiKeySchema = z.object({
  name: z.string().trim().min(2).max(120),
  scopes: z.array(z.enum(["projects:read", "storage:read", "storage:write"])).min(1).max(10),
  expiresAt: z.iso.datetime().optional(),
});

export async function registerApiKeyRoutes(
  server: FastifyInstance,
): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.post(
    "/organizations/:id/api-keys",
    {
      preHandler: requireSession,
      schema: {
        tags: ["API keys"],
        summary: "Create an API key; the secret is shown once",
        params: z.object({ id: z.uuid() }),
        body: createApiKeySchema,
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.id,
        elevatedOrganizationRoles,
      );
      if (!member) return;

      const expiresAt = request.body.expiresAt
        ? new Date(request.body.expiresAt)
        : null;
      if (
        expiresAt &&
        (expiresAt.getTime() <= Date.now() ||
          expiresAt.getTime() > Date.now() + 365 * 24 * 60 * 60 * 1000)
      ) {
        return sendApiError(
          reply,
          request.id,
          400,
          "invalid_expiry",
          "API key expiry must be within the next 365 days",
        );
      }

      const secret = createOpaqueToken();
      const apiKey = await server.prisma.$transaction(async (transaction) => {
        const created = await transaction.apiKey.create({
          data: {
            organizationId: request.params.id,
            createdById: member.userId,
            name: request.body.name,
            keyHash: digestToken(secret),
            scopes: request.body.scopes,
            expiresAt,
          },
          select: {
            id: true,
            name: true,
            scopes: true,
            expiresAt: true,
            createdAt: true,
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.id,
          action: "api_key.created",
          resourceType: "api_key",
          resourceId: created.id,
          requestId: request.id,
          metadata: { name: created.name, scopes: created.scopes },
        });
        return created;
      });

      return reply.code(201).send({
        apiKey: {
          ...apiKey,
          secret: `nx_live_${apiKey.id}.${secret}`,
        },
      });
    },
  );

  app.get(
    "/organizations/:id/api-keys",
    {
      preHandler: requireSession,
      schema: {
        tags: ["API keys"],
        summary: "List API keys without exposing their secrets",
        params: z.object({ id: z.uuid() }),
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.id,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const apiKeys = await server.prisma.apiKey.findMany({
        where: { organizationId: request.params.id },
        orderBy: { createdAt: "desc" },
        select: {
          id: true,
          name: true,
          scopes: true,
          expiresAt: true,
          lastUsedAt: true,
          revokedAt: true,
          createdAt: true,
        },
      });
      return reply.send({ apiKeys });
    },
  );

  app.delete(
    "/api-keys/:id",
    {
      preHandler: requireSession,
      schema: {
        tags: ["API keys"],
        summary: "Revoke an API key",
        params: z.object({ id: z.uuid() }),
        response: { 204: z.null() },
      },
    },
    async (request, reply) => {
      const apiKey = await server.prisma.apiKey.findUnique({
        where: { id: request.params.id },
        select: { id: true, organizationId: true, revokedAt: true },
      });
      if (!apiKey) {
        return sendApiError(reply, request.id, 404, "not_found", "API key not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        apiKey.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;

      if (!apiKey.revokedAt) {
        await server.prisma.$transaction(async (transaction) => {
          await transaction.apiKey.update({
            where: { id: apiKey.id },
            data: { revokedAt: new Date() },
          });
          await recordAudit(transaction, {
            actorId: member.userId,
            organizationId: apiKey.organizationId,
            action: "api_key.revoked",
            resourceType: "api_key",
            resourceId: apiKey.id,
            requestId: request.id,
          });
        });
      }
      return reply.code(204).send(null);
    },
  );
}
