import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { Prisma } from "./generated/prisma/client.js";
import { hasApiKeyScope, requireAuthentication, requireSession } from "./auth.js";
import {
  elevatedOrganizationRoles,
  projectWriteRoles,
  requireOrganizationMember,
} from "./authorization.js";
import { recordAudit, sendApiError } from "./common.js";

const slugSchema = z
  .string()
  .min(2)
  .max(63)
  .regex(/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/);

const createProjectSchema = z.object({
  name: z.string().trim().min(2).max(120),
  slug: slugSchema,
  description: z.string().trim().max(500).optional(),
});

const updateProjectSchema = z
  .object({
    name: z.string().trim().min(2).max(120).optional(),
    slug: slugSchema.optional(),
    description: z.string().trim().max(500).nullable().optional(),
  })
  .refine((value) => Object.keys(value).length > 0);

export async function registerProjectRoutes(
  server: FastifyInstance,
): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.post(
    "/organizations/:id/projects",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Projects"],
        summary: "Create a project in an organization",
        params: z.object({ id: z.uuid() }),
        body: createProjectSchema,
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.id,
        projectWriteRoles,
      );
      if (!member) return;

      try {
        const { description, ...projectFields } = request.body;
        const project = await server.prisma.$transaction(async (transaction) => {
          const created = await transaction.project.create({
            data: {
              ...projectFields,
              ...(description !== undefined ? { description } : {}),
              organizationId: request.params.id,
            },
            select: {
              id: true,
              organizationId: true,
              name: true,
              slug: true,
              description: true,
              createdAt: true,
              updatedAt: true,
            },
          });
          await recordAudit(transaction, {
            actorId: member.userId,
            organizationId: request.params.id,
            action: "project.created",
            resourceType: "project",
            resourceId: created.id,
            requestId: request.id,
          });
          return created;
        });
        return reply.code(201).send({ project });
      } catch (error) {
        if (
          error instanceof Prisma.PrismaClientKnownRequestError &&
          error.code === "P2002"
        ) {
          return sendApiError(reply, request.id, 409, "slug_exists", "A project with this slug already exists");
        }
        throw error;
      }
    },
  );

  app.get(
    "/organizations/:id/projects",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Projects"],
        summary: "List projects in an organization",
        params: z.object({ id: z.uuid() }),
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.id,
      );
      if (!member) return;
      const projects = await server.prisma.project.findMany({
        where: { organizationId: request.params.id, archivedAt: null },
        orderBy: { name: "asc" },
        select: {
          id: true,
          organizationId: true,
          name: true,
          slug: true,
          description: true,
          createdAt: true,
          updatedAt: true,
        },
      });
      return reply.send({ projects });
    },
  );

  app.get(
    "/projects/:id",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Projects"],
        summary: "Read a project",
        params: z.object({ id: z.uuid() }),
      },
    },
    async (request, reply) => {
      const project = await server.prisma.project.findFirst({
        where: { id: request.params.id, archivedAt: null },
        select: {
          id: true,
          organizationId: true,
          name: true,
          slug: true,
          description: true,
          createdAt: true,
          updatedAt: true,
        },
      });
      if (!project) {
        return sendApiError(reply, request.id, 404, "not_found", "Project not found");
      }

      if (request.auth?.kind === "api-key") {
        if (
          request.auth.organizationId !== project.organizationId ||
          !hasApiKeyScope(request, "projects:read")
        ) {
          return sendApiError(reply, request.id, 404, "not_found", "Project not found");
        }
        return reply.send({ project });
      }

      const member = await requireOrganizationMember(
        request,
        reply,
        project.organizationId,
      );
      if (!member) return;
      return reply.send({ project });
    },
  );

  app.patch(
    "/projects/:id",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Projects"],
        summary: "Update a project",
        params: z.object({ id: z.uuid() }),
        body: updateProjectSchema,
      },
    },
    async (request, reply) => {
      const existing = await server.prisma.project.findFirst({
        where: { id: request.params.id, archivedAt: null },
        select: { id: true, organizationId: true },
      });
      if (!existing) {
        return sendApiError(reply, request.id, 404, "not_found", "Project not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        existing.organizationId,
        projectWriteRoles,
      );
      if (!member) return;
      try {
        const { name, slug, description } = request.body;
        const project = await server.prisma.$transaction(async (transaction) => {
          const updated = await transaction.project.update({
            where: { id: existing.id },
            data: {
              ...(name !== undefined ? { name } : {}),
              ...(slug !== undefined ? { slug } : {}),
              ...(description !== undefined ? { description } : {}),
            },
            select: {
              id: true,
              organizationId: true,
              name: true,
              slug: true,
              description: true,
              createdAt: true,
              updatedAt: true,
            },
          });
          await recordAudit(transaction, {
            actorId: member.userId,
            organizationId: existing.organizationId,
            action: "project.updated",
            resourceType: "project",
            resourceId: existing.id,
            requestId: request.id,
            metadata: { fields: Object.keys(request.body) },
          });
          return updated;
        });
        return reply.send({ project });
      } catch (error) {
        if (
          error instanceof Prisma.PrismaClientKnownRequestError &&
          error.code === "P2002"
        ) {
          return sendApiError(reply, request.id, 409, "slug_exists", "A project with this slug already exists");
        }
        throw error;
      }
    },
  );

  app.delete(
    "/projects/:id",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Projects"],
        summary: "Archive a project",
        params: z.object({ id: z.uuid() }),
        response: { 204: z.null() },
      },
    },
    async (request, reply) => {
      const existing = await server.prisma.project.findFirst({
        where: { id: request.params.id, archivedAt: null },
        select: { id: true, organizationId: true },
      });
      if (!existing) {
        return sendApiError(reply, request.id, 404, "not_found", "Project not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        existing.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      await server.prisma.$transaction(async (transaction) => {
        await transaction.project.update({
          where: { id: existing.id },
          data: { archivedAt: new Date() },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: existing.organizationId,
          action: "project.archived",
          resourceType: "project",
          resourceId: existing.id,
          requestId: request.id,
        });
      });
      return reply.code(204).send(null);
    },
  );
}
