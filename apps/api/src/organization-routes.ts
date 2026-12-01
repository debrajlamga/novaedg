import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { Prisma } from "./generated/prisma/client.js";
import { requireAuthentication, requireSession } from "./auth.js";
import { requireOrganizationMember, elevatedOrganizationRoles } from "./authorization.js";
import { recordAudit, sendApiError } from "./common.js";

const slugSchema = z
  .string()
  .min(3)
  .max(63)
  .regex(/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/);

const createOrganizationSchema = z.object({
  name: z.string().trim().min(2).max(120),
  slug: slugSchema,
});

const updateOrganizationSchema = z
  .object({
    name: z.string().trim().min(2).max(120).optional(),
    slug: slugSchema.optional(),
  })
  .refine((value) => Object.keys(value).length > 0);

export async function registerOrganizationRoutes(
  server: FastifyInstance,
): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.post(
    "/",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Organizations"],
        summary: "Create an organization",
        body: createOrganizationSchema,
      },
    },
    async (request, reply) => {
      const userId = request.auth?.kind === "session" ? request.auth.userId : null;
      if (!userId) {
        return sendApiError(reply, request.id, 401, "unauthorized", "Authentication required");
      }

      try {
        const organization = await server.prisma.$transaction(async (transaction) => {
          const created = await transaction.organization.create({
            data: request.body,
            select: { id: true, name: true, slug: true, createdAt: true },
          });
          await transaction.organizationMember.create({
            data: {
              organizationId: created.id,
              userId,
              role: "OWNER",
            },
          });
          await recordAudit(transaction, {
            actorId: userId,
            organizationId: created.id,
            action: "organization.created",
            resourceType: "organization",
            resourceId: created.id,
            requestId: request.id,
          });
          return created;
        });
        return reply.code(201).send({ organization, role: "owner" });
      } catch (error) {
        if (
          error instanceof Prisma.PrismaClientKnownRequestError &&
          error.code === "P2002"
        ) {
          return sendApiError(
            reply,
            request.id,
            409,
            "slug_exists",
            "An organization with this slug already exists",
          );
        }
        throw error;
      }
    },
  );

  app.get(
    "/",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Organizations"],
        summary: "List organizations for the current user",
      },
    },
    async (request, reply) => {
      const userId = request.auth?.kind === "session" ? request.auth.userId : null;
      if (!userId) {
        return sendApiError(reply, request.id, 401, "unauthorized", "Authentication required");
      }
      const organizations = await server.prisma.organization.findMany({
        where: { members: { some: { userId } } },
        orderBy: { name: "asc" },
        select: {
          id: true,
          name: true,
          slug: true,
          createdAt: true,
          members: {
            where: { userId },
            select: { role: true },
            take: 1,
          },
        },
      });
      return reply.send({
        organizations: organizations.map(({ members, ...organization }) => ({
          ...organization,
          role: members[0]?.role.toLowerCase() ?? "viewer",
        })),
      });
    },
  );

  app.get(
    "/:id",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Organizations"],
        summary: "Read organization details",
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
      const organization = await server.prisma.organization.findUnique({
        where: { id: request.params.id },
        select: { id: true, name: true, slug: true, createdAt: true, updatedAt: true },
      });
      if (!organization) {
        return sendApiError(reply, request.id, 404, "not_found", "Organization not found");
      }
      return reply.send({ organization, role: member.role.toLowerCase() });
    },
  );

  app.patch(
    "/:id",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Organizations"],
        summary: "Update organization details",
        params: z.object({ id: z.uuid() }),
        body: updateOrganizationSchema,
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
      try {
        const { name, slug } = request.body;
        const organization = await server.prisma.$transaction(async (transaction) => {
          const updated = await transaction.organization.update({
            where: { id: request.params.id },
            data: {
              ...(name !== undefined ? { name } : {}),
              ...(slug !== undefined ? { slug } : {}),
            },
            select: { id: true, name: true, slug: true, createdAt: true, updatedAt: true },
          });
          await recordAudit(transaction, {
            actorId: member.userId,
            organizationId: updated.id,
            action: "organization.updated",
            resourceType: "organization",
            resourceId: updated.id,
            requestId: request.id,
            metadata: {
              fields: Object.keys(request.body),
            },
          });
          return updated;
        });
        return reply.send({ organization });
      } catch (error) {
        if (
          error instanceof Prisma.PrismaClientKnownRequestError &&
          error.code === "P2002"
        ) {
          return sendApiError(
            reply,
            request.id,
            409,
            "slug_exists",
            "An organization with this slug already exists",
          );
        }
        throw error;
      }
    },
  );

  app.get(
    "/:id/members",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Organizations"],
        summary: "List organization members",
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
      const members = await server.prisma.organizationMember.findMany({
        where: { organizationId: request.params.id },
        orderBy: { createdAt: "asc" },
        select: {
          userId: true,
          role: true,
          createdAt: true,
          user: { select: { email: true } },
        },
      });
      return reply.send({
        members: members.map(({ user, ...entry }) => ({
          ...entry,
          role: entry.role.toLowerCase(),
          email: user.email,
        })),
      });
    },
  );
}
