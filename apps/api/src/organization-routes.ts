import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { OrganizationRole, Prisma } from "./generated/prisma/client.js";
import { requireAuthentication, requireSession } from "./auth.js";
import { requireOrganizationMember, elevatedOrganizationRoles } from "./authorization.js";
import { createRateLimit, recordAudit, sendApiError } from "./common.js";
import { normalizeEmailAddress } from "./email-address.js";
import { isTransactionalEmailReady, queueTransactionalEmail, TransactionalEmailUnavailableError } from "./email-outbox.js";
import { createOpaqueToken, digestToken } from "./security.js";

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

const organizationParams = z.object({ id: z.uuid() });
const memberParams = organizationParams.extend({ userId: z.uuid() });
const invitationParams = organizationParams.extend({ invitationId: z.uuid() });
const invitationTokenSchema = z.object({
  token: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
}).strict();
const invitationSchema = z.object({
  email: z.string().trim().min(3).max(320),
  role: z.enum(["ADMIN", "DEVELOPER", "VIEWER"]).default("VIEWER"),
}).strict();
const memberRoleSchema = z.object({
  role: z.enum(["ADMIN", "DEVELOPER", "VIEWER"]),
}).strict();
const ownershipTransferSchema = z.object({
  newOwnerUserId: z.uuid(),
  organizationSlug: slugSchema,
}).strict();

function isSerializationConflict(error: unknown): boolean {
  return error instanceof Prisma.PrismaClientKnownRequestError &&
    error.code === "P2034";
}

function invitationStatus(invitation: {
  readonly acceptedAt: Date | null;
  readonly revokedAt: Date | null;
  readonly expiresAt: Date;
}, now: Date): "pending" | "accepted" | "revoked" | "expired" {
  if (invitation.acceptedAt) return "accepted";
  if (invitation.revokedAt) return "revoked";
  if (invitation.expiresAt <= now) return "expired";
  return "pending";
}

async function requireOrganizationOwner(
  request: Parameters<typeof requireOrganizationMember>[0],
  reply: Parameters<typeof requireOrganizationMember>[1],
  organizationId: string,
) {
  return await requireOrganizationMember(
    request,
    reply,
    organizationId,
    [OrganizationRole.OWNER],
  );
}

export async function registerOrganizationRoutes(
  server: FastifyInstance,
): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();
  const invitationRateLimit = createRateLimit(5, 60 * 60_000);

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

  app.get(
    "/:id/invitations",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Organizations"],
        summary: "List organization invitations",
        params: organizationParams,
      },
    },
    async (request, reply) => {
      const owner = await requireOrganizationOwner(
        request,
        reply,
        request.params.id,
      );
      if (!owner) return;
      const now = new Date();
      const invitations = await server.prisma.organizationInvitation.findMany({
        where: { organizationId: request.params.id },
        orderBy: { createdAt: "desc" },
        take: 100,
        select: {
          id: true,
          email: true,
          role: true,
          expiresAt: true,
          acceptedAt: true,
          revokedAt: true,
          createdAt: true,
        },
      });
      return reply.send({
        invitations: invitations.map((invitation) => ({
          id: invitation.id,
          email: invitation.email,
          role: invitation.role.toLowerCase(),
          expiresAt: invitation.expiresAt,
          createdAt: invitation.createdAt,
          status: invitationStatus(invitation, now),
        })),
      });
    },
  );

  app.post(
    "/:id/invitations",
    {
      preHandler: [requireSession, invitationRateLimit],
      schema: {
        tags: ["Organizations"],
        summary: "Invite a member to an organization",
        params: organizationParams,
        body: invitationSchema,
      },
    },
    async (request, reply) => {
      const owner = await requireOrganizationOwner(
        request,
        reply,
        request.params.id,
      );
      if (!owner) return;
      let email: string;
      try {
        email = normalizeEmailAddress(request.body.email).toLowerCase();
      } catch {
        return sendApiError(
          reply,
          request.id,
          400,
          "invitation_email_invalid",
          "Invitation email address is invalid",
        );
      }
      const webUrl = server.appConfig.webUrl;
      if (!webUrl || !await isTransactionalEmailReady(server)) {
        return sendApiError(
          reply,
          request.id,
          503,
          "email_delivery_not_configured",
          "The NOVAEDGE email system is not ready to queue organization invitations",
        );
      }

      const token = createOpaqueToken();
      try {
        const result = await server.prisma.$transaction(async (transaction) => {
          const currentOwner = await transaction.organizationMember.findUnique({
            where: {
              organizationId_userId: {
                organizationId: request.params.id,
                userId: owner.userId,
              },
            },
            select: { role: true },
          });
          if (currentOwner?.role !== OrganizationRole.OWNER) {
            return { error: "not_owner" } as const;
          }
          const organization = await transaction.organization.findUnique({
            where: { id: request.params.id },
            select: { id: true, name: true, slug: true },
          });
          if (!organization) return { error: "organization_not_found" } as const;

          const existingMember = await transaction.organizationMember.findFirst({
            where: {
              organizationId: organization.id,
              user: { is: { email: { equals: email, mode: "insensitive" } } },
            },
            select: { id: true },
          });
          if (existingMember) return { error: "already_member" } as const;

          const now = new Date();
          const duplicate = await transaction.organizationInvitation.findFirst({
            where: {
              organizationId: organization.id,
              email,
              acceptedAt: null,
              revokedAt: null,
              expiresAt: { gt: now },
            },
            select: { id: true },
          });
          if (duplicate) return { error: "duplicate_invitation" } as const;

          const invitation = await transaction.organizationInvitation.create({
            data: {
              organizationId: organization.id,
              email,
              role: request.body.role,
              tokenHash: digestToken(token),
              invitedById: owner.userId,
              expiresAt: new Date(now.getTime() + 48 * 60 * 60_000),
            },
            select: {
              id: true,
              email: true,
              role: true,
              expiresAt: true,
              createdAt: true,
            },
          });
          const actionUrl = new URL(
            "/organization-invitation/accept",
            webUrl,
          );
          actionUrl.hash = `token=${token}`;
          await queueTransactionalEmail(server, transaction, {
            recipient: email,
            templateId: "organization_invitation",
            values: {
              actionUrl: actionUrl.toString(),
              details: `Organization: ${organization.name}. Assigned role: ${request.body.role.toLowerCase()}.`,
            },
            idempotencyKey: `organization-invitation:${invitation.id}`,
            createdById: owner.userId,
          });
          await recordAudit(transaction, {
            actorId: owner.userId,
            organizationId: organization.id,
            action: "organization.invitation.created",
            resourceType: "organization_invitation",
            resourceId: invitation.id,
            requestId: request.id,
            metadata: {
              email: invitation.email,
              role: invitation.role,
              expiresAt: invitation.expiresAt.toISOString(),
            },
          });
          return { invitation };
        }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable });

        if ("error" in result) {
          if (result.error === "not_owner") {
            return sendApiError(reply, request.id, 403, "forbidden", "Only the organization owner can invite members");
          }
          if (result.error === "organization_not_found") {
            return sendApiError(reply, request.id, 404, "not_found", "Organization not found");
          }
          if (result.error === "already_member") {
            return sendApiError(reply, request.id, 409, "already_member", "This account is already an organization member");
          }
          return sendApiError(reply, request.id, 409, "invitation_exists", "A pending invitation already exists for this address");
        }
        return reply.code(201).send({
          invitation: {
            ...result.invitation,
            role: result.invitation.role.toLowerCase(),
            status: "pending",
          },
          delivery: "queued",
        });
      } catch (error) {
        if (error instanceof TransactionalEmailUnavailableError) {
          return sendApiError(
            reply,
            request.id,
            503,
            "email_delivery_not_configured",
            "The NOVAEDGE email system could not queue this invitation",
          );
        }
        if (isSerializationConflict(error)) {
          return sendApiError(
            reply,
            request.id,
            409,
            "invitation_conflict",
            "The invitation changed concurrently; retry the request",
          );
        }
        throw error;
      }
    },
  );

  app.delete(
    "/:id/invitations/:invitationId",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Organizations"],
        summary: "Revoke a pending organization invitation",
        params: invitationParams,
        response: { 204: z.null() },
      },
    },
    async (request, reply) => {
      const owner = await requireOrganizationOwner(
        request,
        reply,
        request.params.id,
      );
      if (!owner) return;
      const now = new Date();
      const result = await server.prisma.$transaction(async (transaction) => {
        const currentOwner = await transaction.organizationMember.findUnique({
          where: {
            organizationId_userId: {
              organizationId: request.params.id,
              userId: owner.userId,
            },
          },
          select: { role: true },
        });
        if (currentOwner?.role !== OrganizationRole.OWNER) return "not_owner" as const;
        const invitation = await transaction.organizationInvitation.findFirst({
          where: {
            id: request.params.invitationId,
            organizationId: request.params.id,
          },
          select: {
            id: true,
            email: true,
            role: true,
            expiresAt: true,
            acceptedAt: true,
            revokedAt: true,
          },
        });
        if (!invitation) return "not_found" as const;
        if (invitationStatus(invitation, now) !== "pending") {
          return "not_pending" as const;
        }
        const revoked = await transaction.organizationInvitation.updateMany({
          where: {
            id: invitation.id,
            organizationId: request.params.id,
            acceptedAt: null,
            revokedAt: null,
            expiresAt: { gt: now },
          },
          data: { revokedAt: now },
        });
        if (revoked.count !== 1) return "not_pending" as const;
        await recordAudit(transaction, {
          actorId: owner.userId,
          organizationId: request.params.id,
          action: "organization.invitation.revoked",
          resourceType: "organization_invitation",
          resourceId: invitation.id,
          requestId: request.id,
          metadata: { email: invitation.email, role: invitation.role },
        });
        return "revoked" as const;
      }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable }).catch((error: unknown) => {
        if (!isSerializationConflict(error)) throw error;
        return "conflict" as const;
      });
      if (result === "conflict") {
        return sendApiError(reply, request.id, 409, "invitation_conflict", "The invitation changed concurrently; reload and retry");
      }
      if (result === "not_owner") {
        return sendApiError(reply, request.id, 403, "forbidden", "Only the organization owner can revoke invitations");
      }
      if (result === "not_found") {
        return sendApiError(reply, request.id, 404, "not_found", "Invitation not found");
      }
      if (result === "not_pending") {
        return sendApiError(reply, request.id, 409, "invitation_not_pending", "Only pending invitations can be revoked");
      }
      return reply.code(204).send(null);
    },
  );

  app.patch(
    "/:id/members/:userId",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Organizations"],
        summary: "Change an organization member role",
        params: memberParams,
        body: memberRoleSchema,
      },
    },
    async (request, reply) => {
      const owner = await requireOrganizationOwner(
        request,
        reply,
        request.params.id,
      );
      if (!owner) return;
      if (request.params.userId === owner.userId) {
        return sendApiError(reply, request.id, 400, "self_role_change", "Owners cannot change their own role");
      }
      const result = await server.prisma.$transaction(async (transaction) => {
        const currentOwner = await transaction.organizationMember.findUnique({
          where: {
            organizationId_userId: {
              organizationId: request.params.id,
              userId: owner.userId,
            },
          },
          select: { id: true, role: true },
        });
        if (currentOwner?.role !== OrganizationRole.OWNER) return "not_owner" as const;
        const member = await transaction.organizationMember.findUnique({
          where: {
            organizationId_userId: {
              organizationId: request.params.id,
              userId: request.params.userId,
            },
          },
          select: {
            id: true,
            role: true,
            user: { select: { email: true } },
          },
        });
        if (!member) return "not_found" as const;
        if (member.role === OrganizationRole.OWNER) return "owner_role" as const;
        if (member.role === request.body.role) return { member } as const;
        const updated = await transaction.organizationMember.updateMany({
          where: { id: member.id, role: member.role },
          data: { role: request.body.role },
        });
        if (updated.count !== 1) return "conflict" as const;
        await recordAudit(transaction, {
          actorId: owner.userId,
          organizationId: request.params.id,
          action: "organization.member.role_changed",
          resourceType: "organization_member",
          resourceId: member.id,
          requestId: request.id,
          metadata: {
            email: member.user.email,
            previousRole: member.role,
            role: request.body.role,
          },
        });
        return { member: { ...member, role: request.body.role } } as const;
      }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable }).catch((error: unknown) => {
        if (!isSerializationConflict(error)) throw error;
        return "conflict" as const;
      });
      if (result === "not_owner") {
        return sendApiError(reply, request.id, 403, "forbidden", "Only the organization owner can manage member roles");
      }
      if (result === "not_found") {
        return sendApiError(reply, request.id, 404, "not_found", "Organization member not found");
      }
      if (result === "owner_role") {
        return sendApiError(reply, request.id, 409, "ownership_transfer_required", "Use the ownership transfer workflow to change an owner");
      }
      if (result === "conflict") {
        return sendApiError(reply, request.id, 409, "member_changed", "The member role changed concurrently");
      }
      return reply.send({
        member: {
          userId: request.params.userId,
          email: result.member.user.email,
          role: result.member.role.toLowerCase(),
        },
      });
    },
  );

  app.delete(
    "/:id/members/:userId",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Organizations"],
        summary: "Remove an organization member",
        params: memberParams,
        response: { 204: z.null() },
      },
    },
    async (request, reply) => {
      const owner = await requireOrganizationOwner(
        request,
        reply,
        request.params.id,
      );
      if (!owner) return;
      if (request.params.userId === owner.userId) {
        return sendApiError(reply, request.id, 409, "owner_cannot_leave", "Transfer ownership before leaving the organization");
      }
      const result = await server.prisma.$transaction(async (transaction) => {
        const currentOwner = await transaction.organizationMember.findUnique({
          where: {
            organizationId_userId: {
              organizationId: request.params.id,
              userId: owner.userId,
            },
          },
          select: { role: true },
        });
        if (currentOwner?.role !== OrganizationRole.OWNER) return "not_owner" as const;
        const member = await transaction.organizationMember.findUnique({
          where: {
            organizationId_userId: {
              organizationId: request.params.id,
              userId: request.params.userId,
            },
          },
          select: {
            id: true,
            role: true,
            user: { select: { email: true } },
          },
        });
        if (!member) return "not_found" as const;
        if (member.role === OrganizationRole.OWNER) return "owner_protected" as const;
        const removed = await transaction.organizationMember.deleteMany({
          where: {
            id: member.id,
            organizationId: request.params.id,
            role: { not: OrganizationRole.OWNER },
          },
        });
        if (removed.count !== 1) return "conflict" as const;
        await recordAudit(transaction, {
          actorId: owner.userId,
          organizationId: request.params.id,
          action: "organization.member.removed",
          resourceType: "organization_member",
          resourceId: member.id,
          requestId: request.id,
          metadata: { email: member.user.email, role: member.role },
        });
        return "removed" as const;
      }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable }).catch((error: unknown) => {
        if (!isSerializationConflict(error)) throw error;
        return "conflict" as const;
      });
      if (result === "not_owner") {
        return sendApiError(reply, request.id, 403, "forbidden", "Only the organization owner can remove members");
      }
      if (result === "not_found") {
        return sendApiError(reply, request.id, 404, "not_found", "Organization member not found");
      }
      if (result === "owner_protected") {
        return sendApiError(reply, request.id, 409, "owner_protected", "An organization owner cannot be removed");
      }
      if (result === "conflict") {
        return sendApiError(reply, request.id, 409, "member_changed", "The member changed concurrently");
      }
      return reply.code(204).send(null);
    },
  );

  app.post(
    "/:id/ownership-transfer",
    {
      preHandler: requireAuthentication,
      schema: {
        tags: ["Organizations"],
        summary: "Transfer organization ownership to an eligible member",
        params: organizationParams,
        body: ownershipTransferSchema,
      },
    },
    async (request, reply) => {
      const owner = await requireOrganizationOwner(
        request,
        reply,
        request.params.id,
      );
      if (!owner) return;
      if (request.body.newOwnerUserId === owner.userId) {
        return sendApiError(reply, request.id, 400, "invalid_transfer_target", "Choose another organization member");
      }
      try {
        const transferred = await server.prisma.$transaction(async (transaction) => {
          const [organization, currentOwner, target] = await Promise.all([
            transaction.organization.findUnique({
              where: { id: request.params.id },
              select: { id: true, slug: true },
            }),
            transaction.organizationMember.findUnique({
              where: {
                organizationId_userId: {
                  organizationId: request.params.id,
                  userId: owner.userId,
                },
              },
              select: { id: true, role: true },
            }),
            transaction.organizationMember.findUnique({
              where: {
                organizationId_userId: {
                  organizationId: request.params.id,
                  userId: request.body.newOwnerUserId,
                },
              },
              select: {
                id: true,
                role: true,
                user: { select: { email: true, emailVerifiedAt: true } },
              },
            }),
          ]);
          if (!organization || !currentOwner || currentOwner.role !== OrganizationRole.OWNER) {
            return { error: "not_owner" } as const;
          }
          if (organization.slug !== request.body.organizationSlug) {
            return { error: "confirmation_mismatch" } as const;
          }
          if (!target || !target.user.emailVerifiedAt) {
            return { error: "invalid_target" } as const;
          }
          if (target.role === OrganizationRole.OWNER) {
            return { error: "already_owner" } as const;
          }
          const ownerCount = await transaction.organizationMember.count({
            where: { organizationId: organization.id, role: OrganizationRole.OWNER },
          });
          if (ownerCount !== 1) return { error: "owner_invariant" } as const;

          const demoted = await transaction.organizationMember.updateMany({
            where: {
              id: currentOwner.id,
              organizationId: organization.id,
              role: OrganizationRole.OWNER,
            },
            data: { role: OrganizationRole.ADMIN },
          });
          const promoted = await transaction.organizationMember.updateMany({
            where: { id: target.id, role: target.role },
            data: { role: OrganizationRole.OWNER },
          });
          if (demoted.count !== 1 || promoted.count !== 1) {
            return { error: "concurrent_change" } as const;
          }
          await recordAudit(transaction, {
            actorId: owner.userId,
            organizationId: organization.id,
            action: "organization.ownership.transferred",
            resourceType: "organization",
            resourceId: organization.id,
            requestId: request.id,
            metadata: {
              previousOwnerUserId: owner.userId,
              previousOwnerRole: OrganizationRole.ADMIN,
              newOwnerUserId: request.body.newOwnerUserId,
            },
          });
          return {
            previousOwnerUserId: owner.userId,
            previousOwnerRole: OrganizationRole.ADMIN,
            newOwnerUserId: request.body.newOwnerUserId,
            newOwnerEmail: target.user.email,
          } as const;
        }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable });
        if ("error" in transferred) {
          if (transferred.error === "not_owner") {
            return sendApiError(reply, request.id, 403, "forbidden", "Only the current organization owner can transfer ownership");
          }
          if (transferred.error === "confirmation_mismatch") {
            return sendApiError(reply, request.id, 400, "confirmation_mismatch", "The organization identifier did not match");
          }
          if (transferred.error === "invalid_target") {
            return sendApiError(reply, request.id, 404, "invalid_transfer_target", "The target must be a verified member of this organization");
          }
          if (transferred.error === "already_owner") {
            return sendApiError(reply, request.id, 409, "already_owner", "The target already owns this organization");
          }
          if (transferred.error === "owner_invariant") {
            return sendApiError(reply, request.id, 409, "owner_invariant", "Ownership cannot be transferred until the organization has exactly one owner");
          }
          return sendApiError(reply, request.id, 409, "ownership_conflict", "Ownership changed concurrently; reload and retry");
        }
        return reply.send({ transfer: transferred });
      } catch (error) {
        if (isSerializationConflict(error)) {
          return sendApiError(reply, request.id, 409, "ownership_conflict", "Ownership changed concurrently; reload and retry");
        }
        throw error;
      }
    },
  );

  app.post(
    "/invitations/preview",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Organizations"],
        summary: "Preview an organization invitation for the signed-in user",
        body: invitationTokenSchema,
      },
    },
    async (request, reply) => {
      const userId = request.auth?.kind === "session" ? request.auth.userId : null;
      if (!userId) {
        return sendApiError(reply, request.id, 401, "session_required", "A user session is required");
      }
      const now = new Date();
      const [user, invitation] = await Promise.all([
        server.prisma.user.findUnique({
          where: { id: userId },
          select: { email: true, emailVerifiedAt: true },
        }),
        server.prisma.organizationInvitation.findFirst({
          where: {
            tokenHash: digestToken(request.body.token),
            acceptedAt: null,
            revokedAt: null,
            expiresAt: { gt: now },
          },
          select: {
            email: true,
            role: true,
            organization: { select: { id: true, name: true, slug: true } },
          },
        }),
      ]);
      if (!user?.emailVerifiedAt) {
        return sendApiError(reply, request.id, 403, "verified_email_required", "Verify your email address before accepting organization invitations");
      }
      if (!invitation) {
        return sendApiError(reply, request.id, 404, "invitation_invalid", "Invitation is invalid, expired, revoked, or already used");
      }
      if (invitation.role === OrganizationRole.OWNER) {
        return sendApiError(reply, request.id, 409, "invitation_role_invalid", "Organization ownership cannot be granted by invitation");
      }
      if (normalizeEmailAddress(user.email).toLowerCase() !== invitation.email) {
        return sendApiError(reply, request.id, 403, "invitation_email_mismatch", "Sign in with the invited, verified email address");
      }
      const member = await server.prisma.organizationMember.findUnique({
        where: {
          organizationId_userId: {
            organizationId: invitation.organization.id,
            userId,
          },
        },
        select: { id: true },
      });
      if (member) {
        return sendApiError(reply, request.id, 409, "already_member", "This account is already an organization member");
      }
      return reply.send({
        invitation: {
          organizationId: invitation.organization.id,
          organizationName: invitation.organization.name,
          organizationSlug: invitation.organization.slug,
          role: invitation.role.toLowerCase(),
        },
      });
    },
  );

  app.post(
    "/invitations/accept",
    {
      preHandler: [requireSession, invitationRateLimit],
      schema: {
        tags: ["Organizations"],
        summary: "Accept an organization invitation",
        body: invitationTokenSchema,
      },
    },
    async (request, reply) => {
      const userId = request.auth?.kind === "session" ? request.auth.userId : null;
      if (!userId) {
        return sendApiError(reply, request.id, 401, "session_required", "A user session is required");
      }
      const now = new Date();
      try {
        const accepted = await server.prisma.$transaction(async (transaction) => {
          const [user, invitation] = await Promise.all([
            transaction.user.findUnique({
              where: { id: userId },
              select: { email: true, emailVerifiedAt: true },
            }),
            transaction.organizationInvitation.findFirst({
              where: {
                tokenHash: digestToken(request.body.token),
                acceptedAt: null,
                revokedAt: null,
                expiresAt: { gt: now },
              },
              select: {
                id: true,
                email: true,
                role: true,
                organizationId: true,
                organization: { select: { name: true, slug: true } },
              },
            }),
          ]);
          if (!user?.emailVerifiedAt) return { error: "verified_email_required" } as const;
          if (!invitation) return { error: "invitation_invalid" } as const;
          if (invitation.role === OrganizationRole.OWNER) {
            return { error: "invitation_role_invalid" } as const;
          }
          if (normalizeEmailAddress(user.email).toLowerCase() !== invitation.email) {
            return { error: "email_mismatch" } as const;
          }
          const existingMember = await transaction.organizationMember.findUnique({
            where: {
              organizationId_userId: {
                organizationId: invitation.organizationId,
                userId,
              },
            },
            select: { id: true },
          });
          if (existingMember) return { error: "already_member" } as const;
          const consumed = await transaction.organizationInvitation.updateMany({
            where: {
              id: invitation.id,
              tokenHash: digestToken(request.body.token),
              acceptedAt: null,
              revokedAt: null,
              expiresAt: { gt: now },
            },
            data: { acceptedAt: now },
          });
          if (consumed.count !== 1) return { error: "invitation_invalid" } as const;
          const member = await transaction.organizationMember.create({
            data: {
              organizationId: invitation.organizationId,
              userId,
              role: invitation.role,
            },
            select: { userId: true, role: true, createdAt: true },
          });
          await recordAudit(transaction, {
            actorId: userId,
            organizationId: invitation.organizationId,
            action: "organization.invitation.accepted",
            resourceType: "organization_invitation",
            resourceId: invitation.id,
            requestId: request.id,
            metadata: {
              email: invitation.email,
              role: invitation.role,
              memberUserId: userId,
            },
          });
          return {
            organizationId: invitation.organizationId,
            organizationName: invitation.organization.name,
            organizationSlug: invitation.organization.slug,
            member,
          } as const;
        }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable });
        if ("error" in accepted) {
          if (accepted.error === "verified_email_required") {
            return sendApiError(reply, request.id, 403, "verified_email_required", "Verify your email address before accepting organization invitations");
          }
          if (accepted.error === "email_mismatch") {
            return sendApiError(reply, request.id, 403, "invitation_email_mismatch", "Sign in with the invited, verified email address");
          }
          if (accepted.error === "already_member") {
            return sendApiError(reply, request.id, 409, "already_member", "This account is already an organization member");
          }
          if (accepted.error === "invitation_role_invalid") {
            return sendApiError(reply, request.id, 409, "invitation_role_invalid", "Organization ownership cannot be granted by invitation");
          }
          return sendApiError(reply, request.id, 404, "invitation_invalid", "Invitation is invalid, expired, revoked, or already used");
        }
        return reply.code(201).send({
          membership: {
            ...accepted.member,
            role: accepted.member.role.toLowerCase(),
          },
          organization: {
            id: accepted.organizationId,
            name: accepted.organizationName,
            slug: accepted.organizationSlug,
          },
        });
      } catch (error) {
        if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === "P2002") {
          return sendApiError(reply, request.id, 409, "already_member", "This account is already an organization member");
        }
        if (isSerializationConflict(error)) {
          return sendApiError(reply, request.id, 409, "invitation_conflict", "The invitation changed concurrently; reload and retry");
        }
        throw error;
      }
    },
  );
}
