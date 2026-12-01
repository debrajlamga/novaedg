import type { FastifyReply, FastifyRequest } from "fastify";
import {
  OrganizationRole,
  type OrganizationMember,
} from "./generated/prisma/client.js";
import { sendApiError } from "./common.js";

export async function requireOrganizationMember(
  request: FastifyRequest,
  reply: FastifyReply,
  organizationId: string,
  allowedRoles?: readonly OrganizationRole[],
): Promise<OrganizationMember | null> {
  if (request.auth?.kind !== "session") {
    sendApiError(reply, request.id, 401, "session_required", "A user session is required");
    return null;
  }

  const member = await request.server.prisma.organizationMember.findUnique({
    where: {
      organizationId_userId: {
        organizationId,
        userId: request.auth.userId,
      },
    },
  });
  if (!member) {
    sendApiError(reply, request.id, 404, "not_found", "Organization not found");
    return null;
  }
  if (allowedRoles && !allowedRoles.includes(member.role)) {
    sendApiError(reply, request.id, 403, "forbidden", "Insufficient organization role");
    return null;
  }
  return member;
}

export const elevatedOrganizationRoles = [
  OrganizationRole.OWNER,
  OrganizationRole.ADMIN,
] as const;

export const projectWriteRoles = [
  OrganizationRole.OWNER,
  OrganizationRole.ADMIN,
  OrganizationRole.DEVELOPER,
] as const;
