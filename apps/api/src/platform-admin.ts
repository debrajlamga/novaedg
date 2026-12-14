import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { PlatformRole } from "./generated/prisma/client.js";
import { sendApiError } from "./common.js";

/**
 * Prompt 15 (Roadmap Phase 8) — platform-admin guard.
 *
 * Platform ownership is its own scope (see docs/OWNER_ADMIN_DESIGN.md):
 * tenant OrganizationRole.OWNER and support SupportAgentRole.ADMIN
 * never qualify. Session auth only, MFA enrollment required, and the
 * PlatformAdmin row must be active. Mirrors requireSupportAgent.
 */

export interface PlatformAdminIdentity {
  readonly id: string;
  readonly userId: string;
  readonly role: PlatformRole;
}

const roleRank: Record<PlatformRole, number> = {
  AUDITOR: 1,
  OPERATOR: 2,
  OWNER: 3,
};

export async function requirePlatformAdmin(
  server: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  minimumRoles: readonly PlatformRole[] = [
    PlatformRole.AUDITOR,
    PlatformRole.OPERATOR,
    PlatformRole.OWNER,
  ],
): Promise<PlatformAdminIdentity | null> {
  if (request.auth?.kind !== "session") {
    sendApiError(reply, request.id, 401, "session_required", "A user session is required");
    return null;
  }
  const admin = await server.prisma.platformAdmin.findUnique({
    where: { userId: request.auth.userId },
    select: { id: true, userId: true, role: true, active: true },
  });
  if (!admin?.active) {
    sendApiError(reply, request.id, 403, "platform_admin_required", "Platform administrator access is required");
    return null;
  }
  const minimumRank = Math.min(...minimumRoles.map((role) => roleRank[role]));
  if (roleRank[admin.role] < minimumRank) {
    sendApiError(reply, request.id, 403, "platform_role_required", "Insufficient platform role");
    return null;
  }
  // MFA enrollment is mandatory for this surface: it sees every tenant.
  const mfa = await server.prisma.mfaCredential.findUnique({
    where: { userId: request.auth.userId },
    select: { enabled: true },
  });
  if (!mfa?.enabled) {
    sendApiError(reply, request.id, 403, "platform_mfa_required", "Platform administrators must enroll in MFA");
    return null;
  }
  return { id: admin.id, userId: admin.userId, role: admin.role };
}
