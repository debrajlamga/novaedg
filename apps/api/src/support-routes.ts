import { createHash, randomBytes, randomUUID } from "node:crypto";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import {
  Prisma,
  SupportAgentRole,
} from "./generated/prisma/client.js";
import { requireAuthentication } from "./auth.js";
import { requireOrganizationMember } from "./authorization.js";
import { createRateLimit, recordAudit, sendApiError } from "./common.js";
import { normalizeEmailAddress } from "./email-address.js";
import { isTransactionalEmailReady, queueTransactionalEmail } from "./email-outbox.js";
import { enqueuePersistentJob } from "./job-queue.js";
import { addBusinessMilliseconds, businessMillisecondsBetween, parseSupportBusinessCalendar, supportBusinessCalendarSchema, type SupportBusinessCalendar } from "./support-sla.js";
import { createOpaqueToken, digestToken, hashPassword } from "./security.js";

const organizationParams = z.object({ organizationId: z.uuid() });
const customerTicketParams = organizationParams.extend({ ticketId: z.uuid() });
const internalTicketParams = z.object({ ticketId: z.uuid() });
const categories = ["TECHNICAL", "DNS", "CDN", "SECURITY", "BILLING", "ACCOUNT", "OTHER"] as const;
const priorities = ["LOW", "NORMAL", "HIGH", "URGENT"] as const;
const statuses = [
  "OPEN",
  "IN_PROGRESS",
  "WAITING_FOR_CUSTOMER",
  "WAITING_FOR_SUPPORT",
  "RESOLVED",
  "CLOSED",
] as const;
const attachmentSchema = z.object({
  filename: z.string().trim().min(1).max(255),
  mediaType: z.enum(["application/pdf", "image/png", "image/jpeg", "text/plain"]),
  contentBase64: z.string().min(4).max(700_000),
}).strict();
const messageSchema = z.object({
  body: z.string().trim().min(1).max(20_000),
  idempotencyKey: z.string().trim().min(8).max(128).regex(/^[A-Za-z0-9._:-]+$/),
  attachments: z.array(attachmentSchema).max(3).default([]),
}).strict();
const createTicketSchema = messageSchema.extend({
  category: z.enum(categories),
  priority: z.enum(priorities).default("NORMAL"),
  subject: z.string().trim().min(3).max(180),
});
const listQuery = z.object({
  status: z.enum(statuses).optional(),
  priority: z.enum(priorities).optional(),
  category: z.enum(categories).optional(),
  search: z.string().trim().max(100).optional(),
  limit: z.coerce.number().int().min(1).max(100).default(25),
  cursor: z.uuid().optional(),
});
const internalListQuery = listQuery.extend({
  assignedToId: z.uuid().optional(),
  teamId: z.uuid().optional(),
  sla: z.enum(["ON_TRACK", "WARNING", "BREACHED"]).optional(),
});
const statusSchema = z.object({ status: z.enum(statuses) }).strict();
const prioritySchema = z.object({ priority: z.enum(priorities) }).strict();
const assignmentSchema = z.object({
  assignedToId: z.uuid().nullable(),
  teamId: z.uuid().nullable(),
}).strict();
const escalationSchema = z.object({ reason: z.string().trim().min(3).max(500) }).strict();
const teamSchema = z.object({ name: z.string().trim().min(2).max(80) }).strict();
const businessCalendarSchema = supportBusinessCalendarSchema.superRefine((calendar, context) => {
  try {
    parseSupportBusinessCalendar(calendar);
  } catch {
    context.addIssue({ code: "custom", message: "Invalid support business calendar" });
  }
});
const policySchema = z.object({
  priority: z.enum(priorities),
  firstResponseMinutes: z.number().int().min(1).max(43_200),
  resolutionMinutes: z.number().int().min(1).max(129_600),
  businessHours: businessCalendarSchema.default({ mode: "24x7" }),
}).strict();
const staffInvitationSchema = z.object({
  email: z.email().max(320).transform((email) => email.trim().toLowerCase()),
  role: z.enum(["AGENT", "SENIOR", "ADMIN"]),
}).strict();
const staffActivationSchema = z.object({
  token: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  password: z.string().min(12).max(128),
}).strict();
const staffUpdateSchema = z.object({
  role: z.enum(["AGENT", "SENIOR", "ADMIN"]).optional(),
  active: z.boolean().optional(),
}).strict().refine((value) => value.role !== undefined || value.active !== undefined);

const defaultSlaMinutes: Record<(typeof priorities)[number], [number, number]> = {
  LOW: [480, 10_080],
  NORMAL: [240, 4_320],
  HIGH: [60, 1_440],
  URGENT: [15, 240],
};

export function calculateSupportSlaDeadlines(
  createdAt: Date,
  priority: (typeof priorities)[number],
  policy?: {
    readonly firstResponseMinutes: number;
    readonly resolutionMinutes: number;
    readonly businessHours?: SupportBusinessCalendar;
  },
) {
  const [firstResponseMinutes, resolutionMinutes] = policy
    ? [policy.firstResponseMinutes, policy.resolutionMinutes]
    : defaultSlaMinutes[priority];
  const calendar = policy?.businessHours ?? { mode: "24x7" as const };
  return {
    firstResponseDueAt: addBusinessMilliseconds(createdAt, firstResponseMinutes * 60_000, calendar),
    resolutionDueAt: addBusinessMilliseconds(createdAt, resolutionMinutes * 60_000, calendar),
  };
}

function publicMessageSelect() {
  return {
    id: true,
    senderId: true,
    body: true,
    isInternal: true,
    createdAt: true,
    attachments: {
    select: { id: true, filename: true, mediaType: true, sizeBytes: true, scanStatus: true, scannedAt: true },
    },
  } satisfies Prisma.SupportMessageSelect;
}

export function sanitizeSupportFilename(filename: string): string {
  const basename = filename.split(/[\\/]/).at(-1)?.replace(/[^A-Za-z0-9._ -]/g, "_").trim();
  return (basename || "attachment").slice(0, 180);
}

export function validateSupportAttachment(mediaType: string, data: Buffer): boolean {
  if (data.length < 4 || data.length > 512_000) return false;
  if (mediaType === "application/pdf") return data.subarray(0, 5).toString("ascii") === "%PDF-";
  if (mediaType === "image/png") {
    return data.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
  }
  if (mediaType === "image/jpeg") {
    return data[0] === 0xff && data[1] === 0xd8 && data[2] === 0xff;
  }
  if (mediaType === "text/plain") {
    return !data.includes(0) && Buffer.from(data.toString("utf8"), "utf8").equals(data);
  }
  return false;
}

function attachmentValues(
  server: FastifyInstance,
  attachment: z.infer<typeof attachmentSchema>,
): {
  filename: string;
  mediaType: string;
  sizeBytes: number;
  encryptedContent: Uint8Array<ArrayBuffer>;
  contentIv: Uint8Array<ArrayBuffer>;
  contentTag: Uint8Array<ArrayBuffer>;
  encryptionKeyVersion: number;
} {
  const data = Buffer.from(attachment.contentBase64, "base64");
  if (
    data.toString("base64").replace(/=+$/, "") !== attachment.contentBase64.replace(/=+$/, "") ||
    !validateSupportAttachment(attachment.mediaType, data)
  ) {
    throw new Error("support_attachment_invalid");
  }
  const provider = server.appConfig.emailEncryptionKeyProvider;
  if (!provider) throw new Error("support_attachment_encryption_unavailable");
  const encrypted = provider.encrypt(data);
  const sizeBytes = data.length;
  data.fill(0);
  return {
    filename: sanitizeSupportFilename(attachment.filename),
    mediaType: attachment.mediaType,
    sizeBytes,
    encryptedContent: Uint8Array.from(encrypted.ciphertext),
    contentIv: Uint8Array.from(encrypted.iv),
    contentTag: Uint8Array.from(encrypted.tag),
    encryptionKeyVersion: encrypted.keyVersion,
  };
}

export async function requireSupportAgent(
  server: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  minimumRole: readonly SupportAgentRole[] = [
    SupportAgentRole.AGENT,
    SupportAgentRole.SENIOR,
    SupportAgentRole.ADMIN,
  ],
) {
  if (request.auth?.kind !== "session") {
    sendApiError(reply, request.id, 401, "session_required", "A user session is required");
    return null;
  }
  const agent = await server.prisma.supportAgent.findUnique({
    where: { userId: request.auth.userId },
    select: { id: true, userId: true, role: true, active: true },
  });
  let authorizedAgent: { id: string; userId: string; role: SupportAgentRole } | null =
    agent?.active ? agent : null;
  if (!authorizedAgent && !agent) {
    const bootstrapUser = await server.prisma.user.findFirst({
      where: {
        id: request.auth.userId,
        emailVerifiedAt: { not: null },
        email: { in: [...server.appConfig.supportBootstrapAdminEmails] },
      },
      select: { id: true },
    });
    if (bootstrapUser) {
      authorizedAgent = { id: bootstrapUser.id, userId: bootstrapUser.id, role: SupportAgentRole.ADMIN };
    }
  }
  if (!authorizedAgent) {
    sendApiError(reply, request.id, 403, "support_staff_required", "Internal support staff access is required");
    return null;
  }
  const roleRank = { AGENT: 1, SENIOR: 2, ADMIN: 3 } as const;
  const minimumRank = Math.min(...minimumRole.map((role) => roleRank[role]));
  if (roleRank[authorizedAgent.role] < minimumRank) {
    sendApiError(reply, request.id, 403, "support_role_required", "Insufficient support staff role");
    return null;
  }
  return authorizedAgent;
}

async function queueTicketEmail(
  server: FastifyInstance,
  ticket: { id: string; ticketNumber: string; organizationId: string; createdById: string },
  recipient: string,
  action: string,
  actorId: string | null,
): Promise<boolean> {
  if (!await isTransactionalEmailReady(server)) return false;
  const recipientKey = createHash("sha256")
    .update(recipient.toLowerCase())
    .digest("hex")
    .slice(0, 16);
  await server.prisma.$transaction(async (transaction) => {
    await queueTransactionalEmail(server, transaction, {
      recipient,
      templateId: "support_ticket_update",
      values: { details: `${ticket.ticketNumber}: ${action}` },
      idempotencyKey: `support:${ticket.id}:${action.toLowerCase().replaceAll(" ", "-")}:${recipientKey}`,
      createdById: actorId,
    });
  });
  return true;
}

async function scheduleSlaJobs(
  server: FastifyInstance,
  ticket: {
    id: string;
    organizationId: string;
    createdById: string;
    createdAt: Date;
    firstResponseDueAt: Date;
    resolutionDueAt: Date;
    firstResponseTargetMinutes: number;
    resolutionTargetMinutes: number;
    slaCalendar: Prisma.JsonValue;
  },
  scheduleFrom: Date = ticket.createdAt,
): Promise<void> {
  const calendar = parseSupportBusinessCalendar(ticket.slaCalendar);
  for (const [slaType, dueAt] of [
    ["FIRST_RESPONSE", ticket.firstResponseDueAt],
    ["RESOLUTION", ticket.resolutionDueAt],
  ] as const) {
    const availableMs = Math.max(0, businessMillisecondsBetween(scheduleFrom, dueAt, calendar));
    const warningAt = addBusinessMilliseconds(scheduleFrom, availableMs * 0.8, calendar);
    for (const warning of [true, false]) {
      await enqueuePersistentJob(server.prisma, {
        organizationId: ticket.organizationId,
        createdById: ticket.createdById,
        jobType: "SUPPORT_SLA_CHECK",
        payload: { ticketId: ticket.id, slaType, warning, dueAt: dueAt.toISOString() },
        idempotencyKey: `support-sla:${ticket.id}:${slaType}:${dueAt.toISOString()}:${warning ? "warning" : "breach"}`,
        priority: warning ? 1 : 2,
        availableAt: warning ? warningAt : dueAt,
      });
    }
  }
}

async function scheduleAttachmentScans(
  server: FastifyInstance,
  organizationId: string,
  createdById: string,
  attachmentIds: readonly string[],
): Promise<void> {
  for (const attachmentId of attachmentIds) {
    const attachment = await server.prisma.supportAttachment.findFirst({
      where: { id: attachmentId, message: { ticket: { organizationId } } },
      select: { id: true, createdAt: true, scanStatus: true },
    });
    if (!attachment || attachment.scanStatus === "CLEAN" || attachment.scanStatus === "INFECTED") continue;
    await enqueuePersistentJob(server.prisma, {
      organizationId,
      createdById,
      jobType: "SUPPORT_ATTACHMENT_SCAN",
      payload: { attachmentId },
      idempotencyKey: `support-attachment-scan:${attachment.id}:${attachment.createdAt.toISOString()}`,
      priority: 2,
    });
  }
}

function getResumedSlaDeadlines(
  ticket: {
    firstResponseAt: Date | null;
    firstResponseDueAt: Date | null;
    resolvedAt: Date | null;
    resolutionDueAt: Date | null;
    slaPausedAt: Date | null;
    slaCalendar: Prisma.JsonValue;
  },
  resumedAt: Date,
): { firstResponseDueAt: Date | null; resolutionDueAt: Date | null } {
  if (!ticket.slaPausedAt) {
    return {
      firstResponseDueAt: ticket.firstResponseDueAt,
      resolutionDueAt: ticket.resolutionDueAt,
    };
  }
  const calendar = parseSupportBusinessCalendar(ticket.slaCalendar);
  const shifted = (dueAt: Date | null, completedAt: Date | null): Date | null => {
    if (!dueAt || completedAt) return dueAt;
    const remaining = businessMillisecondsBetween(ticket.slaPausedAt!, dueAt, calendar);
    return addBusinessMilliseconds(resumedAt, remaining, calendar);
  };
  return {
    firstResponseDueAt: shifted(ticket.firstResponseDueAt, ticket.firstResponseAt),
    resolutionDueAt: shifted(ticket.resolutionDueAt, ticket.resolvedAt),
  };
}

async function recordSlaDeadlineHistory(
  transaction: Prisma.TransactionClient,
  ticket: {
    id: string;
    priority: (typeof priorities)[number];
    firstResponseTargetMinutes: number;
    resolutionTargetMinutes: number;
    slaCalendar: Prisma.JsonValue;
    firstResponseDueAt: Date | null;
    resolutionDueAt: Date | null;
  },
  reason: "PRIORITY_CHANGED" | "SLA_RESUMED" | "TICKET_REOPENED",
): Promise<void> {
  const policySnapshot = {
    priority: ticket.priority,
    firstResponseMinutes: ticket.firstResponseTargetMinutes,
    resolutionMinutes: ticket.resolutionTargetMinutes,
    businessHours: ticket.slaCalendar,
  };
  const data = [
    ...(ticket.firstResponseDueAt ? [{
      ticketId: ticket.id,
      slaType: "FIRST_RESPONSE" as const,
      dueAt: ticket.firstResponseDueAt,
      reason,
      policySnapshot,
    }] : []),
    ...(ticket.resolutionDueAt ? [{
      ticketId: ticket.id,
      slaType: "RESOLUTION" as const,
      dueAt: ticket.resolutionDueAt,
      reason,
      policySnapshot,
    }] : []),
  ];
  if (data.length) await transaction.supportSlaDeadlineHistory.createMany({ data });
}

async function addAttachments(
  server: FastifyInstance,
  transaction: Prisma.TransactionClient,
  messageId: string,
  attachments: readonly z.infer<typeof attachmentSchema>[],
): Promise<string[]> {
  const ids: string[] = [];
  for (const attachment of attachments) {
    const encrypted = attachmentValues(server, attachment);
    const created = await transaction.supportAttachment.create({
      data: { messageId, ...encrypted },
      select: { id: true },
    });
    ids.push(created.id);
  }
  return ids;
}

export async function registerSupportRoutes(server: FastifyInstance): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();
  const createTicketRateLimit = createRateLimit(5, 60_000);
  const replyRateLimit = createRateLimit(20, 60_000);
  const staffInvitationRateLimit = createRateLimit(5, 60 * 60_000);

  app.post(
    "/support/staff/invitations/accept",
    {
      preHandler: staffInvitationRateLimit,
      schema: { tags: ["Internal support"], body: staffActivationSchema },
    },
    async (request, reply) => {
      const now = new Date();
      const tokenHash = digestToken(request.body.token);
      const invitation = await server.prisma.supportStaffInvitation.findFirst({
        where: {
          tokenHash,
          acceptedAt: null,
          revokedAt: null,
          expiresAt: { gt: now },
        },
        select: { id: true, email: true, role: true, expiresAt: true },
      });
      if (!invitation) {
        return sendApiError(reply, request.id, 400, "support_invitation_invalid", "Invitation is invalid, expired, or already used");
      }
      const passwordHash = await hashPassword(request.body.password);
      const result = await server.prisma.$transaction(async (transaction) => {
        const consumed = await transaction.supportStaffInvitation.updateMany({
          where: {
            id: invitation.id,
            tokenHash,
            acceptedAt: null,
            revokedAt: null,
            expiresAt: { gt: now },
          },
          data: { acceptedAt: now },
        });
        if (consumed.count !== 1) return null;

        const existingUser = await transaction.user.findFirst({
          where: { email: { equals: invitation.email, mode: "insensitive" } },
          select: { id: true },
        });
        const user = existingUser
          ? await transaction.user.update({
              where: { id: existingUser.id },
              data: { email: invitation.email, passwordHash, emailVerifiedAt: now },
              select: { id: true },
            })
          : await transaction.user.create({
              data: { email: invitation.email, passwordHash, emailVerifiedAt: now },
              select: { id: true },
            });
        await transaction.refreshToken.updateMany({
          where: { userId: user.id, revokedAt: null },
          data: { revokedAt: now },
        });
        const agent = await transaction.supportAgent.upsert({
          where: { userId: user.id },
          create: { userId: user.id, role: invitation.role, active: true },
          update: { role: invitation.role, active: true },
          select: { userId: true, role: true },
        });
        await recordAudit(transaction, {
          actorId: user.id,
          action: "support.staff.invitation.accepted",
          resourceType: "support_staff",
          resourceId: user.id,
          requestId: request.id,
          metadata: { email: invitation.email, role: invitation.role },
        });
        return agent;
      }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable });
      if (!result) {
        return sendApiError(reply, request.id, 400, "support_invitation_invalid", "Invitation is invalid, expired, or already used");
      }
      return reply.code(201).send({ activated: true, role: result.role });
    },
  );

  app.get(
    "/support/internal/staff",
    { preHandler: requireAuthentication, schema: { tags: ["Internal support"] } },
    async (request, reply) => {
      const admin = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!admin) return;
      const now = new Date();
      const [staff, invitations] = await Promise.all([
        server.prisma.supportAgent.findMany({
          orderBy: [{ active: "desc" }, { role: "desc" }, { createdAt: "asc" }],
          select: {
            userId: true,
            role: true,
            active: true,
            createdAt: true,
            user: { select: { email: true, emailVerifiedAt: true } },
          },
        }),
        server.prisma.supportStaffInvitation.findMany({
          where: { acceptedAt: null },
          orderBy: { createdAt: "desc" },
          take: 100,
          select: { id: true, email: true, role: true, expiresAt: true, revokedAt: true, createdAt: true },
        }),
      ]);
      return reply.send({
        staff,
        invitations: invitations.map((invitation) => ({
          ...invitation,
          expired: invitation.expiresAt <= now,
        })),
      });
    },
  );

  app.post(
    "/support/internal/staff/invitations",
    {
      preHandler: [requireAuthentication, staffInvitationRateLimit],
      schema: { tags: ["Internal support"], body: staffInvitationSchema },
    },
    async (request, reply) => {
      const admin = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!admin) return;
      let email: string;
      try {
        email = normalizeEmailAddress(request.body.email).toLowerCase();
      } catch {
        return sendApiError(reply, request.id, 400, "support_invitation_email_invalid", "Invitation email address is invalid");
      }
      if (!server.appConfig.webUrl || !await isTransactionalEmailReady(server)) {
        return sendApiError(reply, request.id, 503, "email_delivery_not_configured", "The native email system is not ready to deliver invitations");
      }
      const existingUser = await server.prisma.user.findFirst({
        where: { email: { equals: email, mode: "insensitive" } },
        select: { supportAgent: { select: { active: true } } },
      });
      if (existingUser?.supportAgent?.active) {
        return sendApiError(reply, request.id, 409, "support_staff_already_active", "This account is already active support staff");
      }
      const token = createOpaqueToken();
      const invitation = await server.prisma.$transaction(async (transaction) => {
        await transaction.supportStaffInvitation.updateMany({
          where: { email, acceptedAt: null, revokedAt: null },
          data: { revokedAt: new Date() },
        });
        const created = await transaction.supportStaffInvitation.create({
          data: {
            email,
            role: request.body.role,
            tokenHash: digestToken(token),
            createdById: admin.userId,
            expiresAt: new Date(Date.now() + 48 * 60 * 60_000),
          },
          select: { id: true, email: true, role: true, expiresAt: true },
        });
        const actionUrl = new URL("/support/activate", server.appConfig.webUrl!);
        actionUrl.searchParams.set("token", token);
        await queueTransactionalEmail(server, transaction, {
          recipient: email,
          templateId: "support_staff_invitation",
          values: { actionUrl: actionUrl.toString(), details: `Assigned role: ${request.body.role}` },
          idempotencyKey: `support-staff-invitation:${created.id}`,
          createdById: admin.userId,
        });
        await recordAudit(transaction, {
          actorId: admin.userId,
          action: "support.staff.invitation.created",
          resourceType: "support_staff_invitation",
          resourceId: created.id,
          requestId: request.id,
          metadata: { email, role: request.body.role, expiresAt: created.expiresAt.toISOString() },
        });
        return created;
      }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable });
      return reply.code(201).send({ invitation });
    },
  );

  app.post(
    "/support/internal/staff/invitations/:invitationId/resend",
    {
      preHandler: [requireAuthentication, staffInvitationRateLimit],
      schema: { tags: ["Internal support"], params: z.object({ invitationId: z.uuid() }) },
    },
    async (request, reply) => {
      const admin = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!admin) return;
      const previous = await server.prisma.supportStaffInvitation.findUnique({
        where: { id: request.params.invitationId },
        select: { email: true, role: true, acceptedAt: true },
      });
      if (!previous || previous.acceptedAt) {
        return sendApiError(reply, request.id, 404, "support_invitation_not_found", "Pending invitation not found");
      }
      if (!server.appConfig.webUrl || !await isTransactionalEmailReady(server)) {
        return sendApiError(reply, request.id, 503, "email_delivery_not_configured", "The native email system is not ready to deliver invitations");
      }
      const token = createOpaqueToken();
      const invitation = await server.prisma.$transaction(async (transaction) => {
        await transaction.supportStaffInvitation.updateMany({
          where: { id: request.params.invitationId, acceptedAt: null, revokedAt: null },
          data: { revokedAt: new Date() },
        });
        const created = await transaction.supportStaffInvitation.create({
          data: {
            email: previous.email,
            role: previous.role,
            tokenHash: digestToken(token),
            createdById: admin.userId,
            expiresAt: new Date(Date.now() + 48 * 60 * 60_000),
          },
          select: { id: true, email: true, role: true, expiresAt: true },
        });
        const actionUrl = new URL("/support/activate", server.appConfig.webUrl!);
        actionUrl.searchParams.set("token", token);
        await queueTransactionalEmail(server, transaction, {
          recipient: previous.email,
          templateId: "support_staff_invitation",
          values: { actionUrl: actionUrl.toString(), details: `Assigned role: ${previous.role}` },
          idempotencyKey: `support-staff-invitation:${created.id}`,
          createdById: admin.userId,
        });
        await recordAudit(transaction, {
          actorId: admin.userId,
          action: "support.staff.invitation.resent",
          resourceType: "support_staff_invitation",
          resourceId: created.id,
          requestId: request.id,
          metadata: { email: previous.email, role: previous.role, replacedInvitationId: request.params.invitationId },
        });
        return created;
      }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable });
      return reply.code(201).send({ invitation });
    },
  );

  app.delete(
    "/support/internal/staff/invitations/:invitationId",
    {
      preHandler: requireAuthentication,
      schema: { tags: ["Internal support"], params: z.object({ invitationId: z.uuid() }) },
    },
    async (request, reply) => {
      const admin = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!admin) return;
      const now = new Date();
      const invitation = await server.prisma.supportStaffInvitation.findFirst({
        where: { id: request.params.invitationId, acceptedAt: null, revokedAt: null },
        select: { id: true, email: true, role: true },
      });
      if (!invitation) return sendApiError(reply, request.id, 404, "support_invitation_not_found", "Pending invitation not found");
      await server.prisma.$transaction(async (transaction) => {
        const revoked = await transaction.supportStaffInvitation.updateMany({
          where: { id: invitation.id, acceptedAt: null, revokedAt: null },
          data: { revokedAt: now },
        });
        if (revoked.count !== 1) throw new Error("support_invitation_changed");
        await recordAudit(transaction, {
          actorId: admin.userId,
          action: "support.staff.invitation.revoked",
          resourceType: "support_staff_invitation",
          resourceId: invitation.id,
          requestId: request.id,
          metadata: { email: invitation.email, role: invitation.role },
        });
      });
      return reply.code(204).send();
    },
  );

  app.patch(
    "/support/internal/staff/:userId",
    {
      preHandler: requireAuthentication,
      schema: { tags: ["Internal support"], params: z.object({ userId: z.uuid() }), body: staffUpdateSchema },
    },
    async (request, reply) => {
      const admin = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!admin) return;
      if (admin.userId === request.params.userId && request.body.active === false) {
        return sendApiError(reply, request.id, 409, "cannot_deactivate_self", "An administrator cannot deactivate their own account");
      }
      const updated = await server.prisma.$transaction(async (transaction) => {
        const target = await transaction.supportAgent.findUnique({
          where: { userId: request.params.userId },
          select: { userId: true, role: true, active: true },
        });
        if (!target) return null;
        const nextRole = request.body.role ?? target.role;
        const nextActive = request.body.active ?? target.active;
        if (target.active && target.role === SupportAgentRole.ADMIN &&
          (!nextActive || nextRole !== SupportAgentRole.ADMIN)) {
          const otherAdmins = await transaction.supportAgent.count({
            where: { active: true, role: SupportAgentRole.ADMIN, userId: { not: target.userId } },
          });
          if (otherAdmins === 0) return { conflict: true as const };
        }
        const agent = await transaction.supportAgent.update({
          where: { userId: target.userId },
          data: { role: nextRole, active: nextActive },
          select: { userId: true, role: true, active: true },
        });
        await recordAudit(transaction, {
          actorId: admin.userId,
          action: "support.staff.updated",
          resourceType: "support_staff",
          resourceId: target.userId,
          requestId: request.id,
          metadata: { fromRole: target.role, toRole: nextRole, fromActive: target.active, toActive: nextActive },
        });
        return { agent, conflict: false as const };
      }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable });
      if (!updated) return sendApiError(reply, request.id, 404, "support_staff_not_found", "Support staff member not found");
      if (updated.conflict) return sendApiError(reply, request.id, 409, "last_support_admin", "At least one active administrator must remain");
      return reply.send({ staff: updated.agent });
    },
  );

  app.get(
    "/support/internal/agents",
    {
      preHandler: requireAuthentication,
      schema: { tags: ["Internal support"] },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply);
      if (!agent) return;
      const agents = await server.prisma.supportAgent.findMany({
        where: { active: true },
        orderBy: [{ role: "desc" }, { user: { email: "asc" } }],
        select: { userId: true, role: true, user: { select: { email: true } } },
      });
      return reply.send({ agents });
    },
  );

  app.get(
    "/support/internal/teams",
    {
      preHandler: requireAuthentication,
      schema: { tags: ["Internal support"] },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply);
      if (!agent) return;
      const teams = await server.prisma.supportTeam.findMany({
        orderBy: [{ organizationId: "asc" }, { name: "asc" }],
        take: 500,
        select: { id: true, name: true, organizationId: true },
      });
      return reply.send({ teams });
    },
  );

  app.get(
    "/support/internal/organizations/:organizationId/teams",
    {
      preHandler: requireAuthentication,
      schema: { tags: ["Internal support"], params: organizationParams },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply);
      if (!agent) return;
      const teams = await server.prisma.supportTeam.findMany({
        where: { organizationId: request.params.organizationId },
        orderBy: { name: "asc" },
        select: { id: true, name: true, agents: { select: { userId: true } } },
      });
      return reply.send({ teams });
    },
  );

  app.post(
    "/support/internal/organizations/:organizationId/teams",
    {
      preHandler: requireAuthentication,
      schema: { tags: ["Internal support"], params: organizationParams, body: teamSchema },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const team = await server.prisma.$transaction(async (transaction) => {
        const created = await transaction.supportTeam.create({
          data: { organizationId: request.params.organizationId, name: request.body.name },
          select: { id: true, name: true, organizationId: true },
        });
        await recordAudit(transaction, {
          actorId: agent.userId,
          organizationId: request.params.organizationId,
          action: "support.team.created",
          resourceType: "support_team",
          resourceId: created.id,
          requestId: request.id,
        });
        return created;
      });
      return reply.code(201).send({ team });
    },
  );

  app.post(
    "/organizations/:organizationId/support/tickets",
    {
      preHandler: [requireAuthentication, createTicketRateLimit],
      bodyLimit: 2_200_000,
      schema: { tags: ["Support"], params: organizationParams, body: createTicketSchema },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      const member = await requireOrganizationMember(request, reply, organizationId);
      if (!member || request.auth?.kind !== "session") return;
      if (request.body.attachments.length && !server.appConfig.emailEncryptionKeyProvider) {
        return sendApiError(reply, request.id, 503, "attachment_encryption_unavailable", "Secure attachment storage is not configured");
      }
      const existing = await server.prisma.supportTicket.findUnique({
        where: {
          organizationId_idempotencyKey: {
            organizationId,
            idempotencyKey: request.body.idempotencyKey,
          },
        },
        select: {
          id: true,
          ticketNumber: true,
          subject: true,
          category: true,
          priority: true,
          organizationId: true,
          createdById: true,
          createdAt: true,
          firstResponseDueAt: true,
          resolutionDueAt: true,
          firstResponseTargetMinutes: true,
          resolutionTargetMinutes: true,
          slaCalendar: true,
          messages: {
            where: { senderId: request.auth.userId },
            take: 1,
            select: { body: true, attachments: { select: { id: true } } },
          },
        },
      });
      if (existing) {
        const sameRequest =
          existing.subject === request.body.subject &&
          existing.category === request.body.category &&
          existing.priority === request.body.priority &&
          existing.messages[0]?.body === request.body.body;
        if (!sameRequest) {
          return sendApiError(reply, request.id, 409, "idempotency_conflict", "This idempotency key was already used for a different ticket");
        }
        try {
          if (existing.firstResponseDueAt && existing.resolutionDueAt) {
            await scheduleSlaJobs(server, {
              id: existing.id,
              organizationId: existing.organizationId,
              createdById: existing.createdById,
              createdAt: existing.createdAt,
              firstResponseDueAt: existing.firstResponseDueAt,
              resolutionDueAt: existing.resolutionDueAt,
              firstResponseTargetMinutes: existing.firstResponseTargetMinutes,
              resolutionTargetMinutes: existing.resolutionTargetMinutes,
              slaCalendar: existing.slaCalendar,
            });
          }
          await scheduleAttachmentScans(
            server,
            existing.organizationId,
            existing.createdById,
            existing.messages.flatMap((message) => message.attachments.map(({ id }) => id)),
          );
        } catch (error) {
          server.log.error({
            requestId: request.id,
            ticketId: existing.id,
            errorType: error instanceof Error ? error.name : "UnknownError",
          }, "Support ticket SLA jobs could not be rescheduled");
          return sendApiError(reply, request.id, 503, "support_ticket_background_work_schedule_failed", "Ticket exists, but required SLA or attachment background work could not be scheduled; retry with the same idempotency key");
        }
        return reply.code(200).send({
          ticket: { id: existing.id, ticketNumber: existing.ticketNumber },
          duplicate: true,
        });
      }

      const now = new Date();
      const ticketId = randomUUID();
      const number = `NE-${now.toISOString().slice(2, 10).replaceAll("-", "")}-${randomBytes(4).toString("hex").toUpperCase()}`;
      const [responseMinutes, resolutionMinutes] = defaultSlaMinutes[request.body.priority];
      const ticket = await server.prisma.$transaction(async (transaction) => {
        const policy = await transaction.supportSlaPolicy.upsert({
          where: { organizationId_priority: { organizationId, priority: request.body.priority } },
          create: {
            organizationId,
            priority: request.body.priority,
            firstResponseMinutes: responseMinutes,
            resolutionMinutes,
            businessHours: { mode: "24x7" },
          },
          update: {},
        });
        const calendar = parseSupportBusinessCalendar(policy.businessHours);
        const deadlines = calculateSupportSlaDeadlines(now, request.body.priority, {
          ...policy,
          businessHours: calendar,
        });
        const ticketRecord = await transaction.supportTicket.create({
          data: {
            id: ticketId,
            organizationId,
            createdById: request.auth!.userId,
            ticketNumber: number,
            idempotencyKey: request.body.idempotencyKey,
            category: request.body.category,
            priority: request.body.priority,
            subject: request.body.subject,
            slaCalendar: calendar,
            firstResponseTargetMinutes: policy.firstResponseMinutes,
            resolutionTargetMinutes: policy.resolutionMinutes,
            ...deadlines,
            lastMessageAt: now,
            messages: {
              create: {
                senderId: request.auth!.userId,
                body: request.body.body,
                idempotencyKey: request.body.idempotencyKey,
              },
            },
          },
          select: {
            id: true,
            organizationId: true,
            createdById: true,
            ticketNumber: true,
            firstResponseDueAt: true,
            resolutionDueAt: true,
            firstResponseTargetMinutes: true,
            resolutionTargetMinutes: true,
            slaCalendar: true,
            createdAt: true,
          },
        });
        const firstMessage = await transaction.supportMessage.findFirstOrThrow({
          where: { ticketId, isInternal: false, senderId: request.auth!.userId },
          select: { id: true },
        });
        await addAttachments(server, transaction, firstMessage.id, request.body.attachments);
        await transaction.supportSlaDeadlineHistory.createMany({
          data: [
            {
              ticketId,
              slaType: "FIRST_RESPONSE",
              dueAt: deadlines.firstResponseDueAt,
              reason: "TICKET_CREATED",
              policySnapshot: {
                priority: request.body.priority,
                firstResponseMinutes: policy.firstResponseMinutes,
                resolutionMinutes: policy.resolutionMinutes,
                businessHours: calendar,
              },
            },
            {
              ticketId,
              slaType: "RESOLUTION",
              dueAt: deadlines.resolutionDueAt,
              reason: "TICKET_CREATED",
              policySnapshot: {
                priority: request.body.priority,
                firstResponseMinutes: policy.firstResponseMinutes,
                resolutionMinutes: policy.resolutionMinutes,
                businessHours: calendar,
              },
            },
          ],
        });
        await transaction.supportAuditEvent.create({
          data: { ticketId, actorId: request.auth!.userId, action: "ticket.created" },
        });
        await recordAudit(transaction, {
          actorId: request.auth!.userId,
          organizationId,
          action: "support.ticket.created",
          resourceType: "support_ticket",
          resourceId: ticketId,
          requestId: request.id,
        });
        return ticketRecord;
      });
      try {
        await scheduleSlaJobs(server, {
          id: ticket.id,
          organizationId: ticket.organizationId,
          createdById: ticket.createdById,
          createdAt: ticket.createdAt,
          firstResponseDueAt: ticket.firstResponseDueAt!,
          resolutionDueAt: ticket.resolutionDueAt!,
          firstResponseTargetMinutes: ticket.firstResponseTargetMinutes,
          resolutionTargetMinutes: ticket.resolutionTargetMinutes,
          slaCalendar: ticket.slaCalendar,
        });
      } catch (error) {
        server.log.error({
          requestId: request.id,
          ticketId: ticket.id,
          errorType: error instanceof Error ? error.name : "UnknownError",
        }, "Support ticket SLA jobs could not be scheduled");
        return sendApiError(reply, request.id, 503, "support_sla_schedule_failed", "Ticket was saved, but SLA jobs were not scheduled; retry with the same idempotency key");
      }
      try {
        const attachmentIds = await server.prisma.supportAttachment.findMany({
          where: { message: { ticketId: ticket.id } },
          select: { id: true },
        });
        await scheduleAttachmentScans(
          server,
          ticket.organizationId,
          ticket.createdById,
          attachmentIds.map(({ id }) => id),
        );
      } catch (error) {
        server.log.error({
          requestId: request.id,
          ticketId: ticket.id,
          errorType: error instanceof Error ? error.name : "UnknownError",
        }, "Support attachment scan jobs could not be scheduled");
        return sendApiError(reply, request.id, 503, "support_attachment_scan_schedule_failed", "Ticket was saved, but attachment scanning could not be scheduled; retry with the same idempotency key");
      }
      let notificationQueued = false;
      try {
        notificationQueued = await queueTicketEmail(
          server,
          ticket,
          request.auth.userId ? (await server.prisma.user.findUniqueOrThrow({
            where: { id: request.auth.userId },
            select: { email: true },
          })).email : "",
          "created",
          request.auth.userId,
        );
      } catch (error) {
        server.log.error({
          requestId: request.id,
          ticketId: ticket.id,
          errorType: error instanceof Error ? error.name : "UnknownError",
        }, "Support ticket confirmation was not queued");
      }
      return reply.code(201).send({
        ticket: { id: ticket.id, ticketNumber: ticket.ticketNumber, status: "OPEN" },
        notificationQueued,
      });
    },
  );

  app.get(
    "/organizations/:organizationId/support/tickets",
    {
      preHandler: requireAuthentication,
      schema: { tags: ["Support"], params: organizationParams, querystring: listQuery },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(request, reply, request.params.organizationId);
      if (!member || request.auth?.kind !== "session") return;
      const { cursor, limit, search, ...filters } = request.query;
      const tickets = await server.prisma.supportTicket.findMany({
        where: {
          organizationId: request.params.organizationId,
          ...(filters.status ? { status: filters.status } : {}),
          ...(filters.priority ? { priority: filters.priority } : {}),
          ...(filters.category ? { category: filters.category } : {}),
          ...(search ? { OR: [{ ticketNumber: { contains: search, mode: "insensitive" } }, { subject: { contains: search, mode: "insensitive" } }] } : {}),
        },
        orderBy: [{ updatedAt: "desc" }, { id: "desc" }],
        take: limit + 1,
        ...(cursor ? { cursor: { id: cursor }, skip: 1 } : {}),
        select: {
          id: true, ticketNumber: true, category: true, priority: true, status: true,
          subject: true, createdAt: true, updatedAt: true, lastMessageAt: true,
        },
      });
      const hasMore = tickets.length > limit;
      const page = hasMore ? tickets.slice(0, limit) : tickets;
      return reply.send({ tickets: page, nextCursor: hasMore ? page.at(-1)?.id : null });
    },
  );

  app.get(
    "/organizations/:organizationId/support/tickets/:ticketId",
    {
      preHandler: requireAuthentication,
      schema: { tags: ["Support"], params: customerTicketParams },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(request, reply, request.params.organizationId);
      if (!member || request.auth?.kind !== "session") return;
      const ticket = await server.prisma.supportTicket.findFirst({
        where: {
          id: request.params.ticketId,
          organizationId: request.params.organizationId,
        },
        select: {
          id: true,
          organizationId: true,
          ticketNumber: true,
          category: true,
          priority: true,
          status: true,
          subject: true,
          firstResponseDueAt: true,
          resolutionDueAt: true,
          firstResponseAt: true,
          resolvedAt: true,
          createdAt: true,
          updatedAt: true,
          lastMessageAt: true,
          messages: { where: { isInternal: false }, orderBy: { createdAt: "asc" }, select: publicMessageSelect() },
        },
      });
      if (!ticket) return sendApiError(reply, request.id, 404, "not_found", "Support ticket not found");
      return reply.send({ ticket });
    },
  );

  app.post(
    "/organizations/:organizationId/support/tickets/:ticketId/replies",
    {
      preHandler: [requireAuthentication, replyRateLimit],
      bodyLimit: 2_200_000,
      schema: { tags: ["Support"], params: customerTicketParams, body: messageSchema },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(request, reply, request.params.organizationId);
      if (!member || request.auth?.kind !== "session") return;
      if (request.body.attachments.length && !server.appConfig.emailEncryptionKeyProvider) {
        return sendApiError(reply, request.id, 503, "attachment_encryption_unavailable", "Secure attachment storage is not configured");
      }
      const ticket = await server.prisma.supportTicket.findFirst({
        where: { id: request.params.ticketId, organizationId: request.params.organizationId },
      });
      if (!ticket) return sendApiError(reply, request.id, 404, "not_found", "Support ticket not found");
      const duplicate = await server.prisma.supportMessage.findUnique({
        where: {
          ticketId_senderId_idempotencyKey: {
            ticketId: ticket.id,
            senderId: request.auth.userId,
            idempotencyKey: request.body.idempotencyKey,
          },
        },
        select: { id: true, body: true },
      });
      if (duplicate) {
        if (duplicate.body !== request.body.body) {
          return sendApiError(reply, request.id, 409, "idempotency_conflict", "This idempotency key was already used for a different reply");
        }
        await scheduleAttachmentScans(
          server,
          ticket.organizationId,
          ticket.createdById,
          (await server.prisma.supportAttachment.findMany({
            where: { messageId: duplicate.id },
            select: { id: true },
          })).map(({ id }) => id),
        );
        return reply.send({ messageId: duplicate.id, duplicate: true });
      }
      if (ticket.status === "CLOSED" || (
        ticket.status === "RESOLVED" &&
        (!ticket.resolvedAt || Date.now() - ticket.resolvedAt.getTime() > 14 * 86_400_000)
      )) {
        return sendApiError(reply, request.id, 409, "ticket_not_reopenable", "This ticket can no longer be reopened");
      }
      const resumedAt = new Date();
      const reopened = ticket.status === "RESOLVED";
      const resumed = ticket.status === "WAITING_FOR_CUSTOMER";
      const reopenedDeadlines = reopened
        ? calculateSupportSlaDeadlines(resumedAt, ticket.priority, {
            firstResponseMinutes: ticket.firstResponseTargetMinutes,
            resolutionMinutes: ticket.resolutionTargetMinutes,
            businessHours: parseSupportBusinessCalendar(ticket.slaCalendar),
          })
        : null;
      const resumedDeadlines = resumed ? getResumedSlaDeadlines(ticket, resumedAt) : null;
      const result = await server.prisma.$transaction(async (transaction) => {
        const message = await transaction.supportMessage.create({
          data: {
            ticketId: ticket.id,
            senderId: request.auth!.userId,
            body: request.body.body,
            idempotencyKey: request.body.idempotencyKey,
          },
          select: { id: true },
        });
        await addAttachments(server, transaction, message.id, request.body.attachments);
        const updatedTicket = await transaction.supportTicket.update({
          where: { id: ticket.id },
          data: {
            lastMessageAt: resumedAt,
            ...(reopened ? {
              status: "OPEN",
              resolvedAt: null,
              closedAt: null,
              slaPausedAt: null,
              firstResponseDueAt: ticket.firstResponseAt ? ticket.firstResponseDueAt : reopenedDeadlines!.firstResponseDueAt,
              resolutionDueAt: reopenedDeadlines!.resolutionDueAt,
            } : {}),
            ...(resumed ? {
              status: "WAITING_FOR_SUPPORT",
              slaPausedAt: null,
              firstResponseDueAt: resumedDeadlines!.firstResponseDueAt,
              resolutionDueAt: resumedDeadlines!.resolutionDueAt,
            } : {}),
          },
        });
        if (reopened || resumed) {
          await recordSlaDeadlineHistory(
            transaction,
            updatedTicket,
            reopened ? "TICKET_REOPENED" : "SLA_RESUMED",
          );
          await transaction.supportSlaEvent.create({
            data: {
              ticketId: ticket.id,
              type: "RESUMED",
              dueAt: resumedAt,
              details: { reason: reopened ? "ticket_reopened" : "customer_replied" },
            },
          });
        }
        await transaction.supportAuditEvent.create({
          data: {
            ticketId: ticket.id,
            actorId: request.auth!.userId,
            action: reopened ? "ticket.reopened" : "customer.replied",
          },
        });
        return { message, ticket: updatedTicket };
      });
      if (reopened || resumed) {
        try {
          await scheduleSlaJobs(server, {
            id: result.ticket.id,
            organizationId: result.ticket.organizationId,
            createdById: result.ticket.createdById,
            createdAt: result.ticket.createdAt,
            firstResponseDueAt: result.ticket.firstResponseDueAt!,
            resolutionDueAt: result.ticket.resolutionDueAt!,
            firstResponseTargetMinutes: result.ticket.firstResponseTargetMinutes,
            resolutionTargetMinutes: result.ticket.resolutionTargetMinutes,
            slaCalendar: result.ticket.slaCalendar,
          }, resumedAt);
        } catch (error) {
          server.log.error({
            requestId: request.id,
            ticketId: ticket.id,
            errorType: error instanceof Error ? error.name : "UnknownError",
          }, "Reopened ticket SLA jobs could not be scheduled");
          return sendApiError(reply, request.id, 503, "support_sla_schedule_failed", "Reply was saved, but updated SLA jobs could not be scheduled; retry with the same idempotency key");
        }
      }
      try {
        await scheduleAttachmentScans(
          server,
          ticket.organizationId,
          ticket.createdById,
          (await server.prisma.supportAttachment.findMany({
            where: { messageId: result.message.id },
            select: { id: true },
          })).map(({ id }) => id),
        );
      } catch (error) {
        server.log.error({ requestId: request.id, ticketId: ticket.id, errorType: error instanceof Error ? error.name : "UnknownError" }, "Customer attachment scan jobs could not be scheduled");
        return sendApiError(reply, request.id, 503, "support_attachment_scan_schedule_failed", "Reply was saved, but attachment scanning could not be scheduled; retry with the same idempotency key");
      }
      let notificationQueued = false;
      const recipients = ticket.assignedToId
        ? await server.prisma.user.findMany({
            where: { id: ticket.assignedToId },
            select: { email: true },
          })
        : await server.prisma.user.findMany({
            where: { supportAgent: { active: true } },
            select: { email: true },
          });
      for (const recipient of recipients) {
        try {
          notificationQueued = await queueTicketEmail(
            server,
            ticket,
            recipient.email,
            `customer replied ${result.message.id}`,
            request.auth.userId,
          ) || notificationQueued;
        } catch (error) {
          server.log.error({ requestId: request.id, ticketId: ticket.id, errorType: error instanceof Error ? error.name : "UnknownError" }, "Support reply notification was not queued");
        }
      }
      return reply.code(201).send({ messageId: result.message.id, notificationQueued });
    },
  );

  app.get(
    "/support/internal/tickets",
    {
      preHandler: requireAuthentication,
      schema: { tags: ["Internal support"], querystring: internalListQuery },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply);
      if (!agent) return;
      const { cursor, limit, search, sla, ...filters } = request.query;
      const now = new Date();
      const filterConditions: Prisma.SupportTicketWhereInput[] = [];
      if (search) {
        filterConditions.push({
          OR: [
            { ticketNumber: { contains: search, mode: "insensitive" } },
            { subject: { contains: search, mode: "insensitive" } },
          ],
        });
      }
      if (sla === "ON_TRACK") {
        filterConditions.push({
          OR: [
            { firstResponseAt: { not: null }, resolutionDueAt: { gt: now }, resolvedAt: null },
            { firstResponseAt: null, firstResponseDueAt: { gt: now }, resolutionDueAt: { gt: now }, resolvedAt: null },
          ],
        });
        filterConditions.push({ status: { notIn: ["RESOLVED", "CLOSED"] } });
      } else if (sla === "WARNING") {
        const warningDeadline = new Date(now.getTime() + 60 * 60_000);
        filterConditions.push({
          OR: [
            { firstResponseAt: null, firstResponseDueAt: { lte: warningDeadline, gt: now } },
            { resolutionDueAt: { lte: warningDeadline, gt: now }, resolvedAt: null },
          ],
        });
      } else if (sla === "BREACHED") {
        filterConditions.push({
          OR: [
            { firstResponseDueAt: { lte: now }, firstResponseAt: null },
            { resolutionDueAt: { lte: now }, resolvedAt: null },
          ],
        });
      }
      if (sla === "WARNING" || sla === "BREACHED") {
        filterConditions.push({ status: { notIn: ["RESOLVED", "CLOSED"] } });
      }
      const tickets = await server.prisma.supportTicket.findMany({
        where: {
          ...(filters.status ? { status: filters.status } : {}),
          ...(filters.priority ? { priority: filters.priority } : {}),
          ...(filters.category ? { category: filters.category } : {}),
          ...(filters.assignedToId ? { assignedToId: filters.assignedToId } : {}),
          ...(filters.teamId ? { teamId: filters.teamId } : {}),
          ...(filterConditions.length ? { AND: filterConditions } : {}),
        },
        orderBy: [{ priority: "desc" }, { updatedAt: "asc" }, { id: "asc" }],
        take: limit + 1,
        ...(cursor ? { cursor: { id: cursor }, skip: 1 } : {}),
        select: {
          id: true, organizationId: true, ticketNumber: true, category: true, priority: true,
          status: true, subject: true, assignedToId: true, teamId: true, createdAt: true,
          firstResponseDueAt: true, resolutionDueAt: true, firstResponseAt: true,
        },
      });
      const hasMore = tickets.length > limit;
      const page = hasMore ? tickets.slice(0, limit) : tickets;
      return reply.send({ tickets: page, nextCursor: hasMore ? page.at(-1)?.id : null, agentRole: agent.role });
    },
  );

  app.get(
    "/support/internal/tickets/:ticketId",
    {
      preHandler: requireAuthentication,
      schema: { tags: ["Internal support"], params: internalTicketParams },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply);
      if (!agent) return;
      const ticket = await server.prisma.supportTicket.findUnique({
        where: { id: request.params.ticketId },
        include: {
          messages: { orderBy: { createdAt: "asc" }, select: publicMessageSelect() },
          assignments: { orderBy: { createdAt: "desc" } },
          slaEvents: { orderBy: { recordedAt: "desc" } },
          slaDeadlineHistory: { orderBy: { recordedAt: "desc" } },
          auditEvents: { orderBy: { createdAt: "desc" } },
        },
      });
      if (!ticket) return sendApiError(reply, request.id, 404, "not_found", "Support ticket not found");
      return reply.send({ ticket });
    },
  );

  app.patch(
    "/support/internal/tickets/:ticketId/assignment",
    {
      preHandler: requireAuthentication,
      schema: { tags: ["Internal support"], params: internalTicketParams, body: assignmentSchema },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply);
      if (!agent) return;
      const ticket = await server.prisma.supportTicket.findUnique({ where: { id: request.params.ticketId } });
      if (!ticket) return sendApiError(reply, request.id, 404, "not_found", "Support ticket not found");
      if (request.body.teamId) {
        const team = await server.prisma.supportTeam.findFirst({
          where: { id: request.body.teamId, organizationId: ticket.organizationId },
          select: { id: true },
        });
        if (!team) return sendApiError(reply, request.id, 400, "support_team_invalid", "Team does not belong to this ticket organization");
      }
      if (request.body.assignedToId) {
        const assignee = await server.prisma.supportAgent.findFirst({
          where: {
            userId: request.body.assignedToId,
            active: true,
            ...(request.body.teamId ? { teams: { some: { id: request.body.teamId } } } : {}),
          },
          select: { userId: true },
        });
        if (!assignee) return sendApiError(reply, request.id, 400, "support_agent_invalid", "Assignee is not active support staff");
      }
      await server.prisma.$transaction(async (transaction) => {
        await transaction.supportTicket.update({
          where: { id: ticket.id },
          data: { assignedToId: request.body.assignedToId, teamId: request.body.teamId },
        });
        await transaction.supportAssignment.create({
          data: {
            ticketId: ticket.id,
            assignedToId: request.body.assignedToId,
            assignedById: agent.userId,
            teamId: request.body.teamId,
          },
        });
        await transaction.supportAuditEvent.create({
          data: {
            ticketId: ticket.id,
            actorId: agent.userId,
            action: "ticket.assigned",
            details: { assignedToId: request.body.assignedToId, teamId: request.body.teamId },
          },
        });
        await recordAudit(transaction, {
          actorId: agent.userId,
          organizationId: ticket.organizationId,
          action: "support.ticket.assigned",
          resourceType: "support_ticket",
          resourceId: ticket.id,
          requestId: request.id,
        });
      });
      const customer = await server.prisma.user.findUniqueOrThrow({
        where: { id: ticket.createdById },
        select: { email: true },
      });
      let notificationQueued = false;
      try {
        notificationQueued = await queueTicketEmail(server, ticket, customer.email, "assigned", agent.userId);
      } catch (error) {
        server.log.error({ requestId: request.id, ticketId: ticket.id, errorType: error instanceof Error ? error.name : "UnknownError" }, "Assignment notification was not queued");
      }
      let assigneeNotificationQueued = false;
      if (request.body.assignedToId) {
        const assignee = await server.prisma.user.findUniqueOrThrow({
          where: { id: request.body.assignedToId },
          select: { email: true },
        });
        try {
          assigneeNotificationQueued = await queueTicketEmail(server, ticket, assignee.email, "assigned to you", agent.userId);
        } catch (error) {
          server.log.error({ requestId: request.id, ticketId: ticket.id, errorType: error instanceof Error ? error.name : "UnknownError" }, "Agent assignment notification was not queued");
        }
      }
      return reply.send({ assigned: true, notificationQueued, assigneeNotificationQueued });
    },
  );

  app.patch(
    "/support/internal/tickets/:ticketId/status",
    {
      preHandler: requireAuthentication,
      schema: { tags: ["Internal support"], params: internalTicketParams, body: statusSchema },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply);
      if (!agent) return;
      const ticket = await server.prisma.supportTicket.findUnique({ where: { id: request.params.ticketId } });
      if (!ticket) return sendApiError(reply, request.id, 404, "not_found", "Support ticket not found");
      const now = new Date();
      const enteringPause = ticket.status !== "WAITING_FOR_CUSTOMER" &&
        request.body.status === "WAITING_FOR_CUSTOMER";
      const leavingPause = ticket.status === "WAITING_FOR_CUSTOMER" &&
        !["WAITING_FOR_CUSTOMER", "RESOLVED", "CLOSED"].includes(request.body.status);
      const resumedDeadlines = leavingPause ? getResumedSlaDeadlines(ticket, now) : null;
      const updatedTicket = await server.prisma.$transaction(async (transaction) => {
        const updated = await transaction.supportTicket.update({
          where: { id: ticket.id },
          data: {
            status: request.body.status,
            ...(enteringPause ? { slaPausedAt: now } : {}),
            ...(leavingPause ? {
              slaPausedAt: null,
              firstResponseDueAt: resumedDeadlines!.firstResponseDueAt,
              resolutionDueAt: resumedDeadlines!.resolutionDueAt,
            } : {}),
            ...(request.body.status === "RESOLVED" ? { resolvedAt: now } : {}),
            ...(request.body.status === "CLOSED" ? { closedAt: now } : {}),
            ...(request.body.status === "OPEN" || request.body.status === "IN_PROGRESS" ? { resolvedAt: null, closedAt: null } : {}),
          },
        });
        if (enteringPause || leavingPause) {
          await transaction.supportSlaEvent.create({
            data: {
              ticketId: ticket.id,
              type: enteringPause ? "PAUSED" : "RESUMED",
              dueAt: now,
              details: enteringPause
                ? { previousStatus: ticket.status, status: request.body.status }
                : { previousStatus: ticket.status, status: request.body.status, pausedAt: ticket.slaPausedAt?.toISOString() },
            },
          });
        }
        if (leavingPause) await recordSlaDeadlineHistory(transaction, updated, "SLA_RESUMED");
        if (request.body.status === "RESOLVED" && ticket.resolutionDueAt) {
          const met = now.getTime() <= ticket.resolutionDueAt.getTime();
          await transaction.supportSlaEvent.upsert({
            where: {
              ticketId_type_dueAt: {
                ticketId: ticket.id,
                type: met ? "RESOLUTION" : "BREACH",
                dueAt: ticket.resolutionDueAt,
              },
            },
            create: {
              ticketId: ticket.id,
              type: met ? "RESOLUTION" : "BREACH",
              dueAt: ticket.resolutionDueAt,
              details: {
                slaType: "RESOLUTION",
                outcome: met ? "met" : "missed",
                resolvedAt: now.toISOString(),
              },
            },
            update: {},
          });
        }
        await transaction.supportAuditEvent.create({
          data: { ticketId: ticket.id, actorId: agent.userId, action: "ticket.status_changed", details: { from: ticket.status, to: request.body.status } },
        });
        await recordAudit(transaction, {
          actorId: agent.userId,
          organizationId: ticket.organizationId,
          action: "support.ticket.status_changed",
          resourceType: "support_ticket",
          resourceId: ticket.id,
          requestId: request.id,
          metadata: { from: ticket.status, to: request.body.status },
        });
        return updated;
      });
      if (leavingPause) {
        try {
          await scheduleSlaJobs(server, {
            id: updatedTicket.id,
            organizationId: updatedTicket.organizationId,
            createdById: updatedTicket.createdById,
            createdAt: updatedTicket.createdAt,
            firstResponseDueAt: updatedTicket.firstResponseDueAt!,
            resolutionDueAt: updatedTicket.resolutionDueAt!,
            firstResponseTargetMinutes: updatedTicket.firstResponseTargetMinutes,
            resolutionTargetMinutes: updatedTicket.resolutionTargetMinutes,
            slaCalendar: updatedTicket.slaCalendar,
          }, now);
        } catch (error) {
          server.log.error({
            requestId: request.id,
            ticketId: ticket.id,
            errorType: error instanceof Error ? error.name : "UnknownError",
          }, "Resumed ticket SLA jobs could not be scheduled");
          return sendApiError(reply, request.id, 503, "support_sla_schedule_failed", "Status changed, but resumed SLA jobs could not be scheduled");
        }
      }
      if (ticket.status !== request.body.status) {
        const customer = await server.prisma.user.findUniqueOrThrow({ where: { id: ticket.createdById }, select: { email: true } });
        try {
          const notificationQueued = await queueTicketEmail(server, ticket, customer.email, `status ${request.body.status.toLowerCase()}`, agent.userId);
          return reply.send({ status: request.body.status, notificationQueued });
        } catch (error) {
          server.log.error({ requestId: request.id, ticketId: ticket.id, errorType: error instanceof Error ? error.name : "UnknownError" }, "Status notification was not queued");
        }
      }
      return reply.send({ status: request.body.status, notificationQueued: false });
    },
  );

  app.patch(
    "/support/internal/tickets/:ticketId/priority",
    {
      preHandler: requireAuthentication,
      schema: { tags: ["Internal support"], params: internalTicketParams, body: prioritySchema },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply);
      if (!agent) return;
      const ticket = await server.prisma.supportTicket.findUnique({ where: { id: request.params.ticketId } });
      if (!ticket) return sendApiError(reply, request.id, 404, "not_found", "Support ticket not found");
      if (ticket.priority === request.body.priority) {
        return reply.send({ priority: request.body.priority, notificationQueued: false });
      }
      const policy = await server.prisma.supportSlaPolicy.findUnique({
        where: { organizationId_priority: { organizationId: ticket.organizationId, priority: request.body.priority } },
        select: { firstResponseMinutes: true, resolutionMinutes: true, businessHours: true },
      });
      const [firstResponseTargetMinutes, resolutionTargetMinutes] =
        policy ? [policy.firstResponseMinutes, policy.resolutionMinutes] : defaultSlaMinutes[request.body.priority];
      const slaCalendar = parseSupportBusinessCalendar(policy?.businessHours ?? { mode: "24x7" });
      const deadlines = calculateSupportSlaDeadlines(ticket.createdAt, request.body.priority, {
        firstResponseMinutes: firstResponseTargetMinutes,
        resolutionMinutes: resolutionTargetMinutes,
        businessHours: slaCalendar,
      });
      const updatedTicket = await server.prisma.$transaction(async (transaction) => {
        const updated = await transaction.supportTicket.update({
          where: { id: ticket.id },
          data: {
            priority: request.body.priority,
            slaCalendar,
            firstResponseTargetMinutes,
            resolutionTargetMinutes,
            ...deadlines,
          },
          select: {
            id: true,
            organizationId: true,
            createdById: true,
            createdAt: true,
            firstResponseDueAt: true,
            resolutionDueAt: true,
            firstResponseTargetMinutes: true,
            resolutionTargetMinutes: true,
            slaCalendar: true,
            priority: true,
          },
        });
        await recordSlaDeadlineHistory(transaction, updated, "PRIORITY_CHANGED");
        await transaction.supportSlaEvent.create({
          data: {
            ticketId: ticket.id,
            type: "DEADLINE_CHANGED",
            dueAt: new Date(),
            details: {
              reason: "priority_changed",
              fromPriority: ticket.priority,
              toPriority: request.body.priority,
              previousFirstResponseDueAt: ticket.firstResponseDueAt?.toISOString() ?? null,
              previousResolutionDueAt: ticket.resolutionDueAt?.toISOString() ?? null,
            },
          },
        });
        await transaction.supportAuditEvent.create({
          data: {
            ticketId: ticket.id,
            actorId: agent.userId,
            action: "ticket.priority_changed",
            details: {
              from: ticket.priority,
              to: request.body.priority,
              firstResponseDueAt: updated.firstResponseDueAt?.toISOString(),
              resolutionDueAt: updated.resolutionDueAt?.toISOString(),
            },
          },
        });
        await recordAudit(transaction, {
          actorId: agent.userId, organizationId: ticket.organizationId, action: "support.ticket.priority_changed",
          resourceType: "support_ticket", resourceId: ticket.id, requestId: request.id,
          metadata: { from: ticket.priority, to: request.body.priority },
        });
        return updated;
      });
      try {
        await scheduleSlaJobs(server, {
          ...updatedTicket,
          firstResponseDueAt: updatedTicket.firstResponseDueAt!,
          resolutionDueAt: updatedTicket.resolutionDueAt!,
        });
      } catch (error) {
        server.log.error({
          requestId: request.id,
          ticketId: ticket.id,
          errorType: error instanceof Error ? error.name : "UnknownError",
        }, "Updated ticket SLA jobs could not be scheduled");
        return sendApiError(reply, request.id, 503, "support_sla_schedule_failed", "Priority was updated, but its SLA jobs could not be scheduled");
      }
      if (ticket.priority !== request.body.priority) {
        const customer = await server.prisma.user.findUniqueOrThrow({
          where: { id: ticket.createdById },
          select: { email: true },
        });
        try {
          const notificationQueued = await queueTicketEmail(
            server,
            ticket,
            customer.email,
            `priority ${request.body.priority.toLowerCase()}`,
            agent.userId,
          );
          return reply.send({ priority: request.body.priority, notificationQueued });
        } catch (error) {
          server.log.error({ requestId: request.id, ticketId: ticket.id, errorType: error instanceof Error ? error.name : "UnknownError" }, "Priority notification was not queued");
        }
      }
      return reply.send({ priority: request.body.priority });
    },
  );

  app.post(
    "/support/internal/tickets/:ticketId/replies",
    {
      preHandler: [requireAuthentication, replyRateLimit],
      bodyLimit: 2_200_000,
      schema: { tags: ["Internal support"], params: internalTicketParams, body: messageSchema },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply);
      if (!agent) return;
      if (request.body.attachments.length && !server.appConfig.emailEncryptionKeyProvider) {
        return sendApiError(reply, request.id, 503, "attachment_encryption_unavailable", "Secure attachment storage is not configured");
      }
      const ticket = await server.prisma.supportTicket.findUnique({ where: { id: request.params.ticketId } });
      if (!ticket) return sendApiError(reply, request.id, 404, "not_found", "Support ticket not found");
      const duplicate = await server.prisma.supportMessage.findUnique({
        where: {
          ticketId_senderId_idempotencyKey: {
            ticketId: ticket.id,
            senderId: agent.userId,
            idempotencyKey: request.body.idempotencyKey,
          },
        },
        select: { id: true, body: true },
      });
      if (duplicate) {
        if (duplicate.body !== request.body.body) {
          return sendApiError(reply, request.id, 409, "idempotency_conflict", "This idempotency key was already used for a different reply");
        }
        await scheduleAttachmentScans(
          server,
          ticket.organizationId,
          ticket.createdById,
          (await server.prisma.supportAttachment.findMany({
            where: { messageId: duplicate.id },
            select: { id: true },
          })).map(({ id }) => id),
        );
        return reply.send({ messageId: duplicate.id, duplicate: true });
      }
      const respondedAt = new Date();
      const result = await server.prisma.$transaction(async (transaction) => {
        const message = await transaction.supportMessage.create({
          data: { ticketId: ticket.id, senderId: agent.userId, body: request.body.body, idempotencyKey: request.body.idempotencyKey },
          select: { id: true },
        });
        await addAttachments(server, transaction, message.id, request.body.attachments);
        await transaction.supportTicket.update({
          where: { id: ticket.id },
          data: {
            lastMessageAt: respondedAt,
            firstResponseAt: ticket.firstResponseAt ?? respondedAt,
            status: ticket.status === "OPEN" || ticket.status === "WAITING_FOR_SUPPORT" ? "IN_PROGRESS" : ticket.status,
          },
        });
        if (!ticket.firstResponseAt && ticket.firstResponseDueAt) {
          const met = respondedAt.getTime() <= ticket.firstResponseDueAt.getTime();
          await transaction.supportSlaEvent.upsert({
            where: {
              ticketId_type_dueAt: {
                ticketId: ticket.id,
                type: met ? "FIRST_RESPONSE" : "BREACH",
                dueAt: ticket.firstResponseDueAt,
              },
            },
            create: {
              ticketId: ticket.id,
              type: met ? "FIRST_RESPONSE" : "BREACH",
              dueAt: ticket.firstResponseDueAt,
              details: {
                slaType: "FIRST_RESPONSE",
                outcome: met ? "met" : "missed",
                respondedAt: respondedAt.toISOString(),
              },
            },
            update: {},
          });
        }
        await transaction.supportAuditEvent.create({
          data: { ticketId: ticket.id, actorId: agent.userId, action: "agent.replied" },
        });
        return message;
      });
      try {
        await scheduleAttachmentScans(
          server,
          ticket.organizationId,
          ticket.createdById,
          (await server.prisma.supportAttachment.findMany({
            where: { messageId: result.id },
            select: { id: true },
          })).map(({ id }) => id),
        );
      } catch (error) {
        server.log.error({ requestId: request.id, ticketId: ticket.id, errorType: error instanceof Error ? error.name : "UnknownError" }, "Agent attachment scan jobs could not be scheduled");
        return sendApiError(reply, request.id, 503, "support_attachment_scan_schedule_failed", "Reply was saved, but attachment scanning could not be scheduled; retry with the same idempotency key");
      }
      let notificationQueued = false;
      try {
        notificationQueued = await queueTicketEmail(
          server,
          ticket,
          (await server.prisma.user.findUniqueOrThrow({ where: { id: ticket.createdById }, select: { email: true } })).email,
          "agent replied",
          agent.userId,
        );
      } catch (error) {
        server.log.error({ requestId: request.id, ticketId: ticket.id, errorType: error instanceof Error ? error.name : "UnknownError" }, "Customer reply notification was not queued");
      }
      return reply.code(201).send({ messageId: result.id, notificationQueued });
    },
  );

  app.post(
    "/support/internal/tickets/:ticketId/notes",
    {
      preHandler: requireAuthentication,
      schema: { tags: ["Internal support"], params: internalTicketParams, body: z.object({ body: z.string().trim().min(1).max(20_000), idempotencyKey: messageSchema.shape.idempotencyKey }).strict() },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply);
      if (!agent) return;
      const ticket = await server.prisma.supportTicket.findUnique({ where: { id: request.params.ticketId } });
      if (!ticket) return sendApiError(reply, request.id, 404, "not_found", "Support ticket not found");
      const message = await server.prisma.$transaction(async (transaction) => {
        const created = await transaction.supportMessage.create({
          data: { ticketId: ticket.id, senderId: agent.userId, body: request.body.body, idempotencyKey: request.body.idempotencyKey, isInternal: true },
          select: { id: true },
        });
        await transaction.supportAuditEvent.create({
          data: { ticketId: ticket.id, actorId: agent.userId, action: "ticket.internal_note_added" },
        });
        await recordAudit(transaction, {
          actorId: agent.userId,
          organizationId: ticket.organizationId,
          action: "support.ticket.internal_note_added",
          resourceType: "support_ticket",
          resourceId: ticket.id,
          requestId: request.id,
        });
        return created;
      });
      return reply.code(201).send({ messageId: message.id, private: true });
    },
  );

  app.post(
    "/support/internal/tickets/:ticketId/escalations",
    {
      preHandler: requireAuthentication,
      schema: { tags: ["Internal support"], params: internalTicketParams, body: escalationSchema },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.SENIOR, SupportAgentRole.ADMIN]);
      if (!agent) return;
      const ticket = await server.prisma.supportTicket.findUnique({ where: { id: request.params.ticketId } });
      if (!ticket) return sendApiError(reply, request.id, 404, "not_found", "Support ticket not found");
      const now = new Date();
      await server.prisma.$transaction(async (transaction) => {
        await transaction.supportTicket.update({ where: { id: ticket.id }, data: { escalatedAt: now } });
        await transaction.supportSlaEvent.create({
          data: { ticketId: ticket.id, type: "ESCALATION", dueAt: now, details: { reason: request.body.reason } },
        });
        await transaction.supportAuditEvent.create({
          data: { ticketId: ticket.id, actorId: agent.userId, action: "ticket.escalated", details: { reason: request.body.reason } },
        });
        await recordAudit(transaction, {
          actorId: agent.userId, organizationId: ticket.organizationId, action: "support.ticket.escalated",
          resourceType: "support_ticket", resourceId: ticket.id, requestId: request.id,
        });
      });
      let notificationQueued = false;
      try {
        notificationQueued = await queueTicketEmail(
          server,
          ticket,
          (await server.prisma.user.findUniqueOrThrow({ where: { id: ticket.createdById }, select: { email: true } })).email,
          "escalated",
          agent.userId,
        );
      } catch (error) {
        server.log.error({ requestId: request.id, ticketId: ticket.id, errorType: error instanceof Error ? error.name : "UnknownError" }, "Escalation notification was not queued");
      }
      return reply.send({ escalated: true, notificationQueued });
    },
  );

  app.put(
    "/support/internal/organizations/:organizationId/sla-policies",
    {
      preHandler: requireAuthentication,
      schema: { tags: ["Internal support"], params: organizationParams, body: policySchema },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply, [SupportAgentRole.ADMIN]);
      if (!agent) return;
      const policy = await server.prisma.$transaction(async (transaction) => {
        const updated = await transaction.supportSlaPolicy.upsert({
          where: { organizationId_priority: { organizationId: request.params.organizationId, priority: request.body.priority } },
          create: {
            organizationId: request.params.organizationId,
            priority: request.body.priority,
            firstResponseMinutes: request.body.firstResponseMinutes,
            resolutionMinutes: request.body.resolutionMinutes,
            businessHours: request.body.businessHours,
          },
          update: {
            firstResponseMinutes: request.body.firstResponseMinutes,
            resolutionMinutes: request.body.resolutionMinutes,
            businessHours: request.body.businessHours,
          },
        });
        await recordAudit(transaction, {
          actorId: agent.userId,
          organizationId: request.params.organizationId,
          action: "support.sla_policy.updated",
          resourceType: "support_sla_policy",
          resourceId: updated.id,
          requestId: request.id,
          metadata: {
            priority: request.body.priority,
            firstResponseMinutes: request.body.firstResponseMinutes,
            resolutionMinutes: request.body.resolutionMinutes,
            businessHours: request.body.businessHours,
          },
        });
        return updated;
      });
      return reply.send({ policy });
    },
  );

  app.get(
    "/support/internal/organizations/:organizationId/sla-policies",
    {
      preHandler: requireAuthentication,
      schema: { tags: ["Internal support"], params: organizationParams },
    },
    async (request, reply) => {
      const agent = await requireSupportAgent(server, request, reply);
      if (!agent) return;
      const policies = await server.prisma.supportSlaPolicy.findMany({
        where: { organizationId: request.params.organizationId },
        orderBy: { priority: "asc" },
      });
      return reply.send({ policies });
    },
  );

  app.get(
    "/support/attachments/:attachmentId",
    {
      preHandler: requireAuthentication,
      schema: { tags: ["Support"], params: z.object({ attachmentId: z.uuid() }) },
    },
    async (request, reply) => {
      const attachment = await server.prisma.supportAttachment.findUnique({
        where: { id: request.params.attachmentId },
        include: { message: { include: { ticket: true } } },
      });
      if (!attachment) return sendApiError(reply, request.id, 404, "not_found", "Attachment not found");
      const internal = request.auth?.kind === "session"
        ? await server.prisma.supportAgent.findFirst({ where: { userId: request.auth.userId, active: true }, select: { id: true } })
        : null;
      if (attachment.message.isInternal && !internal) {
        return sendApiError(reply, request.id, 404, "not_found", "Attachment not found");
      }
      if (!internal) {
        if (request.auth?.kind !== "session") return sendApiError(reply, request.id, 401, "session_required", "A user session is required");
        const member = await requireOrganizationMember(request, reply, attachment.message.ticket.organizationId);
        if (!member) {
          return sendApiError(reply, request.id, 404, "not_found", "Attachment not found");
        }
      }
      if (attachment.scanStatus !== "CLEAN") {
        return sendApiError(reply, request.id, 423, "attachment_quarantined", "Attachment is unavailable until a clean malware scan completes");
      }
      const provider = server.appConfig.emailEncryptionKeyProvider;
      if (!provider) return sendApiError(reply, request.id, 503, "attachment_key_unavailable", "Attachment decryption is unavailable");
      const data = provider.decrypt({
        ciphertext: Buffer.from(attachment.encryptedContent),
        iv: Buffer.from(attachment.contentIv),
        tag: Buffer.from(attachment.contentTag),
      }, attachment.encryptionKeyVersion);
      reply.header("Content-Type", attachment.mediaType);
      reply.header("Content-Length", String(data.length));
      reply.header("Content-Disposition", `attachment; filename="${sanitizeSupportFilename(attachment.filename)}"`);
      reply.header("Cache-Control", "private, no-store");
      reply.header("X-Content-Type-Options", "nosniff");
      return reply.send(data);
    },
  );
}
