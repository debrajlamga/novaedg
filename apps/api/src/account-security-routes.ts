import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import QRCode from "qrcode";
import { randomUUID } from "node:crypto";
import { requireSession } from "./auth.js";
import { createRateLimit, recordAudit, sendApiError } from "./common.js";
import { verifyPassword } from "./security.js";
import {
  buildTotpUri,
  createMfaSecret,
  decryptMfaSecret,
  encryptMfaSecret,
  generateRecoveryCodes,
  recoveryCodeHash,
  verifyTotp,
} from "./security-mfa.js";

const passwordCodeSchema = z.object({
  password: z.string().min(1).max(128),
  code: z.string().regex(/^\d{6}$/).optional(),
  recoveryCode: z.string().min(10).max(32).optional(),
}).refine((value) => Boolean(value.code || value.recoveryCode));

export async function registerAccountSecurityRoutes(server: FastifyInstance): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();
  const authSchema = z.object({
    password: z.string().min(1).max(128),
  }).strict();

  app.get("/security/mfa", {
    preHandler: requireSession,
  }, async (request, reply) => {
    const userId = request.auth?.kind === "session" ? request.auth.userId : null;
    if (!userId) return sendApiError(reply, request.id, 401, "unauthorized", "Authentication required");
    const credential = await server.prisma.mfaCredential.findUnique({ where: { userId } });
    const recoveryCodeCount = await server.prisma.recoveryCode.count({
      where: { userId, usedAt: null, revokedAt: null },
    });
    return reply.send({
      mfa: {
        enabled: credential?.enabled ?? false,
        enrolledAt: credential?.enrolledAt ?? null,
        enabledAt: credential?.enabledAt ?? null,
        recoveryCodesRemaining: recoveryCodeCount,
      },
    });
  });

  app.post("/security/mfa/enroll", {
    preHandler: [requireSession, createRateLimit(5, 15 * 60_000)],
    schema: { body: authSchema },
  }, async (request, reply) => {
    const userId = request.auth?.kind === "session" ? request.auth.userId : null;
    if (!userId) return sendApiError(reply, request.id, 401, "unauthorized", "Authentication required");
    const user = await server.prisma.user.findUnique({
      where: { id: userId },
      select: { id: true, email: true, passwordHash: true },
    });
    if (!user || !await verifyPassword(user.passwordHash, request.body.password)) {
      return sendApiError(reply, request.id, 401, "invalid_credentials", "Password is incorrect");
    }
    const existing = await server.prisma.mfaCredential.findUnique({ where: { userId } });
    if (existing?.enabled) return sendApiError(reply, request.id, 409, "mfa_already_enabled", "MFA is already enabled");
    if (!server.appConfig.emailEncryptionKeyProvider) {
      return sendApiError(reply, request.id, 503, "mfa_encryption_unavailable", "MFA secret encryption is not configured");
    }
    const secret = createMfaSecret();
    const encrypted = encryptMfaSecret(server, secret);
    await server.prisma.mfaCredential.upsert({
      where: { userId },
      update: {
        secretCiphertext: Buffer.from(encrypted.ciphertext),
        secretIv: Buffer.from(encrypted.iv),
        secretTag: Buffer.from(encrypted.tag),
        keyVersion: encrypted.keyVersion,
        enabled: false,
        enabledAt: null,
      },
      create: {
        id: randomUUID(),
        userId,
        secretCiphertext: Buffer.from(encrypted.ciphertext),
        secretIv: Buffer.from(encrypted.iv),
        secretTag: Buffer.from(encrypted.tag),
        keyVersion: encrypted.keyVersion,
        enabled: false,
      },
    });
    await recordAudit(server.prisma, {
      actorId: userId,
      action: "auth.mfa.enrollment_started",
      resourceType: "user",
      resourceId: userId,
      requestId: request.id,
    });
    const uri = buildTotpUri(secret, user.email);
    const qrDataUrl = await QRCode.toDataURL(uri, { margin: 1, width: 240 });
    return reply.send({
      enrollment: {
        secret,
        provisioningUri: uri,
        qrDataUrl,
      },
    });
  });

  app.post("/security/mfa/confirm", {
    preHandler: [requireSession, createRateLimit(5, 15 * 60_000)],
    schema: { body: z.object({ code: z.string().regex(/^\d{6}$/) }).strict() },
  }, async (request, reply) => {
    const userId = request.auth?.kind === "session" ? request.auth.userId : null;
    if (!userId) return sendApiError(reply, request.id, 401, "unauthorized", "Authentication required");
    const credential = await server.prisma.mfaCredential.findUnique({ where: { userId } });
    if (!credential) return sendApiError(reply, request.id, 404, "mfa_not_enrolled", "MFA enrollment was not started");
    if (credential.enabled) return sendApiError(reply, request.id, 409, "mfa_already_enabled", "MFA is already enabled");
    let secret: string;
    try {
      secret = decryptMfaSecret(server, credential);
    } catch {
      return sendApiError(reply, request.id, 503, "mfa_encryption_unavailable", "MFA secret is unavailable");
    }
    if (!verifyTotp(secret, request.body.code)) {
      await recordAudit(server.prisma, {
        actorId: userId,
        action: "auth.mfa.enrollment_failed",
        resourceType: "user",
        resourceId: userId,
        requestId: request.id,
      });
      return sendApiError(reply, request.id, 401, "invalid_mfa_code", "Authenticator code is invalid");
    }
    const codes = generateRecoveryCodes();
    await server.prisma.$transaction(async (transaction) => {
      await transaction.mfaCredential.update({
        where: { userId },
        data: { enabled: true, enabledAt: new Date() },
      });
      await transaction.recoveryCode.updateMany({
        where: { userId, usedAt: null, revokedAt: null },
        data: { revokedAt: new Date() },
      });
      await transaction.recoveryCode.createMany({
        data: codes.map((code) => ({
          id: randomUUID(),
          userId,
          codeHash: recoveryCodeHash(code),
        })),
      });
      await recordAudit(transaction, {
        actorId: userId,
        action: "auth.mfa.enabled",
        resourceType: "user",
        resourceId: userId,
        requestId: request.id,
      });
    });
    return reply.send({ mfa: { enabled: true }, recoveryCodes: codes });
  });

  app.post("/security/mfa/disable", {
    preHandler: [requireSession, createRateLimit(5, 15 * 60_000)],
    schema: { body: passwordCodeSchema },
  }, async (request, reply) => {
    const userId = request.auth?.kind === "session" ? request.auth.userId : null;
    if (!userId) return sendApiError(reply, request.id, 401, "unauthorized", "Authentication required");
    const user = await server.prisma.user.findUnique({
      where: { id: userId },
      select: { passwordHash: true },
    });
    if (!user || !await verifyPassword(user.passwordHash, request.body.password)) {
      return sendApiError(reply, request.id, 401, "invalid_credentials", "Password is incorrect");
    }
    const credential = await server.prisma.mfaCredential.findUnique({ where: { userId } });
    if (!credential?.enabled) return sendApiError(reply, request.id, 409, "mfa_not_enabled", "MFA is not enabled");
    const secret = decryptMfaSecret(server, credential);
    let valid = Boolean(request.body.code && verifyTotp(secret, request.body.code));
    let recoveryCodeId: string | null = null;
    if (request.body.recoveryCode) {
      const recovery = await server.prisma.recoveryCode.findUnique({
        where: { codeHash: recoveryCodeHash(request.body.recoveryCode) },
      });
      valid = Boolean(recovery && recovery.userId === userId && !recovery.usedAt && !recovery.revokedAt);
      if (valid && recovery) recoveryCodeId = recovery.id;
    }
    if (!valid) {
      await recordAudit(server.prisma, {
        actorId: userId,
        action: "auth.mfa.disable_failed",
        resourceType: "user",
        resourceId: userId,
        requestId: request.id,
      });
      return sendApiError(reply, request.id, 401, "invalid_mfa_factor", "Authenticator code or recovery code is invalid");
    }
    const disabled = await server.prisma.$transaction(async (transaction) => {
      if (recoveryCodeId) {
        const consumed = await transaction.recoveryCode.updateMany({
          where: { id: recoveryCodeId, userId, usedAt: null, revokedAt: null },
          data: { usedAt: new Date() },
        });
        if (consumed.count !== 1) return false;
      }
      await transaction.mfaCredential.update({ where: { userId }, data: { enabled: false, enabledAt: null } });
      await transaction.recoveryCode.updateMany({
        where: { userId, usedAt: null, revokedAt: null },
        data: { revokedAt: new Date() },
      });
      if (recoveryCodeId) {
        await recordAudit(transaction, {
          actorId: userId,
          action: "auth.recovery_code.used",
          resourceType: "user",
          resourceId: userId,
          requestId: request.id,
        });
      }
      await recordAudit(transaction, {
        actorId: userId,
        action: "auth.mfa.disabled",
        resourceType: "user",
        resourceId: userId,
        requestId: request.id,
      });
      return true;
    });
    if (!disabled) return sendApiError(reply, request.id, 401, "invalid_mfa_factor", "Authenticator code or recovery code is invalid");
    return reply.send({ mfa: { enabled: false } });
  });

  app.post("/security/recovery-codes/regenerate", {
    preHandler: [requireSession, createRateLimit(3, 60 * 60_000)],
    schema: { body: authSchema },
  }, async (request, reply) => {
    const userId = request.auth?.kind === "session" ? request.auth.userId : null;
    if (!userId) return sendApiError(reply, request.id, 401, "unauthorized", "Authentication required");
    const user = await server.prisma.user.findUnique({ where: { id: userId }, select: { passwordHash: true } });
    if (!user || !await verifyPassword(user.passwordHash, request.body.password)) {
      return sendApiError(reply, request.id, 401, "invalid_credentials", "Password is incorrect");
    }
    const credential = await server.prisma.mfaCredential.findUnique({ where: { userId } });
    if (!credential?.enabled) return sendApiError(reply, request.id, 409, "mfa_not_enabled", "MFA must be enabled");
    const codes = generateRecoveryCodes();
    await server.prisma.$transaction(async (transaction) => {
      await transaction.recoveryCode.updateMany({
        where: { userId, usedAt: null, revokedAt: null },
        data: { revokedAt: new Date() },
      });
      await transaction.recoveryCode.createMany({
        data: codes.map((code) => ({ id: randomUUID(), userId, codeHash: recoveryCodeHash(code) })),
      });
      await recordAudit(transaction, {
        actorId: userId,
        action: "auth.recovery_codes.regenerated",
        resourceType: "user",
        resourceId: userId,
        requestId: request.id,
      });
    });
    return reply.send({ recoveryCodes: codes });
  });

  app.get("/security/sessions", { preHandler: requireSession }, async (request, reply) => {
    const userId = request.auth?.kind === "session" ? request.auth.userId : null;
    const currentFamilyId = request.auth?.kind === "session" ? request.auth.familyId : null;
    if (!userId) return sendApiError(reply, request.id, 401, "unauthorized", "Authentication required");
    const now = new Date();
    const sessions = await server.prisma.refreshToken.findMany({
      where: { userId, revokedAt: null, expiresAt: { gt: now } },
      orderBy: [{ lastActiveAt: "desc" }, { createdAt: "desc" }],
      take: 100,
      select: { familyId: true, createdAt: true, lastActiveAt: true, ipAddress: true, userAgent: true },
    });
    const unique = new Map<string, typeof sessions[number]>();
    for (const session of sessions) if (!unique.has(session.familyId)) unique.set(session.familyId, session);
    return reply.send({
      sessions: Array.from(unique.values()).map((session) => ({
        familyId: session.familyId,
        current: session.familyId === currentFamilyId,
        createdAt: session.createdAt,
        lastActiveAt: session.lastActiveAt,
        ipAddress: session.ipAddress,
        userAgent: session.userAgent,
        status: "active",
      })),
    });
  });

  app.delete("/security/sessions/:familyId", {
    preHandler: [requireSession, createRateLimit(10, 15 * 60_000)],
    schema: { params: z.object({ familyId: z.uuid() }) },
  }, async (request, reply) => {
    const userId = request.auth?.kind === "session" ? request.auth.userId : null;
    if (!userId) return sendApiError(reply, request.id, 401, "unauthorized", "Authentication required");
    const revoked = await server.prisma.$transaction(async (transaction) => {
      const count = await transaction.refreshToken.updateMany({
        where: { userId, familyId: request.params.familyId, revokedAt: null },
        data: { revokedAt: new Date() },
      });
      if (count.count === 0) return false;
      await recordAudit(transaction, {
        actorId: userId,
        action: "auth.session.revoked",
        resourceType: "session",
        resourceId: request.params.familyId,
        requestId: request.id,
      });
      return true;
    });
    if (!revoked) return sendApiError(reply, request.id, 404, "session_not_found", "Active session not found");
    return reply.code(204).send(null);
  });

  app.post("/security/sessions/revoke-other", {
    preHandler: [requireSession, createRateLimit(5, 15 * 60_000)],
  }, async (request, reply) => {
    const userId = request.auth?.kind === "session" ? request.auth.userId : null;
    const currentFamilyId = request.auth?.kind === "session" ? request.auth.familyId : null;
    if (!userId || !currentFamilyId) return sendApiError(reply, request.id, 401, "unauthorized", "Authentication required");
    const result = await server.prisma.$transaction(async (transaction) => {
      const revoked = await transaction.refreshToken.updateMany({
        where: { userId, familyId: { not: currentFamilyId }, revokedAt: null },
        data: { revokedAt: new Date() },
      });
      await recordAudit(transaction, {
        actorId: userId,
        action: "auth.sessions.revoked_other",
        resourceType: "session",
        resourceId: currentFamilyId,
        requestId: request.id,
        metadata: { revokedCount: revoked.count },
      });
      return revoked.count;
    });
    return reply.send({ revokedCount: result });
  });

  app.get("/security/events", { preHandler: requireSession }, async (request, reply) => {
    const userId = request.auth?.kind === "session" ? request.auth.userId : null;
    if (!userId) return sendApiError(reply, request.id, 401, "unauthorized", "Authentication required");
    const events = await server.prisma.auditLog.findMany({
      where: { actorId: userId, action: { startsWith: "auth." } },
      orderBy: { createdAt: "desc" },
      take: 100,
      select: { id: true, action: true, resourceType: true, resourceId: true, createdAt: true, metadata: true },
    });
    return reply.send({ events });
  });
}
