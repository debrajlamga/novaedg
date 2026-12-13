import { randomInt, randomUUID } from "node:crypto";
import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { Prisma } from "./generated/prisma/client.js";
import { requireSession, resolveAuthentication } from "./auth.js";
import { createRateLimit, recordAudit, sendApiError } from "./common.js";
import {
  ACCESS_TOKEN_TTL_SECONDS,
  REFRESH_TOKEN_TTL_SECONDS,
  clearAuthCookies,
  createOpaqueToken,
  createTokenId,
  digestToken,
  hashPassword,
  setAuthCookies,
  verifyPassword,
} from "./security.js";
import {
  isTransactionalEmailReady,
  queueTransactionalEmail,
  TransactionalEmailUnavailableError,
} from "./email-outbox.js";
import {
  decryptMfaSecret,
  recoveryCodeHash,
  verifyTotp,
} from "./security-mfa.js";

const registerSchema = z.object({
  email: z.email().max(320).transform((email) => email.trim().toLowerCase()),
  password: z.string().min(12).max(128),
});

const loginSchema = z.object({
  email: z.email().max(320).transform((email) => email.trim().toLowerCase()),
  password: z.string().min(1).max(128),
  mfaCode: z.string().regex(/^\d{6}$/).optional(),
  recoveryCode: z.string().min(10).max(32).optional(),
});
const opaqueTokenSchema = z.object({ token: z.string().min(32).max(128) });
const passwordResetRequestSchema = z.object({
  email: z.email().max(320).transform((email) => email.trim().toLowerCase()),
});
const passwordResetSchema = z.object({
  token: z.string().min(32).max(128),
  newPassword: z.string().min(12).max(128),
  mfaCode: z.string().regex(/^\d{6}$/).optional(),
  recoveryCode: z.string().min(10).max(32).optional(),
});
const otpRequestSchema = z.object({
  email: z.email().max(320).transform((email) => email.trim().toLowerCase()),
});
const otpVerifySchema = z.object({
  email: z.email().max(320).transform((email) => email.trim().toLowerCase()),
  code: z.string().regex(/^\d{6}$/),
  mfaCode: z.string().regex(/^\d{6}$/).optional(),
  recoveryCode: z.string().min(10).max(32).optional(),
});
const emailChangeRequestSchema = z.object({
  newEmail: z.email().max(320).transform((email) => email.trim().toLowerCase()),
  password: z.string().min(1).max(128),
});

let missingUserPasswordHash: Promise<string> | undefined;

class RecoveryCodeUnavailableError extends Error {}

function createAccessToken(
  server: FastifyInstance,
  userId: string,
  familyId: string,
): string {
  return server.jwt.sign(
    { sub: userId, sid: familyId, tokenType: "access" },
    { expiresIn: ACCESS_TOKEN_TTL_SECONDS },
  );
}

function buildEmailActionUrl(
  server: FastifyInstance,
  path: string,
  token: string,
): string {
  const base = server.appConfig.webUrl;
  if (!base) throw new TransactionalEmailUnavailableError();
  const url = new URL(path, base);
  if (
    url.username ||
    url.password ||
    (server.appConfig.nodeEnv === "production" && url.protocol !== "https:")
  ) {
    throw new TransactionalEmailUnavailableError();
  }
  url.searchParams.set("token", token);
  return url.toString();
}

async function createEmailToken(
  transaction: Prisma.TransactionClient,
  input: {
    readonly userId: string;
    readonly purpose: "EMAIL_VERIFICATION" | "EMAIL_OTP" | "PASSWORD_RESET" | "EMAIL_CHANGE";
    readonly tokenHash: string;
    readonly targetEmail?: string | null;
    readonly expiresAt: Date;
  },
): Promise<void> {
  await transaction.emailToken.updateMany({
    where: { userId: input.userId, purpose: input.purpose, consumedAt: null },
    data: { consumedAt: new Date() },
  });
  await transaction.emailToken.create({
    data: {
      userId: input.userId,
      purpose: input.purpose,
      tokenHash: input.tokenHash,
      targetEmail: input.targetEmail ?? null,
      expiresAt: input.expiresAt,
    },
  });
}

export async function registerAuthRoutes(
  server: FastifyInstance,
): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.post(
    "/register",
    {
      preHandler: createRateLimit(5, 60_000),
      schema: {
        tags: ["Authentication"],
        summary: "Register a user account",
        body: registerSchema,
        response: {
          201: z.object({
            user: z.object({ id: z.uuid(), email: z.email() }),
            verificationRequired: z.boolean(),
          }),
        },
      },
    },
    async (request, reply) => {
      const passwordHash = await hashPassword(request.body.password);
      const userId = randomUUID();
      const familyId = randomUUID();
      const verificationRequired = server.appConfig.emailVerificationRequired;
      const verificationToken = verificationRequired ? createOpaqueToken() : null;
      const refreshToken = verificationRequired ? null : createOpaqueToken();
      const refreshId = createTokenId();
      let user: { id: string; email: string };

      try {
        user = await server.prisma.$transaction(async (transaction) => {
          const createdUser = await transaction.user.create({
            data: {
              id: userId,
              email: request.body.email,
              passwordHash,
            },
            select: { id: true, email: true },
          });
          if (verificationToken) {
            const tokenHash = digestToken(verificationToken);
            await transaction.emailToken.create({
              data: {
                userId,
                purpose: "EMAIL_VERIFICATION",
                tokenHash,
                expiresAt: new Date(Date.now() + 24 * 60 * 60_000),
              },
            });
            await queueTransactionalEmail(server, transaction, {
              recipient: createdUser.email,
              templateId: "account_verification",
              values: {
                actionUrl: buildEmailActionUrl(server, "/verify-email", verificationToken),
              },
              idempotencyKey: `verify:${tokenHash}`,
              createdById: userId,
            });
          } else if (refreshToken) {
            const now = new Date();
            await transaction.refreshToken.create({
              data: {
                id: refreshId,
                userId,
                familyId,
                tokenHash: digestToken(refreshToken),
                expiresAt: new Date(now.getTime() + REFRESH_TOKEN_TTL_SECONDS * 1000),
                lastActiveAt: now,
                ipAddress: request.ip,
                userAgent: typeof request.headers["user-agent"] === "string"
                  ? request.headers["user-agent"].slice(0, 512)
                  : null,
              },
            });
            await recordAudit(transaction, {
              actorId: userId,
              action: "auth.session.created",
              resourceType: "session",
              resourceId: familyId,
              requestId: request.id,
            });
          }
          await recordAudit(transaction, {
            actorId: userId,
            action: "auth.registered",
            resourceType: "user",
            resourceId: userId,
            requestId: request.id,
          });
          return createdUser;
        });
      } catch (error) {
        if (error instanceof TransactionalEmailUnavailableError) {
          return sendApiError(
            reply,
            request.id,
            503,
            "email_delivery_not_configured",
            "Email verification delivery is not configured",
          );
        }
        if (
          error instanceof Prisma.PrismaClientKnownRequestError &&
          error.code === "P2002"
        ) {
          return sendApiError(
            reply,
            request.id,
            409,
            "email_exists",
            "An account with this email already exists",
          );
        }
        throw error;
      }

      if (refreshToken) {
        setAuthCookies(
          reply,
          createAccessToken(server, user.id, familyId),
          refreshToken,
          server.appConfig,
        );
      }
      return reply.code(201).send({ user, verificationRequired });
    },
  );

  app.post(
    "/login",
    {
      preHandler: createRateLimit(10, 60_000),
      schema: {
        tags: ["Authentication"],
        summary: "Log in",
        body: loginSchema,
        response: { 200: z.object({ user: z.object({ id: z.uuid(), email: z.email() }) }) },
      },
    },
    async (request, reply) => {
      const user = await server.prisma.user.findUnique({
        where: { email: request.body.email },
        select: {
          id: true,
          email: true,
          passwordHash: true,
          emailVerifiedAt: true,
          mfaCredential: {
            select: {
              enabled: true,
              secretCiphertext: true,
              secretIv: true,
              secretTag: true,
              keyVersion: true,
            },
          },
        },
      });
      const passwordHash =
        user?.passwordHash ??
        (missingUserPasswordHash ??= hashPassword(
          `unknown-account-${randomUUID()}`,
        ));
      const validPassword = await verifyPassword(
        await passwordHash,
        request.body.password,
      );
      if (!user || !validPassword) {
        if (user) {
          await recordAudit(server.prisma, {
            actorId: user.id,
            action: "auth.login_failed",
            resourceType: "user",
            resourceId: user.id,
            requestId: request.id,
          });
        }
        return sendApiError(
          reply,
          request.id,
          401,
          "invalid_credentials",
          "Email or password is incorrect",
        );
      }
      if (server.appConfig.emailVerificationRequired && !user.emailVerifiedAt) {
        return sendApiError(
          reply,
          request.id,
          403,
          "email_verification_required",
          "Verify the account email before signing in",
        );
      }

      let recoveryCodeId: string | null = null;
      if (user.mfaCredential?.enabled) {
        let valid = false;
        if (request.body.mfaCode) {
          try {
            valid = verifyTotp(
              decryptMfaSecret(server, user.mfaCredential),
              request.body.mfaCode,
            );
          } catch {
            valid = false;
          }
        } else if (request.body.recoveryCode) {
          const recovery = await server.prisma.recoveryCode.findUnique({
            where: { codeHash: recoveryCodeHash(request.body.recoveryCode) },
          });
          if (recovery && recovery.userId === user.id && !recovery.usedAt && !recovery.revokedAt) {
            recoveryCodeId = recovery.id;
            valid = true;
          }
        }
        if (!valid) {
          await recordAudit(server.prisma, {
            actorId: user.id,
            action: "auth.mfa.login_failed",
            resourceType: "session",
            resourceId: "login",
            requestId: request.id,
          });
          return sendApiError(reply, request.id, 401, "mfa_required", "A valid authenticator code or recovery code is required");
        }
      }

      const familyId = randomUUID();
      const refresh = createOpaqueToken();
      const refreshId = createTokenId();
      const now = new Date();
      const sessionCreated = await server.prisma.$transaction(async (transaction) => {
        if (recoveryCodeId) {
          const consumed = await transaction.recoveryCode.updateMany({
            where: { id: recoveryCodeId, userId: user.id, usedAt: null, revokedAt: null },
            data: { usedAt: now },
          });
          if (consumed.count !== 1) return false;
        }
        await transaction.refreshToken.create({
          data: {
            id: refreshId,
            userId: user.id,
            familyId,
            tokenHash: digestToken(refresh),
            expiresAt: new Date(now.getTime() + REFRESH_TOKEN_TTL_SECONDS * 1000),
            lastActiveAt: now,
            ipAddress: request.ip,
            userAgent: typeof request.headers["user-agent"] === "string"
              ? request.headers["user-agent"].slice(0, 512)
              : null,
          },
        });
        await recordAudit(transaction, {
          actorId: user.id,
          action: "auth.login",
          resourceType: "session",
          resourceId: familyId,
          requestId: request.id,
        });
        await recordAudit(transaction, {
          actorId: user.id,
          action: "auth.session.created",
          resourceType: "session",
          resourceId: familyId,
          requestId: request.id,
        });
        if (recoveryCodeId) {
          await recordAudit(transaction, {
            actorId: user.id,
            action: "auth.recovery_code.used",
            resourceType: "user",
            resourceId: user.id,
            requestId: request.id,
          });
        }
        return true;
      });
      if (!sessionCreated) {
        await recordAudit(server.prisma, {
          actorId: user.id,
          action: "auth.mfa.login_failed",
          resourceType: "session",
          resourceId: "login",
          requestId: request.id,
        });
        return sendApiError(reply, request.id, 401, "mfa_required", "A valid authenticator code or recovery code is required");
      }
      setAuthCookies(
        reply,
        createAccessToken(server, user.id, familyId),
        refresh,
        server.appConfig,
      );
      return reply.send({ user: { id: user.id, email: user.email } });
    },
  );

  app.post(
    "/verify-email",
    {
      preHandler: createRateLimit(10, 60_000),
      schema: {
        tags: ["Authentication"],
        summary: "Verify an account email using its single-use token",
        body: opaqueTokenSchema,
      },
    },
    async (request, reply) => {
      const tokenHash = digestToken(request.body.token);
      const result = await server.prisma.$transaction(async (transaction) => {
        const token = await transaction.emailToken.findUnique({
          where: { tokenHash },
          select: { id: true, userId: true, purpose: true, expiresAt: true, consumedAt: true },
        });
        const now = new Date();
        if (
          !token ||
          token.purpose !== "EMAIL_VERIFICATION" ||
          token.consumedAt ||
          token.expiresAt <= now
        ) {
          return { verified: false, welcomeEmailQueued: false };
        }
        const consumed = await transaction.emailToken.updateMany({
          where: {
            id: token.id,
            purpose: "EMAIL_VERIFICATION",
            consumedAt: null,
            expiresAt: { gt: now },
          },
          data: { consumedAt: now },
        });
        if (consumed.count !== 1) {
          return { verified: false, welcomeEmailQueued: false };
        }
        const user = await transaction.user.update({
          where: { id: token.userId },
          data: { emailVerifiedAt: now },
          select: { id: true, email: true },
        });
        await recordAudit(transaction, {
          actorId: user.id,
          action: "auth.email_verified",
          resourceType: "user",
          resourceId: user.id,
          requestId: request.id,
        });
        try {
          await queueTransactionalEmail(server, transaction, {
            recipient: user.email,
            templateId: "welcome",
            idempotencyKey: `welcome:${user.id}`,
            createdById: user.id,
          });
          return { verified: true, welcomeEmailQueued: true };
        } catch (error) {
          if (!(error instanceof TransactionalEmailUnavailableError)) throw error;
          return { verified: true, welcomeEmailQueued: false };
        }
      });
      if (!result.verified) {
        return sendApiError(reply, request.id, 400, "invalid_email_token", "Email verification token is invalid or expired");
      }
      return reply.send(result);
    },
  );

  app.post(
    "/otp/request",
    {
      preHandler: createRateLimit(5, 60_000),
      schema: {
        tags: ["Authentication"],
        summary: "Request an email-only one-time sign-in code",
        body: otpRequestSchema,
      },
    },
    async (request, reply) => {
      if (!await isTransactionalEmailReady(server)) {
        return sendApiError(reply, request.id, 503, "email_delivery_not_configured", "Email delivery is not configured");
      }
      const user = await server.prisma.user.findUnique({
        where: { email: request.body.email },
        select: { id: true, email: true },
      });
      if (!user) return reply.code(202).send({ status: "requested" });
      const code = randomInt(0, 1_000_000).toString().padStart(6, "0");
      const codeHash = await hashPassword(code);
      const idempotencyKey = `otp:${randomUUID()}`;
      await server.prisma.$transaction(async (transaction) => {
        await createEmailToken(transaction, {
          userId: user.id,
          purpose: "EMAIL_OTP",
          tokenHash: codeHash,
          expiresAt: new Date(Date.now() + 5 * 60_000),
        });
        await queueTransactionalEmail(server, transaction, {
          recipient: user.email,
          templateId: "email_otp",
          values: { code },
          idempotencyKey,
          createdById: user.id,
        });
      });
      return reply.code(202).send({ status: "requested" });
    },
  );

  app.post(
    "/otp/verify",
    {
      preHandler: createRateLimit(10, 60_000),
      schema: {
        tags: ["Authentication"],
        summary: "Verify an email OTP and create a session",
        body: otpVerifySchema,
      },
    },
    async (request, reply) => {
      const user = await server.prisma.user.findUnique({
        where: { email: request.body.email },
        select: {
          id: true,
          email: true,
          emailVerifiedAt: true,
          mfaCredential: {
            select: {
              enabled: true,
              secretCiphertext: true,
              secretIv: true,
              secretTag: true,
              keyVersion: true,
            },
          },
        },
      });
      if (!user) {
        return sendApiError(reply, request.id, 401, "invalid_otp", "Email code is invalid or expired");
      }
      const now = new Date();
      const challenge = await server.prisma.emailToken.findFirst({
        where: {
          userId: user.id,
          purpose: "EMAIL_OTP",
          consumedAt: null,
          expiresAt: { gt: now },
          failedAttempts: { lt: 5 },
        },
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      });
      if (!challenge || !await verifyPassword(challenge.tokenHash, request.body.code)) {
        if (challenge) {
          const attempts = challenge.failedAttempts + 1;
          await server.prisma.emailToken.updateMany({
            where: {
              id: challenge.id,
              consumedAt: null,
              failedAttempts: challenge.failedAttempts,
            },
            data: {
              failedAttempts: { increment: 1 },
              ...(attempts >= 5 ? { consumedAt: now } : {}),
            },
          });
        }
        await recordAudit(server.prisma, {
          actorId: user.id,
          action: "auth.otp_failed",
          resourceType: "user",
          resourceId: user.id,
          requestId: request.id,
        });
        return sendApiError(reply, request.id, 401, "invalid_otp", "Email code is invalid or expired");
      }

      let recoveryCodeId: string | null = null;
      if (user.mfaCredential?.enabled) {
        let valid = false;
        if (request.body.mfaCode) {
          try {
            valid = verifyTotp(decryptMfaSecret(server, user.mfaCredential), request.body.mfaCode);
          } catch {
            valid = false;
          }
        } else if (request.body.recoveryCode) {
          const recovery = await server.prisma.recoveryCode.findUnique({
            where: { codeHash: recoveryCodeHash(request.body.recoveryCode) },
          });
          if (recovery && recovery.userId === user.id && !recovery.usedAt && !recovery.revokedAt) {
            recoveryCodeId = recovery.id;
            valid = true;
          }
        }
        if (!valid) {
          await recordAudit(server.prisma, {
            actorId: user.id,
            action: "auth.mfa.otp_failed",
            resourceType: "session",
            resourceId: "otp",
            requestId: request.id,
          });
          return sendApiError(reply, request.id, 401, "mfa_required", "A valid authenticator code or recovery code is required");
        }
      }

      const familyId = randomUUID();
      const refreshToken = createOpaqueToken();
      const refreshId = createTokenId();
      let result: { consumed: boolean; welcomeEmailQueued: boolean };
      try {
        result = await server.prisma.$transaction(async (transaction) => {
        const updated = await transaction.emailToken.updateMany({
          where: {
            id: challenge.id,
            purpose: "EMAIL_OTP",
            consumedAt: null,
            expiresAt: { gt: now },
            failedAttempts: { lt: 5 },
          },
          data: { consumedAt: now },
        });
        if (updated.count !== 1) {
          return { consumed: false, welcomeEmailQueued: false };
        }
        if (recoveryCodeId) {
          const consumed = await transaction.recoveryCode.updateMany({
            where: { id: recoveryCodeId, userId: user.id, usedAt: null, revokedAt: null },
            data: { usedAt: now },
          });
          if (consumed.count !== 1) throw new RecoveryCodeUnavailableError();
        }
        if (!user.emailVerifiedAt) {
          await transaction.user.update({
            where: { id: user.id },
            data: { emailVerifiedAt: now },
          });
        }
        await transaction.refreshToken.create({
          data: {
            id: refreshId,
            userId: user.id,
            familyId,
            tokenHash: digestToken(refreshToken),
            expiresAt: new Date(now.getTime() + REFRESH_TOKEN_TTL_SECONDS * 1000),
            lastActiveAt: now,
            ipAddress: request.ip,
            userAgent: typeof request.headers["user-agent"] === "string"
              ? request.headers["user-agent"].slice(0, 512)
              : null,
          },
        });
        await recordAudit(transaction, {
          actorId: user.id,
          action: "auth.otp_verified",
          resourceType: "session",
          resourceId: familyId,
          requestId: request.id,
        });
        await recordAudit(transaction, {
          actorId: user.id,
          action: "auth.session.created",
          resourceType: "session",
          resourceId: familyId,
          requestId: request.id,
        });
        if (recoveryCodeId) {
          await recordAudit(transaction, {
            actorId: user.id,
            action: "auth.recovery_code.used",
            resourceType: "user",
            resourceId: user.id,
            requestId: request.id,
          });
        }
        let welcomeEmailQueued = false;
        if (!user.emailVerifiedAt) {
          try {
            await queueTransactionalEmail(server, transaction, {
              recipient: user.email,
              templateId: "welcome",
              idempotencyKey: `welcome:${user.id}`,
              createdById: user.id,
            });
            welcomeEmailQueued = true;
          } catch (error) {
            if (!(error instanceof TransactionalEmailUnavailableError)) throw error;
          }
        }
        return { consumed: true, welcomeEmailQueued };
        });
      } catch (error) {
        if (!(error instanceof RecoveryCodeUnavailableError)) throw error;
        return sendApiError(reply, request.id, 401, "mfa_required", "A valid authenticator code or recovery code is required");
      }
      if (!result.consumed) {
        return sendApiError(reply, request.id, 401, "invalid_otp", "Email code is invalid or expired");
      }
      setAuthCookies(
        reply,
        createAccessToken(server, user.id, familyId),
        refreshToken,
        server.appConfig,
      );
      return reply.send({
        user: { id: user.id, email: user.email },
        welcomeEmailQueued: result.welcomeEmailQueued,
      });
    },
  );

  app.post(
    "/password-reset/request",
    {
      preHandler: createRateLimit(5, 60_000),
      schema: {
        tags: ["Authentication"],
        summary: "Request a single-use password reset email",
        body: passwordResetRequestSchema,
      },
    },
    async (request, reply) => {
      if (!await isTransactionalEmailReady(server)) {
        return sendApiError(reply, request.id, 503, "email_delivery_not_configured", "Email delivery is not configured");
      }
      const user = await server.prisma.user.findUnique({
        where: { email: request.body.email },
        select: { id: true, email: true, emailVerifiedAt: true },
      });
      if (!user || !user.emailVerifiedAt) {
        return reply.code(202).send({ status: "requested" });
      }
      const token = createOpaqueToken();
      const tokenHash = digestToken(token);
      await server.prisma.$transaction(async (transaction) => {
        await createEmailToken(transaction, {
          userId: user.id,
          purpose: "PASSWORD_RESET",
          tokenHash,
          expiresAt: new Date(Date.now() + 60 * 60_000),
        });
        await queueTransactionalEmail(server, transaction, {
          recipient: user.email,
          templateId: "password_reset",
          values: { actionUrl: buildEmailActionUrl(server, "/password-reset", token) },
          idempotencyKey: `reset:${tokenHash}`,
          createdById: user.id,
        });
      });
      return reply.code(202).send({ status: "requested" });
    },
  );

  app.post(
    "/password-reset/confirm",
    {
      preHandler: createRateLimit(10, 60_000),
      schema: {
        tags: ["Authentication"],
        summary: "Consume a reset token and set a new password",
        body: passwordResetSchema,
      },
    },
    async (request, reply) => {
      const tokenHash = digestToken(request.body.token);
      const passwordHash = await hashPassword(request.body.newPassword);
      const now = new Date();
      let reset: { readonly id: string; readonly email: string } | null;
      try {
        reset = await server.prisma.$transaction(async (transaction) => {
        const token = await transaction.emailToken.findUnique({
          where: { tokenHash },
          select: { id: true, userId: true, purpose: true, expiresAt: true, consumedAt: true },
        });
        if (
          !token ||
          token.purpose !== "PASSWORD_RESET" ||
          token.consumedAt ||
          token.expiresAt <= now
        ) return null;
        const credential = await transaction.mfaCredential.findUnique({
          where: { userId: token.userId },
        });
        let recoveryCodeId: string | null = null;
        if (credential?.enabled) {
          let valid = false;
          if (request.body.mfaCode) {
            try {
              valid = verifyTotp(decryptMfaSecret(server, credential), request.body.mfaCode);
            } catch {
              valid = false;
            }
          } else if (request.body.recoveryCode) {
            const recovery = await transaction.recoveryCode.findUnique({
              where: { codeHash: recoveryCodeHash(request.body.recoveryCode) },
            });
            if (recovery && recovery.userId === token.userId && !recovery.usedAt && !recovery.revokedAt) {
              recoveryCodeId = recovery.id;
              valid = true;
            }
          }
          if (!valid) {
            await recordAudit(transaction, {
              actorId: token.userId,
              action: "auth.password_reset_factor_failed",
              resourceType: "user",
              resourceId: token.userId,
              requestId: request.id,
            });
            return null;
          }
        }
        const consumed = await transaction.emailToken.updateMany({
          where: {
            id: token.id,
            purpose: "PASSWORD_RESET",
            consumedAt: null,
            expiresAt: { gt: now },
          },
          data: { consumedAt: now },
        });
        if (consumed.count !== 1) return null;
        if (recoveryCodeId) {
          const consumedRecovery = await transaction.recoveryCode.updateMany({
            where: { id: recoveryCodeId, userId: token.userId, usedAt: null, revokedAt: null },
            data: { usedAt: now },
          });
          if (consumedRecovery.count !== 1) throw new RecoveryCodeUnavailableError();
        }
        const user = await transaction.user.update({
          where: { id: token.userId },
          data: { passwordHash },
          select: {
            id: true,
            email: true,
            mfaCredential: {
              select: {
                enabled: true,
                secretCiphertext: true,
                secretIv: true,
                secretTag: true,
                keyVersion: true,
              },
            },
          },
        });
        const revokedSessions = await transaction.refreshToken.updateMany({
          where: { userId: user.id, revokedAt: null },
          data: { revokedAt: now },
        });
        if (revokedSessions.count > 0) {
          await recordAudit(transaction, {
            actorId: user.id,
            action: "auth.sessions.revoked_password_reset",
            resourceType: "user",
            resourceId: user.id,
            requestId: request.id,
            metadata: { revokedCount: revokedSessions.count },
          });
        }
        await recordAudit(transaction, {
          actorId: user.id,
          action: "auth.password_reset",
          resourceType: "user",
          resourceId: user.id,
          requestId: request.id,
        });
        if (recoveryCodeId) {
          await recordAudit(transaction, {
            actorId: user.id,
            action: "auth.recovery_code.used",
            resourceType: "user",
            resourceId: user.id,
            requestId: request.id,
          });
        }
        return user;
        });
      } catch (error) {
        if (!(error instanceof RecoveryCodeUnavailableError)) throw error;
        return sendApiError(reply, request.id, 400, "invalid_reset_token", "Password reset token is invalid or expired");
      }
      if (!reset) {
        return sendApiError(reply, request.id, 400, "invalid_reset_token", "Password reset token is invalid or expired");
      }
      let notificationQueued = false;
      if (await isTransactionalEmailReady(server)) {
        try {
          await server.prisma.$transaction(async (transaction) => {
            await queueTransactionalEmail(server, transaction, {
              recipient: reset.email,
              templateId: "security_notification",
              values: server.appConfig.webUrl
                ? { actionUrl: server.appConfig.webUrl }
                : {},
              idempotencyKey: `password-changed:${tokenHash}`,
              createdById: reset.id,
            });
          });
          notificationQueued = true;
        } catch (error) {
          server.log.warn({
            errorType: error instanceof Error ? error.name : "UnknownError",
          }, "Password reset completed but the security notification could not be queued");
        }
      }
      return reply.send({ status: "password_reset", notificationQueued });
    },
  );

  app.post(
    "/email-change/request",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Authentication"],
        summary: "Request email-change verification at the new address",
        body: emailChangeRequestSchema,
      },
    },
    async (request, reply) => {
      if (request.auth?.kind !== "session") {
        return sendApiError(reply, request.id, 401, "session_required", "A user session is required");
      }
      if (!await isTransactionalEmailReady(server)) {
        return sendApiError(reply, request.id, 503, "email_delivery_not_configured", "Email delivery is not configured");
      }
      const user = await server.prisma.user.findUnique({
        where: { id: request.auth.userId },
        select: { id: true, email: true, passwordHash: true },
      });
      if (!user || !await verifyPassword(user.passwordHash, request.body.password)) {
        return sendApiError(reply, request.id, 401, "invalid_credentials", "Current password is incorrect");
      }
      if (request.body.newEmail === user.email) {
        return sendApiError(reply, request.id, 400, "email_unchanged", "The new email address must be different");
      }
      const existing = await server.prisma.user.findUnique({
        where: { email: request.body.newEmail },
        select: { id: true },
      });
      if (existing) {
        return sendApiError(reply, request.id, 409, "email_exists", "An account with this email already exists");
      }
      const token = createOpaqueToken();
      const tokenHash = digestToken(token);
      try {
        await server.prisma.$transaction(async (transaction) => {
          await createEmailToken(transaction, {
            userId: user.id,
            purpose: "EMAIL_CHANGE",
            tokenHash,
            targetEmail: request.body.newEmail,
            expiresAt: new Date(Date.now() + 60 * 60_000),
          });
          await queueTransactionalEmail(server, transaction, {
            recipient: request.body.newEmail,
            templateId: "email_change_verification",
            values: { actionUrl: buildEmailActionUrl(server, "/verify-email-change", token) },
            idempotencyKey: `email-change:${tokenHash}`,
            createdById: user.id,
          });
          await recordAudit(transaction, {
            actorId: user.id,
            action: "auth.email_change_requested",
            resourceType: "user",
            resourceId: user.id,
            requestId: request.id,
          });
        });
      } catch (error) {
        if (error instanceof TransactionalEmailUnavailableError) {
          return sendApiError(reply, request.id, 503, "email_delivery_not_configured", "Email delivery is not configured");
        }
        throw error;
      }
      return reply.code(202).send({ status: "verification_requested" });
    },
  );

  app.post(
    "/email-change/confirm",
    {
      preHandler: createRateLimit(10, 60_000),
      schema: {
        tags: ["Authentication"],
        summary: "Verify and apply a pending email change",
        body: opaqueTokenSchema,
      },
    },
    async (request, reply) => {
      const tokenHash = digestToken(request.body.token);
      const now = new Date();
      let changedAccount: { readonly userId: string; readonly oldEmail: string } | null;
      try {
        changedAccount = await server.prisma.$transaction(async (transaction) => {
          const token = await transaction.emailToken.findUnique({
            where: { tokenHash },
            select: {
              id: true,
              userId: true,
              purpose: true,
              targetEmail: true,
              expiresAt: true,
              consumedAt: true,
            },
          });
          if (
            !token ||
            token.purpose !== "EMAIL_CHANGE" ||
            token.consumedAt ||
            token.expiresAt <= now ||
            !token.targetEmail
          ) return null;
          const current = await transaction.user.findUnique({
            where: { id: token.userId },
            select: { id: true, email: true },
          });
          if (!current) return null;
          const consumed = await transaction.emailToken.updateMany({
            where: {
              id: token.id,
              purpose: "EMAIL_CHANGE",
              consumedAt: null,
              expiresAt: { gt: now },
            },
            data: { consumedAt: now },
          });
          if (consumed.count !== 1) return null;
          await transaction.user.update({
            where: { id: current.id },
            data: { email: token.targetEmail, emailVerifiedAt: now },
          });
          await transaction.refreshToken.updateMany({
            where: { userId: current.id, revokedAt: null },
            data: { revokedAt: now },
          });
          await recordAudit(transaction, {
            actorId: current.id,
            action: "auth.email_changed",
            resourceType: "user",
            resourceId: current.id,
            requestId: request.id,
          });
          return { userId: current.id, oldEmail: current.email };
        });
      } catch (error) {
        if (
          error instanceof Prisma.PrismaClientKnownRequestError &&
          error.code === "P2002"
        ) {
          return sendApiError(reply, request.id, 409, "email_exists", "An account with this email already exists");
        }
        throw error;
      }
      if (!changedAccount) {
        return sendApiError(reply, request.id, 400, "invalid_email_change_token", "Email-change token is invalid or expired");
      }
      let notificationQueued = false;
      if (await isTransactionalEmailReady(server)) {
        try {
          await server.prisma.$transaction(async (transaction) => {
            await queueTransactionalEmail(server, transaction, {
              recipient: changedAccount.oldEmail,
              templateId: "security_notification",
              idempotencyKey: `email-changed:${tokenHash}`,
              createdById: changedAccount.userId,
            });
          });
          notificationQueued = true;
        } catch (error) {
          server.log.warn({
            errorType: error instanceof Error ? error.name : "UnknownError",
          }, "Email change completed but its security notification could not be queued");
        }
      }
      clearAuthCookies(reply);
      return reply.send({ status: "email_changed", notificationQueued });
    },
  );

  app.post(
    "/refresh",
    {
      preHandler: createRateLimit(30, 60_000),
      schema: {
        tags: ["Authentication"],
        summary: "Rotate a refresh token",
        response: { 200: z.object({ status: z.literal("refreshed") }) },
      },
    },
    async (request, reply) => {
      const rawToken = request.cookies.novaedge_refresh;
      if (!rawToken) {
        clearAuthCookies(reply);
        return sendApiError(reply, request.id, 401, "invalid_refresh", "Refresh token is invalid");
      }

      const tokenHash = digestToken(rawToken);
      const current = await server.prisma.refreshToken.findUnique({
        where: { tokenHash },
        select: {
          id: true,
          userId: true,
          familyId: true,
          expiresAt: true,
          revokedAt: true,
        },
      });
      if (!current) {
        clearAuthCookies(reply);
        return sendApiError(reply, request.id, 401, "invalid_refresh", "Refresh token is invalid");
      }

      if (current.revokedAt) {
        await server.prisma.refreshToken.updateMany({
          where: { familyId: current.familyId, revokedAt: null },
          data: { revokedAt: new Date() },
        });
        clearAuthCookies(reply);
        return sendApiError(reply, request.id, 401, "refresh_reuse", "Refresh token has been revoked");
      }
      if (current.expiresAt.getTime() <= Date.now()) {
        await server.prisma.refreshToken.updateMany({
          where: { id: current.id, revokedAt: null },
          data: { revokedAt: new Date() },
        });
        clearAuthCookies(reply);
        return sendApiError(reply, request.id, 401, "invalid_refresh", "Refresh token is invalid");
      }

      const nextToken = createOpaqueToken();
      const nextId = createTokenId();
      const now = new Date();
      try {
        await server.prisma.$transaction(async (transaction) => {
          await transaction.refreshToken.create({
            data: {
              id: nextId,
              userId: current.userId,
              familyId: current.familyId,
              tokenHash: digestToken(nextToken),
              expiresAt: new Date(now.getTime() + REFRESH_TOKEN_TTL_SECONDS * 1000),
              lastActiveAt: now,
              ipAddress: request.ip,
              userAgent: typeof request.headers["user-agent"] === "string"
                ? request.headers["user-agent"].slice(0, 512)
                : null,
            },
          });
          const consumed = await transaction.refreshToken.updateMany({
            where: { id: current.id, revokedAt: null, expiresAt: { gt: now } },
            data: { revokedAt: now, replacedByTokenId: nextId },
          });
          if (consumed.count !== 1) {
            throw new Error("Refresh token was already consumed");
          }
          await recordAudit(transaction, {
            actorId: current.userId,
            action: "auth.refresh",
            resourceType: "session",
            resourceId: current.familyId,
            requestId: request.id,
          });
        });
      } catch (error) {
        if (error instanceof Error && error.message === "Refresh token was already consumed") {
          await server.prisma.refreshToken.updateMany({
            where: { familyId: current.familyId, revokedAt: null },
            data: { revokedAt: new Date() },
          });
          clearAuthCookies(reply);
          return sendApiError(reply, request.id, 401, "refresh_reuse", "Refresh token has been revoked");
        }
        throw error;
      }

      setAuthCookies(
        reply,
        createAccessToken(server, current.userId, current.familyId),
        nextToken,
        server.appConfig,
      );
      return reply.send({ status: "refreshed" });
    },
  );

  app.post(
    "/logout",
    {
      schema: {
        tags: ["Authentication"],
        summary: "Revoke the current refresh-token family",
        response: { 204: z.null() },
      },
    },
    async (request, reply) => {
      const rawToken = request.cookies.novaedge_refresh;
      const refreshToken = rawToken
        ? await server.prisma.refreshToken.findUnique({
          where: { tokenHash: digestToken(rawToken) },
          select: { userId: true, familyId: true },
        })
        : null;
      const auth = await resolveAuthentication(server, request);
      const familyId =
        refreshToken?.familyId ??
        (auth?.kind === "session" ? auth.familyId : null);
      const userId =
        refreshToken?.userId ??
        (auth?.kind === "session" ? auth.userId : null);
      if (familyId && userId) {
        await server.prisma.$transaction(async (transaction) => {
          const revoked = await transaction.refreshToken.updateMany({
            where: { familyId, revokedAt: null },
            data: { revokedAt: new Date() },
          });
          if (revoked.count > 0) {
            await recordAudit(transaction, {
              actorId: userId,
              action: "auth.logout",
              resourceType: "session",
              resourceId: familyId,
              requestId: request.id,
            });
          }
        });
      }
      clearAuthCookies(reply);
      return reply.code(204).send(null);
    },
  );

  app.get(
    "/me",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Authentication"],
        summary: "Read the current user's safe profile",
        response: { 200: z.object({ user: z.object({ id: z.uuid(), email: z.email(), createdAt: z.iso.datetime() }) }) },
      },
    },
    async (request, reply) => {
      const userId = request.auth?.kind === "session" ? request.auth.userId : null;
      if (!userId) {
        return sendApiError(reply, request.id, 401, "unauthorized", "Authentication required");
      }
      const user = await server.prisma.user.findUnique({
        where: { id: userId },
        select: { id: true, email: true, createdAt: true },
      });
      if (!user) {
        return sendApiError(reply, request.id, 401, "unauthorized", "Authentication required");
      }
      return reply.send({ user: { ...user, createdAt: user.createdAt.toISOString() } });
    },
  );
}
