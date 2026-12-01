import { randomUUID } from "node:crypto";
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

const registerSchema = z.object({
  email: z.email().max(320).transform((email) => email.trim().toLowerCase()),
  password: z.string().min(12).max(128),
});

const loginSchema = z.object({
  email: z.email().max(320).transform((email) => email.trim().toLowerCase()),
  password: z.string().min(1).max(128),
});

let missingUserPasswordHash: Promise<string> | undefined;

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

async function createRefreshToken(
  server: FastifyInstance,
  userId: string,
  familyId: string,
): Promise<{ id: string; token: string }> {
  const id = createTokenId();
  const token = createOpaqueToken();
  await server.prisma.refreshToken.create({
    data: {
      id,
      userId,
      familyId,
      tokenHash: digestToken(token),
      expiresAt: new Date(Date.now() + REFRESH_TOKEN_TTL_SECONDS * 1000),
    },
  });
  return { id, token };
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
        response: { 201: z.object({ user: z.object({ id: z.uuid(), email: z.email() }) }) },
      },
    },
    async (request, reply) => {
      const passwordHash = await hashPassword(request.body.password);
      const userId = randomUUID();
      const familyId = randomUUID();
      const refreshToken = createOpaqueToken();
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
          await transaction.refreshToken.create({
            data: {
              id: refreshId,
              userId,
              familyId,
              tokenHash: digestToken(refreshToken),
              expiresAt: new Date(Date.now() + REFRESH_TOKEN_TTL_SECONDS * 1000),
            },
          });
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

      setAuthCookies(
        reply,
        createAccessToken(server, user.id, familyId),
        refreshToken,
        server.appConfig,
      );
      return reply.code(201).send({ user });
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
        select: { id: true, email: true, passwordHash: true },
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
        return sendApiError(
          reply,
          request.id,
          401,
          "invalid_credentials",
          "Email or password is incorrect",
        );
      }

      const familyId = randomUUID();
      const refresh = await createRefreshToken(server, user.id, familyId);
      await recordAudit(server.prisma, {
        actorId: user.id,
        action: "auth.login",
        resourceType: "session",
        resourceId: familyId,
        requestId: request.id,
      });
      setAuthCookies(
        reply,
        createAccessToken(server, user.id, familyId),
        refresh.token,
        server.appConfig,
      );
      return reply.send({ user: { id: user.id, email: user.email } });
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
