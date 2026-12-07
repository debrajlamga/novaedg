import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { ACCESS_COOKIE, digestToken, safeDigestEquals } from "./security.js";
import type { AuthContext } from "./types.js";
import { sendApiError } from "./common.js";

function isApiKeyCredential(value: string): boolean {
  return value.startsWith("nx_live_");
}

async function authenticateApiKey(
  server: FastifyInstance,
  credential: string,
): Promise<AuthContext | null> {
  const match = /^nx_live_([0-9a-f-]{36})\.([A-Za-z0-9_-]{43})$/.exec(credential);
  if (!match) return null;

  const [, id, secret] = match;
  if (!id || !secret) return null;

  const key = await server.prisma.apiKey.findUnique({
    where: { id },
    select: {
      id: true,
      organizationId: true,
      createdById: true,
      keyHash: true,
      scopes: true,
      expiresAt: true,
      revokedAt: true,
    },
  });
  if (
    !key ||
    key.revokedAt ||
    (key.expiresAt && key.expiresAt.getTime() <= Date.now()) ||
    !safeDigestEquals(key.keyHash, digestToken(secret))
  ) {
    return null;
  }
  if (server.appConfig.emailVerificationRequired) {
    const user = await server.prisma.user.findFirst({
      where: { id: key.createdById, emailVerifiedAt: { not: null } },
      select: { id: true },
    });
    if (!user) return null;
  }

  const updated = await server.prisma.apiKey.updateMany({
    where: {
      id: key.id,
      keyHash: key.keyHash,
      revokedAt: null,
      OR: [{ expiresAt: null }, { expiresAt: { gt: new Date() } }],
    },
    data: { lastUsedAt: new Date() },
  });
  if (updated.count !== 1) return null;
  return {
    kind: "api-key",
    apiKeyId: key.id,
    userId: key.createdById,
    organizationId: key.organizationId,
    scopes: key.scopes,
  };
}

export async function resolveAuthentication(
  server: FastifyInstance,
  request: FastifyRequest,
): Promise<AuthContext | null> {
  const authorization = request.headers.authorization;
  if (authorization?.startsWith("Bearer ")) {
    const credential = authorization.slice("Bearer ".length);
    if (isApiKeyCredential(credential)) {
      return authenticateApiKey(server, credential);
    }
  }

  const accessToken = request.cookies[ACCESS_COOKIE];
  if (!accessToken) return null;

  let payload: { sub: string; sid: string; tokenType: string };
  try {
    payload = server.jwt.verify<{
      sub: string;
      sid: string;
      tokenType: string;
    }>(accessToken);
  } catch {
    return null;
  }

  if (payload.tokenType !== "access" || !payload.sub || !payload.sid) return null;
  const activeSession = await server.prisma.refreshToken.findFirst({
    where: {
      userId: payload.sub,
      familyId: payload.sid,
      revokedAt: null,
      expiresAt: { gt: new Date() },
      ...(server.appConfig.emailVerificationRequired
        ? { user: { is: { emailVerifiedAt: { not: null } } } }
        : {}),
    },
    select: { id: true },
  });
  if (!activeSession) return null;
  return { kind: "session", userId: payload.sub, familyId: payload.sid };
}

export async function requireAuthentication(
  request: FastifyRequest,
  reply: FastifyReply,
): Promise<void> {
  const auth = await resolveAuthentication(request.server, request);
  if (!auth) {
    sendApiError(reply, request.id, 401, "unauthorized", "Authentication required");
    return;
  }
  request.auth = auth;
}

export async function requireSession(
  request: FastifyRequest,
  reply: FastifyReply,
): Promise<void> {
  await requireAuthentication(request, reply);
  if (reply.sent) return;
  if (request.auth?.kind !== "session") {
    sendApiError(reply, request.id, 401, "session_required", "A user session is required");
  }
}

export function hasApiKeyScope(
  request: FastifyRequest,
  scope: string,
): boolean {
  return request.auth?.kind === "api-key" && request.auth.scopes.includes(scope);
}
