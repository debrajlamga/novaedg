import { createHash } from "node:crypto";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Prisma } from "./generated/prisma/client.js";

export function sendApiError(
  reply: FastifyReply,
  requestId: string,
  statusCode: number,
  code: string,
  message: string,
): FastifyReply {
  return reply.code(statusCode).send({
    error: { code, message, requestId },
  });
}

export interface AuditEntry {
  readonly actorId?: string | null;
  readonly organizationId?: string | null;
  readonly action: string;
  readonly resourceType: string;
  readonly resourceId?: string | null;
  readonly requestId: string;
  readonly metadata?: Prisma.InputJsonObject;
}

export async function recordAudit(
  database: Prisma.TransactionClient,
  entry: AuditEntry,
): Promise<void> {
  await database.auditLog.create({
    data: {
      actorId: entry.actorId ?? null,
      organizationId: entry.organizationId ?? null,
      action: entry.action,
      resourceType: entry.resourceType,
      resourceId: entry.resourceId ?? null,
      requestId: entry.requestId,
      ...(entry.metadata ? { metadata: entry.metadata } : {}),
    },
  });
}

export function createRateLimit(
  limit: number,
  windowMs: number,
): (request: FastifyRequest, reply: FastifyReply) => Promise<void> {
  let requestsSinceCleanup = 0;
  return async (request, reply) => {
    const now = new Date();
    const resetAt = new Date(now.getTime() + windowMs);
    const principalId =
      request.auth?.kind === "session"
        ? `session:${request.auth.userId}`
        :         request.auth?.kind === "api-key"
            ? `api-key:${request.auth.organizationId}:${request.auth.userId}`
          : "anonymous";
    const params = request.params as Record<string, unknown>;
    const resourceId =
      typeof params.id === "string" ? params.id : "";
    const bucketKey = createHash("sha256")
      .update(`${request.routeOptions.url}:${principalId}:${resourceId}:${request.ip}`)
      .digest("hex");
    const [bucket] = await request.server.prisma.$queryRaw<
      Array<{ count: number; resetAt: Date }>
    >`
      INSERT INTO "RateLimitBucket" ("key", "count", "resetAt", "updatedAt")
      VALUES (${bucketKey}, 1, ${resetAt}, ${now})
      ON CONFLICT ("key") DO UPDATE SET
        "count" = CASE
          WHEN "RateLimitBucket"."resetAt" <= ${now} THEN 1
          ELSE "RateLimitBucket"."count" + 1
        END,
        "resetAt" = CASE
          WHEN "RateLimitBucket"."resetAt" <= ${now} THEN ${resetAt}
          ELSE "RateLimitBucket"."resetAt"
        END,
        "updatedAt" = ${now}
      RETURNING "count", "resetAt"
    `;

    if (!bucket) {
      throw new Error("Rate-limit bucket was not returned by PostgreSQL");
    }
    const remaining = Math.max(0, limit - bucket.count);
    const resetAfter = Math.max(
      0,
      Math.ceil((bucket.resetAt.getTime() - now.getTime()) / 1000),
    );
    reply.header("RateLimit-Limit", String(limit));
    reply.header("RateLimit-Remaining", String(remaining));
    reply.header("RateLimit-Reset", String(resetAfter));

    requestsSinceCleanup += 1;
    if (requestsSinceCleanup >= 100) {
      requestsSinceCleanup = 0;
      await request.server.prisma.rateLimitBucket.deleteMany({
        where: { resetAt: { lt: new Date(now.getTime() - windowMs) } },
      });
    }

    if (bucket && bucket.count > limit) {
      reply.header("retry-after", String(Math.max(1, resetAfter)));
      sendApiError(reply, request.id, 429, "rate_limited", "Too many requests");
    }
  };
}

export function logSafeError(
  server: FastifyInstance,
  requestId: string,
  error: unknown,
): void {
  server.log.error({
    requestId,
    errorType: error instanceof Error ? error.name : "UnknownError",
    errorMessage:
      error instanceof Error
        ? error.message.slice(0, 300)
        : "Unknown server error",
  });
}
