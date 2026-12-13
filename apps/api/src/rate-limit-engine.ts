import { createHmac } from "node:crypto";
import type { PrismaClient } from "./generated/prisma/client.js";
import { normalizeFirewallNetwork } from "./firewall-ip.js";

export type RateLimitAlgorithm = "SLIDING_WINDOW" | "TOKEN_BUCKET";
export type RateLimitAction = "BLOCK" | "LOG";
export type RateLimitScope =
  | "SOURCE_IP"
  | "USER"
  | "API_KEY"
  | "ORGANIZATION"
  | "APPLICATION"
  | "HOSTNAME"
  | "ENDPOINT";

export interface RateLimitPolicyConfig {
  readonly id: string;
  readonly organizationId: string;
  readonly proxyApplicationId?: string | null;
  readonly hostname?: string | null;
  readonly endpointPattern?: string | null;
  readonly methods: readonly string[];
  readonly scopeTypes: readonly RateLimitScope[];
  readonly algorithm: RateLimitAlgorithm;
  readonly action: RateLimitAction;
  readonly priority: number;
  readonly version: number;
  readonly requestLimit?: number | null;
  readonly windowMs?: number | null;
  readonly bucketCapacity?: number | null;
  readonly refillPerSecond?: number | null;
}

export interface RateLimitDecision {
  readonly allowed: boolean;
  readonly limit: number;
  readonly remaining: number;
  readonly resetAt: Date;
  readonly retryAfterAt: Date;
  readonly scopeType: RateLimitScope;
}

export interface RateLimitIdentity {
  readonly sourceIp?: string;
  readonly userId?: string;
  readonly apiKeyId?: string;
  readonly organizationId: string;
  readonly applicationId?: string;
  readonly hostname?: string;
  readonly endpoint: string;
}

export interface RateLimitStorage {
  consume(
    policy: RateLimitPolicyConfig,
    key: string,
    now: Date,
  ): Promise<{ allowed: boolean; remaining: number; resetAt: Date; retryAfterAt: Date; limit: number }>;
  maybeCleanup?(now: Date, maximumAgeMs: number): Promise<void>;
}

export async function evaluateRateLimit(
  policy: RateLimitPolicyConfig,
  identity: RateLimitIdentity,
  secret: string,
  storage: RateLimitStorage,
  now = new Date(),
): Promise<RateLimitDecision | null> {
  const derived = deriveRateLimitKey(policy, identity, secret);
  if (!derived) return null;
  const result = await storage.consume(policy, derived.key, now);
  return { ...result, scopeType: derived.scopeType };
}

function normalizeSourceIpForKey(sourceIp: string): string {
  try {
    return normalizeFirewallNetwork(sourceIp).value;
  } catch {
    return sourceIp.trim().toLowerCase();
  }
}

export function deriveRateLimitKey(
  policy: RateLimitPolicyConfig,
  identity: RateLimitIdentity,
  secret: string,
): { key: string; scopeType: RateLimitScope } | null {
  const values: string[] = [];
  const orderedScopes = [...new Set(policy.scopeTypes)].sort();
  for (const scope of orderedScopes) {
    let value: string | undefined;
    switch (scope) {
      case "SOURCE_IP": value = identity.sourceIp === undefined ? undefined : normalizeSourceIpForKey(identity.sourceIp); break;
      case "USER": value = identity.userId; break;
      case "API_KEY": value = identity.apiKeyId; break;
      case "ORGANIZATION": value = identity.organizationId; break;
      case "APPLICATION": value = identity.applicationId; break;
      case "HOSTNAME": value = identity.hostname?.toLowerCase(); break;
      case "ENDPOINT": value = policy.endpointPattern ?? identity.endpoint; break;
    }
    if (!value) return null;
    values.push(`${scope}:${value.slice(0, 512)}`);
  }
  if (values.length === 0) return null;
  const scopeType = orderedScopes[0]!;
  const key = createHmac("sha256", secret)
    .update(`${policy.organizationId}:${policy.id}:${policy.version}:${values.join("\n")}`)
    .digest("hex");
  return { key, scopeType };
}

export function policyLimit(policy: RateLimitPolicyConfig): number {
  return policy.algorithm === "SLIDING_WINDOW"
    ? policy.requestLimit ?? 0
    : policy.bucketCapacity ?? 0;
}

export function normalizeRateLimitEventPath(value: string): string {
  const path = value.split("?", 1)[0]!.slice(0, 512);
  const secretSegments = new Set(["token", "reset", "password", "key", "secret", "credential"]);
  let previousWasSecretLabel = false;
  return path.split("/").map((segment) => {
    if (previousWasSecretLabel) {
      previousWasSecretLabel = false;
      return ":redacted";
    }
    if (secretSegments.has(segment.toLowerCase())) {
      previousWasSecretLabel = true;
      return segment;
    }
    if (
      /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(segment) ||
      /^[A-Za-z0-9._~-]{24,}$/.test(segment) ||
      /^\d{6,}$/.test(segment) ||
      segment.includes("@")
    ) return ":id";
    return segment;
  }).join("/");
}

export class PostgresRateLimitStorage implements RateLimitStorage {
  #cleanupCalls = 0;

  constructor(private readonly database: PrismaClient) {}

  async consume(
    policy: RateLimitPolicyConfig,
    key: string,
    _now: Date,
  ): Promise<{ allowed: boolean; remaining: number; resetAt: Date; retryAfterAt: Date; limit: number }> {
    if (!(await this.#registerIdentity(policy, key))) {
      throw new Error("rate_limit_identity_capacity_exceeded");
    }
    if (policy.algorithm === "SLIDING_WINDOW") return this.#consumeSliding(policy, key);
    return this.#consumeTokenBucket(policy, key);
  }

  async #registerIdentity(policy: RateLimitPolicyConfig, key: string): Promise<boolean> {
    const lifetimeMs = policy.algorithm === "SLIDING_WINDOW"
      ? policy.windowMs!
      : Math.ceil(policy.bucketCapacity! / policy.refillPerSecond! * 2_000);
    return this.database.$transaction(async (transaction) => {
      const [existing] = await transaction.$queryRaw<Array<{ key: string }>>`
        SELECT "key" FROM "RateLimitIdentityKey"
        WHERE "key" = ${key} AND "expiresAt" > clock_timestamp()
        FOR UPDATE
      `;
      if (existing) {
        await transaction.$executeRaw`
          UPDATE "RateLimitIdentityKey"
          SET "expiresAt" = GREATEST("expiresAt",
            clock_timestamp() + (${lifetimeMs} * INTERVAL '1 millisecond'))
          WHERE "key" = ${key}
        `;
        return true;
      }

      await transaction.$queryRaw<Array<{ locked: string }>>`
        SELECT pg_advisory_xact_lock(hashtextextended(${"rate-limit-policy:" + policy.id}, 0))::text AS "locked"
      `;
      const [afterLock] = await transaction.$queryRaw<Array<{ key: string }>>`
        SELECT "key" FROM "RateLimitIdentityKey"
        WHERE "key" = ${key}
        FOR UPDATE
      `;
      if (afterLock) {
        await transaction.$executeRaw`
          UPDATE "RateLimitIdentityKey"
          SET "expiresAt" = GREATEST("expiresAt",
            clock_timestamp() + (${lifetimeMs} * INTERVAL '1 millisecond'))
          WHERE "key" = ${key}
        `;
        return true;
      }
      const [count] = await transaction.$queryRaw<Array<{ count: bigint }>>`
        SELECT COUNT(*)::bigint AS "count"
        FROM "RateLimitIdentityKey"
        WHERE "policyId" = ${policy.id} AND "expiresAt" > clock_timestamp()
      `;
      if (Number(count?.count ?? 0n) >= 5_000) return false;
      await transaction.$executeRaw`
        INSERT INTO "RateLimitIdentityKey" ("key", "policyId", "expiresAt")
        VALUES (${key}, ${policy.id},
          clock_timestamp() + (${lifetimeMs} * INTERVAL '1 millisecond'))
      `;
      return true;
    });
  }

  async #consumeSliding(
    policy: RateLimitPolicyConfig,
    key: string,
  ): Promise<{ allowed: boolean; remaining: number; resetAt: Date; retryAfterAt: Date; limit: number }> {
    const limit = policy.requestLimit!;
    const windowMs = policy.windowMs!;
    return this.database.$transaction(async (transaction) => {
      await transaction.$queryRaw<Array<{ locked: string }>>`
        SELECT pg_advisory_xact_lock(hashtextextended(${key}, 0))::text AS "locked"
      `;
      const [row] = await transaction.$queryRaw<Array<{ count: bigint; firstAt: Date | null; dbNow: Date }>>`
        SELECT COUNT(*)::bigint AS "count", MIN("createdAt") AS "firstAt", clock_timestamp() AS "dbNow"
        FROM "RateLimitHit"
        WHERE "key" = ${key}
          AND "createdAt" > clock_timestamp() - (${windowMs} * INTERVAL '1 millisecond')
      `;
      const count = Number(row?.count ?? 0n);
      if (count < limit) {
        await transaction.$executeRaw`
          INSERT INTO "RateLimitHit" ("key", "createdAt") VALUES (${key}, clock_timestamp())
        `;
      }
      const firstAt = row?.firstAt ?? row?.dbNow ?? new Date();
      return {
        allowed: count < limit,
        remaining: Math.max(0, limit - count - 1),
        resetAt: new Date(firstAt.getTime() + windowMs),
        retryAfterAt: new Date(firstAt.getTime() + windowMs),
        limit,
      };
    });
  }

  async #consumeTokenBucket(
    policy: RateLimitPolicyConfig,
    key: string,
  ): Promise<{ allowed: boolean; remaining: number; resetAt: Date; retryAfterAt: Date; limit: number }> {
    const capacity = policy.bucketCapacity!;
    const refill = policy.refillPerSecond!;
    const [row] = await this.database.$queryRaw<Array<{
      allowed: boolean;
      remaining: number;
      resetAt: Date;
      retryAfterAt: Date;
    }>>`
      INSERT INTO "RateLimitTokenBucket" ("key", "tokens", "allowed", "updatedAt", "expiresAt")
      VALUES (${key}, GREATEST(0, ${capacity} - 1), TRUE, clock_timestamp(),
        clock_timestamp() + (${Math.ceil(capacity / refill * 2000)} * INTERVAL '1 millisecond'))
      ON CONFLICT ("key") DO UPDATE SET
        "allowed" = ("RateLimitTokenBucket"."tokens" +
          GREATEST(0, EXTRACT(EPOCH FROM (clock_timestamp() - "RateLimitTokenBucket"."updatedAt"))) * ${refill}) >= 1,
        "tokens" = CASE
          WHEN ("RateLimitTokenBucket"."tokens" +
            GREATEST(0, EXTRACT(EPOCH FROM (clock_timestamp() - "RateLimitTokenBucket"."updatedAt"))) * ${refill}) >= 1
          THEN LEAST(${capacity},
            "RateLimitTokenBucket"."tokens" +
            GREATEST(0, EXTRACT(EPOCH FROM (clock_timestamp() - "RateLimitTokenBucket"."updatedAt"))) * ${refill} - 1)
          ELSE LEAST(${capacity},
            "RateLimitTokenBucket"."tokens" +
            GREATEST(0, EXTRACT(EPOCH FROM (clock_timestamp() - "RateLimitTokenBucket"."updatedAt"))) * ${refill})
        END,
        "updatedAt" = clock_timestamp(),
        "expiresAt" = clock_timestamp() + (${Math.ceil(capacity / refill * 2000)} * INTERVAL '1 millisecond')
      RETURNING
        "allowed",
        FLOOR("tokens")::integer AS "remaining",
        clock_timestamp() + CEIL(GREATEST(0, ${capacity} - "tokens") / ${refill} * 1000)
          * INTERVAL '1 millisecond' AS "resetAt",
        clock_timestamp() + CASE WHEN "allowed" THEN 0
          ELSE CEIL((1 - "tokens") / ${refill} * 1000) END
          * INTERVAL '1 millisecond' AS "retryAfterAt"
    `;
    if (!row) throw new Error("Token bucket state was not returned by PostgreSQL");
    const allowed = row.allowed;
    return {
      allowed,
      remaining: Math.max(0, row.remaining),
      resetAt: row.resetAt,
      retryAfterAt: row.retryAfterAt,
      limit: capacity,
    };
  }

  async cleanup(now: Date, maximumAgeMs: number): Promise<number> {
    void now;
    const deleted = await this.database.$executeRaw`
      WITH expired AS (
        SELECT "id" FROM "RateLimitHit"
        WHERE "createdAt" < clock_timestamp() - (${maximumAgeMs} * INTERVAL '1 millisecond')
        ORDER BY "createdAt"
        LIMIT 5000
      )
      DELETE FROM "RateLimitHit" WHERE "id" IN (SELECT "id" FROM expired)
    `;
    await this.database.$executeRaw`
      WITH expired AS (
        SELECT "key" FROM "RateLimitTokenBucket"
        WHERE "expiresAt" < clock_timestamp()
        ORDER BY "expiresAt"
        LIMIT 5000
      )
      DELETE FROM "RateLimitTokenBucket" WHERE "key" IN (SELECT "key" FROM expired)
    `;
    await this.database.$executeRaw`
      WITH expired AS (
        SELECT "key" FROM "RateLimitIdentityKey"
        WHERE "expiresAt" < clock_timestamp()
        ORDER BY "expiresAt"
        LIMIT 5000
      )
      DELETE FROM "RateLimitIdentityKey" WHERE "key" IN (SELECT "key" FROM expired)
    `;
    await this.database.$executeRaw`
      WITH expired AS (
        SELECT "id" FROM "RateLimitEvent"
        WHERE "createdAt" < clock_timestamp() - INTERVAL '90 days'
        ORDER BY "createdAt"
        LIMIT 5000
      )
      DELETE FROM "RateLimitEvent" WHERE "id" IN (SELECT "id" FROM expired)
    `;
    return deleted;
  }

  async maybeCleanup(now: Date, maximumAgeMs: number): Promise<void> {
    this.#cleanupCalls += 1;
    if (this.#cleanupCalls % 1_000 === 0) await this.cleanup(now, maximumAgeMs);
  }
}
