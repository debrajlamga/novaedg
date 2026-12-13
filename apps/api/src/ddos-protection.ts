import { createHmac } from "node:crypto";
import type { Prisma, PrismaClient } from "./generated/prisma/client.js";
import type { ProxyRouteDdosProtection } from "./proxy-config.js";
import { normalizeFirewallNetwork } from "./firewall-ip.js";

const trafficBucketMs = 10_000;
const maximumTrackedMitigations = 5_000;
const eventRetentionMs = 30 * 24 * 60 * 60 * 1_000;
const maximumBaselineWindows = 12;
const sourceSketchSize = 256;
const defaultBaselineMinimumRequests = 50;

const methodCounterFields = {
  GET: "getRequests",
  HEAD: "headRequests",
  POST: "postRequests",
  PUT: "putRequests",
  PATCH: "patchRequests",
  DELETE: "deleteRequests",
  OPTIONS: "optionsRequests",
  OTHER: "otherMethodRequests",
} as const;

type MethodCounterField = typeof methodCounterFields[keyof typeof methodCounterFields];
type MethodCounts = Record<keyof typeof methodCounterFields, number>;
type DdosEventCategory =
  | "HTTP_FLOOD"
  | "REQUEST_BURST"
  | "EXPENSIVE_ENDPOINT_FLOOD"
  | "MITIGATION_ACTIVE"
  | "SLOW_REQUEST"
  | "SUSPICIOUS_USER_AGENT"
  | "SUSPICIOUS_HEADERS"
  | "ABNORMAL_METHOD_DISTRIBUTION"
  | "SOURCE_CONCENTRATION";

export interface DdosRequestObservation {
  readonly sourceIp: string;
  readonly normalizedPath: string;
  readonly incomingBytes: number;
  readonly correlationId: string;
  readonly method?: string;
  readonly userAgent?: string;
  readonly headerNames?: readonly string[];
  readonly now?: Date;
}

export interface DdosDecision {
  readonly action: "ALLOW" | "LOG" | "THROTTLE" | "BLOCK";
  readonly category?: DdosEventCategory;
  readonly confidence?: number;
  readonly observedRequests?: number;
  readonly baselineRequests?: number;
  readonly retryAfterSeconds?: number;
}

export interface DdosProtectionStorage {
  inspect(
    policy: ProxyRouteDdosProtection,
    observation: DdosRequestObservation,
  ): Promise<DdosDecision>;
  recordSlowRequest?(
    policy: ProxyRouteDdosProtection,
    observation: {
      readonly sourceIp: string;
      readonly correlationId: string;
      readonly durationMs: number;
      readonly now?: Date;
    },
  ): Promise<DdosDecision>;
  recordRequestBytes?(
    policy: ProxyRouteDdosProtection,
    bucketAt: Date,
    bytes: number,
  ): Promise<void>;
  recordOriginOverload?(
    policy: ProxyRouteDdosProtection,
    observation: {
      readonly originId: string | null;
      readonly correlationId: string;
      readonly now?: Date;
    },
  ): Promise<void>;
  maybeCleanup?(now: Date): Promise<void>;
}

export function normalizeDdosSourceIp(sourceIp: string): string {
  try {
    return normalizeFirewallNetwork(sourceIp).value;
  } catch {
    return sourceIp.trim().toLowerCase();
  }
}

function ddosSourceKey(
  identitySecret: string,
  policy: ProxyRouteDdosProtection,
  sourceIp: string,
): string {
  return createHmac("sha256", identitySecret)
    .update("novaedge:ddos:v1\0")
    .update(policy.organizationId)
    .update("\0")
    .update(policy.id)
    .update("\0")
    .update(normalizeDdosSourceIp(sourceIp))
    .digest("hex");
}

function methodCounterField(method: string | undefined): MethodCounterField {
  const normalized = method?.toUpperCase();
  return normalized && Object.hasOwn(methodCounterFields, normalized)
    ? methodCounterFields[normalized as keyof typeof methodCounterFields]
    : methodCounterFields.OTHER;
}

function sumMethodCounts<T extends Record<MethodCounterField, bigint>>(
  buckets: readonly T[],
): MethodCounts {
  const counts: MethodCounts = {
    GET: 0,
    HEAD: 0,
    POST: 0,
    PUT: 0,
    PATCH: 0,
    DELETE: 0,
    OPTIONS: 0,
    OTHER: 0,
  };
  for (const [method, field] of Object.entries(methodCounterFields) as [
    keyof typeof methodCounterFields,
    MethodCounterField,
  ][]) {
    counts[method] = Number(buckets.reduce((sum, bucket) => sum + bucket[field], 0n));
  }
  return counts;
}

function sourceSketchCounts(values: readonly unknown[]): number[] {
  const counts = Array.from({ length: sourceSketchSize }, () => 0);
  for (const value of values) {
    if (typeof value !== "object" || value === null || Array.isArray(value)) continue;
    for (const [key, count] of Object.entries(value)) {
      const slot = Number(key);
      const parsed = Number(count);
      if (
        Number.isInteger(slot) &&
        slot >= 0 &&
        slot < sourceSketchSize &&
        Number.isSafeInteger(parsed) &&
        parsed > 0
      ) counts[slot] = (counts[slot] ?? 0) + parsed;
    }
  }
  return counts;
}

export function methodDistributionDeviationPercent(
  current: MethodCounts,
  baseline: MethodCounts,
  minimumSamples: number,
): number | undefined {
  const currentTotal = Object.values(current).reduce((sum, count) => sum + count, 0);
  const baselineTotal = Object.values(baseline).reduce((sum, count) => sum + count, 0);
  if (currentTotal < minimumSamples || baselineTotal < minimumSamples) return undefined;
  return Math.max(
    ...(Object.keys(methodCounterFields) as (keyof typeof methodCounterFields)[])
      .map((method) => {
      const currentShare = current[method] / currentTotal;
      const baselineShare = baseline[method] / baselineTotal;
        return Math.abs(currentShare - baselineShare) * 100;
      }),
  );
}

export function computeDdosThreshold(
  policy: Pick<
    ProxyRouteDdosProtection,
    "sensitivity" | "requestThreshold" | "baselineMultiplier" | "emergencyMode"
  >,
  baselineAverage: number,
): number {
  const sensitivityFactor =
    policy.sensitivity === "HIGH"
      ? 0.75
      : policy.sensitivity === "LOW"
        ? 1.5
        : 1;
  const configuredThreshold = policy.emergencyMode
    ? Math.max(10, Math.floor(policy.requestThreshold / 2))
    : policy.requestThreshold;
  return Math.max(
    configuredThreshold,
    Math.max(0, baselineAverage) * policy.baselineMultiplier * sensitivityFactor,
  );
}

export class PostgresDdosProtectionStorage implements DdosProtectionStorage {
  private nextCleanupAt = 0;

  constructor(
    private readonly prisma: PrismaClient,
    private readonly identitySecret: string,
  ) {
    if (identitySecret.length < 32) {
      throw new Error("DDoS identity secret must contain at least 32 characters");
    }
  }

  async inspect(
    policy: ProxyRouteDdosProtection,
    observation: DdosRequestObservation,
  ): Promise<DdosDecision> {
    const now = observation.now ?? new Date();
    const sourceKey = ddosSourceKey(this.identitySecret, policy, observation.sourceIp);
    const sourceSlot = Number.parseInt(sourceKey.slice(0, 4), 16) % sourceSketchSize;
    const bucketAt = new Date(
      Math.floor(now.getTime() / trafficBucketMs) * trafficBucketMs,
    );
    const windowStart = new Date(
      Math.floor(now.getTime() / 60_000) * 60_000,
    );
    const currentWindowStart = new Date(now.getTime() - policy.windowMs);
    const learningWindows = Math.max(
      1,
      Math.min(maximumBaselineWindows, policy.baselineLearningWindows ?? maximumBaselineWindows),
    );
    const baselineMinimumRequests =
      policy.baselineMinimumRequests ?? defaultBaselineMinimumRequests;
    const baselineStart = new Date(
      currentWindowStart.getTime() - policy.windowMs * learningWindows,
    );
    const methodField = methodCounterField(observation.method);
    const incomingBytes = Number.isSafeInteger(observation.incomingBytes) &&
      observation.incomingBytes > 0
      ? BigInt(observation.incomingBytes)
      : 0n;

    return this.prisma.$transaction(async (transaction) => {
      const expensiveRequest = policy.expensiveEndpointPrefixes.some((prefix) =>
        observation.normalizedPath === prefix ||
        observation.normalizedPath.startsWith(
          prefix.endsWith("/") ? prefix : `${prefix}/`,
        ),
      );
      await transaction.ddosTrafficBucket.upsert({
        where: {
          policyId_bucketAt: { policyId: policy.id, bucketAt },
        },
        create: {
          policyId: policy.id,
          bucketAt,
          requestCount: 1n,
          incomingBytes,
          expensiveRequestCount: expensiveRequest ? 1n : 0n,
          [methodField]: 1n,
        },
        update: {
          requestCount: { increment: 1n },
          incomingBytes: { increment: incomingBytes },
          ...(expensiveRequest
            ? { expensiveRequestCount: { increment: 1n } }
            : {}),
          [methodField]: { increment: 1n },
        },
      });
      await transaction.$executeRaw`
        UPDATE "DdosTrafficBucket"
        SET "sourceSketch" = jsonb_set(
          "sourceSketch",
          ARRAY[${String(sourceSlot)}],
          to_jsonb(COALESCE(("sourceSketch" ->> ${String(sourceSlot)})::bigint, 0) + 1),
          true
        )
        WHERE "policyId" = ${policy.id}::uuid AND "bucketAt" = ${bucketAt}
      `;

      const activeMitigation = await transaction.ddosMitigation.findFirst({
        where: {
          policyId: policy.id,
          hostname: policy.hostname,
          sourceKey,
          expiresAt: { gt: now },
        },
        select: { action: true, expiresAt: true },
      });
      if (activeMitigation) {
        const activeAction = activeMitigation.action === "THROTTLE"
          ? "THROTTLE"
          : "BLOCK";
        await this.recordEvent(transaction, policy, {
          category: "MITIGATION_ACTIVE",
          action: activeAction,
          confidence: 100,
          observedRequests: 1n,
          baselineRequests: 0n,
          correlationId: observation.correlationId,
          windowStart,
          mitigationExpiresAt: activeMitigation.expiresAt,
          now,
        });
        return {
          action: activeAction,
          category: "MITIGATION_ACTIVE",
          confidence: 100,
          retryAfterSeconds: Math.max(
            1,
            Math.ceil((activeMitigation.expiresAt.getTime() - now.getTime()) / 1_000),
          ),
        };
      }

      const currentBuckets = await transaction.ddosTrafficBucket.findMany({
        where: {
          policyId: policy.id,
          bucketAt: { gte: currentWindowStart, lte: bucketAt },
        },
        orderBy: { bucketAt: "desc" },
        take: Math.ceil(policy.windowMs / trafficBucketMs) + 1,
        select: {
          requestCount: true,
          expensiveRequestCount: true,
          sourceSketch: true,
          getRequests: true,
          headRequests: true,
          postRequests: true,
          putRequests: true,
          patchRequests: true,
          deleteRequests: true,
          optionsRequests: true,
          otherMethodRequests: true,
        },
      });
      const observedRequests = currentBuckets.reduce(
        (sum, bucket) => sum + bucket.requestCount,
        0n,
      );
      const observedExpensiveRequests = currentBuckets.reduce(
        (sum, bucket) => sum + bucket.expensiveRequestCount,
        0n,
      );
      const baselineBuckets = await transaction.ddosTrafficBucket.findMany({
        where: {
          policyId: policy.id,
          bucketAt: { gte: baselineStart, lt: currentWindowStart },
        },
        orderBy: { bucketAt: "desc" },
        take: learningWindows * (policy.windowMs / trafficBucketMs),
        select: {
          bucketAt: true,
          requestCount: true,
          expensiveRequestCount: true,
          sourceSketch: true,
          getRequests: true,
          headRequests: true,
          postRequests: true,
          putRequests: true,
          patchRequests: true,
          deleteRequests: true,
          optionsRequests: true,
          otherMethodRequests: true,
        },
      });
      const recentDetectionWindows = await transaction.ddosProtectionEvent.findMany({
        where: {
          policyId: policy.id,
          lastSeenAt: { gte: baselineStart, lt: currentWindowStart },
        },
        select: { windowStart: true },
      });
      const excludedBaselineMinutes = new Set(
        recentDetectionWindows.map((event) =>
          Math.floor(event.windowStart.getTime() / 60_000),
        ),
      );
      const cleanBaselineBuckets = baselineBuckets.filter((bucket) =>
        !excludedBaselineMinutes.has(Math.floor(bucket.bucketAt.getTime() / 60_000)),
      );
      const baselineTotal = cleanBaselineBuckets.reduce(
        (sum, bucket) => sum + bucket.requestCount,
        0n,
      );
      const baselineAverage = baselineTotal >= BigInt(baselineMinimumRequests)
        ? Number(baselineTotal) / learningWindows
        : 0;
      const baselineExpensiveAverage = Number(
        cleanBaselineBuckets.reduce(
          (sum, bucket) => sum + bucket.expensiveRequestCount,
          0n,
        ),
      ) / learningWindows;
      const threshold = computeDdosThreshold(policy, baselineAverage);
      const expensiveThreshold = computeDdosThreshold({
        ...policy,
        requestThreshold: policy.expensiveRequestThreshold,
      }, baselineExpensiveAverage);
      const expensiveFlood =
        expensiveRequest &&
        Number(observedExpensiveRequests) >= expensiveThreshold;
      const requestFlood = Number(observedRequests) >= threshold;
      const suspiciousUserAgent = (policy.suspiciousUserAgentPatterns ?? [])
        .some((pattern) =>
          (observation.userAgent ?? "").toLowerCase().includes(pattern.toLowerCase()),
        );
      const observedHeaderNames = new Set(
        (observation.headerNames ?? []).map((name) => name.toLowerCase()),
      );
      const suspiciousHeaders = (policy.suspiciousHeaderNames ?? [])
        .some((name) => observedHeaderNames.has(name.toLowerCase()));
      const baselineMethodCounts = sumMethodCounts(cleanBaselineBuckets);
      const currentMethodCounts = sumMethodCounts(currentBuckets);
      const methodDeviation = methodDistributionDeviationPercent(
        currentMethodCounts,
        baselineMethodCounts,
        baselineMinimumRequests,
      );
      const abnormalMethodDistribution = methodDeviation !== undefined &&
        methodDeviation >= (policy.methodDeviationPercent ?? 40);
      const currentSourceCounts = sourceSketchCounts(
        currentBuckets.map((bucket) => bucket.sourceSketch),
      );
      const topSourceEstimate = Math.max(0, ...currentSourceCounts);
      const sourceSharePercent = Number(observedRequests) > 0
        ? Math.min(
          100,
          Math.round(topSourceEstimate / Number(observedRequests) * 100),
        )
        : 0;
      const baselineSourceCounts = sourceSketchCounts(
        cleanBaselineBuckets.map((bucket) => bucket.sourceSketch),
      );
      const baselineSourceTotal = baselineSourceCounts.reduce(
        (sum, count) => sum + count,
        0,
      );
      const baselineSourceSharePercent = baselineSourceTotal > 0
        ? Math.max(...baselineSourceCounts) / baselineSourceTotal * 100
        : 0;
      const sourceConcentrationMinimum =
        policy.sourceConcentrationMinimumRequests ?? 100;
      const sourceConcentration = baselineTotal >= BigInt(baselineMinimumRequests) &&
        baselineSourceTotal >= baselineMinimumRequests &&
        Number(observedRequests) >= sourceConcentrationMinimum &&
        Number(observedRequests) > 0 &&
        sourceSharePercent >=
          (policy.sourceConcentrationPercent ?? 90) &&
        sourceSharePercent - baselineSourceSharePercent >=
          (policy.sourceConcentrationDeviationPercent ?? 25);

      const category: DdosEventCategory | undefined = suspiciousUserAgent
        ? "SUSPICIOUS_USER_AGENT"
        : suspiciousHeaders
          ? "SUSPICIOUS_HEADERS"
          : expensiveFlood
            ? "EXPENSIVE_ENDPOINT_FLOOD"
            : requestFlood
              ? baselineAverage > 0 && Number(observedRequests) >= baselineAverage * 2
                ? "REQUEST_BURST"
                : "HTTP_FLOOD"
              : abnormalMethodDistribution
                ? "ABNORMAL_METHOD_DISTRIBUTION"
                : sourceConcentration
                  ? "SOURCE_CONCENTRATION"
                  : undefined;
      if (!category) {
        return { action: "ALLOW" };
      }

      const detectionRequests = category === "EXPENSIVE_ENDPOINT_FLOOD"
        ? observedExpensiveRequests
        : observedRequests;
      const detectionBaseline = category === "EXPENSIVE_ENDPOINT_FLOOD"
        ? baselineExpensiveAverage
        : baselineAverage;
      const detectionThreshold = category === "EXPENSIVE_ENDPOINT_FLOOD"
        ? expensiveThreshold
        : threshold;
      const confidence = category === "SUSPICIOUS_USER_AGENT" ||
          category === "SUSPICIOUS_HEADERS"
        ? 90
        : category === "SOURCE_CONCENTRATION"
          ? 60
          : category === "ABNORMAL_METHOD_DISTRIBUTION"
            ? 70
            : Math.max(
              50,
              Math.min(
                100,
                Math.ceil(60 + (Number(detectionRequests) / detectionThreshold - 1) * 30),
              ),
            );
      const action = policy.emergencyMode
        ? "BLOCK"
        : category === "SOURCE_CONCENTRATION"
          ? "LOG"
          : policy.mitigationAction;
      const expiresAt = new Date(
        now.getTime() + policy.mitigationDurationSeconds * 1_000,
      );

      if (action !== "LOG") {
        await transaction.$queryRaw`
          SELECT pg_advisory_xact_lock(
            hashtextextended(${`ddos-mitigations:${policy.id}`}, 0)
          )::text AS "locked"
        `;
        const activeCount = await transaction.ddosMitigation.count({
          where: { policyId: policy.id },
        });
        if (activeCount < maximumTrackedMitigations) {
          await transaction.ddosMitigation.upsert({
            where: {
              policyId_hostname_sourceKey: {
                policyId: policy.id,
                hostname: policy.hostname,
                sourceKey,
              },
            },
            create: {
              organizationId: policy.organizationId,
              proxyApplicationId: policy.proxyApplicationId,
              policyId: policy.id,
              hostname: policy.hostname,
              sourceKey,
              action,
              expiresAt,
            },
            update: { action, expiresAt },
          });
        }
      }

      await this.recordEvent(transaction, policy, {
        category,
        action,
        confidence,
        observedRequests: detectionRequests,
        baselineRequests: BigInt(Math.max(0, Math.round(detectionBaseline))),
        correlationId: observation.correlationId,
        windowStart,
        mitigationExpiresAt: action === "LOG" ? null : expiresAt,
        now,
        incrementBy: 1n,
        ...(category === "ABNORMAL_METHOD_DISTRIBUTION" &&
          methodDeviation !== undefined
          ? { observedSharePercent: Math.min(100, Math.round(methodDeviation)) }
          : {}),
        ...(category === "SOURCE_CONCENTRATION"
          ? { observedSharePercent: sourceSharePercent }
          : {}),
      });
      return {
        action,
        category,
        confidence,
        observedRequests: Number(detectionRequests),
        baselineRequests: Math.max(0, Math.round(detectionBaseline)),
        ...(action === "THROTTLE"
          ? { retryAfterSeconds: policy.mitigationDurationSeconds }
          : {}),
      };
    });
  }

  async recordSlowRequest(
    policy: ProxyRouteDdosProtection,
    observation: {
      readonly sourceIp: string;
      readonly correlationId: string;
      readonly durationMs: number;
      readonly now?: Date;
    },
  ): Promise<DdosDecision> {
    const now = observation.now ?? new Date();
    const sourceKey = ddosSourceKey(this.identitySecret, policy, observation.sourceIp);
    const windowStart = new Date(Math.floor(now.getTime() / 60_000) * 60_000);
    const action = policy.emergencyMode ? "BLOCK" : policy.mitigationAction;
    const expiresAt = new Date(
      now.getTime() + policy.mitigationDurationSeconds * 1_000,
    );

    await this.prisma.$transaction(async (transaction) => {
      if (action !== "LOG") {
        await transaction.$queryRaw`
          SELECT pg_advisory_xact_lock(
            hashtextextended(${`ddos-mitigations:${policy.id}`}, 0)
          )::text AS "locked"
        `;
        const mitigationCount = await transaction.ddosMitigation.count({
          where: { policyId: policy.id },
        });
        if (mitigationCount < maximumTrackedMitigations) {
          await transaction.ddosMitigation.upsert({
            where: {
              policyId_hostname_sourceKey: {
                policyId: policy.id,
                hostname: policy.hostname,
                sourceKey,
              },
            },
            create: {
              organizationId: policy.organizationId,
              proxyApplicationId: policy.proxyApplicationId,
              policyId: policy.id,
              hostname: policy.hostname,
              sourceKey,
              action,
              expiresAt,
            },
            update: { action, expiresAt },
          });
        }
      }
      await this.recordEvent(transaction, policy, {
        category: "SLOW_REQUEST",
        action,
        confidence: 90,
        observedRequests: 1n,
        baselineRequests: 0n,
        correlationId: observation.correlationId,
        windowStart,
        mitigationExpiresAt: action === "LOG" ? null : expiresAt,
        now,
        incrementBy: 1n,
        observedDurationMs: observation.durationMs,
      });
    });

    return {
      action,
      category: "SLOW_REQUEST",
      confidence: 90,
      ...(action === "THROTTLE"
        ? { retryAfterSeconds: policy.mitigationDurationSeconds }
        : {}),
    };
  }

  async recordRequestBytes(
    policy: ProxyRouteDdosProtection,
    bucketAt: Date,
    bytes: number,
  ): Promise<void> {
    if (!Number.isSafeInteger(bytes) || bytes <= 0) return;
    await this.prisma.ddosTrafficBucket.updateMany({
      where: { policyId: policy.id, bucketAt },
      data: { incomingBytes: { increment: BigInt(bytes) } },
    });
  }

  async recordOriginOverload(
    policy: ProxyRouteDdosProtection,
    observation: {
      readonly originId: string | null;
      readonly correlationId: string;
      readonly now?: Date;
    },
  ): Promise<void> {
    const now = observation.now ?? new Date();
    const windowStart = new Date(Math.floor(now.getTime() / 60_000) * 60_000);
    await this.prisma.$transaction((transaction) =>
      this.recordEvent(transaction, policy, {
        category: "ORIGIN_OVERLOAD",
        originId: observation.originId,
        action: "THROTTLE",
        confidence: 100,
        observedRequests: 1n,
        baselineRequests: 0n,
        correlationId: observation.correlationId,
        windowStart,
        mitigationExpiresAt: null,
        now,
        incrementBy: 1n,
      }),
    );
  }

  async maybeCleanup(now: Date): Promise<void> {
    if (now.getTime() < this.nextCleanupAt) return;
    this.nextCleanupAt = now.getTime() + 60_000;
    const bucketCutoff = new Date(now.getTime() - 2 * 60 * 60 * 1_000);
    const eventCutoff = new Date(now.getTime() - eventRetentionMs);
    await this.prisma.$executeRaw`
      WITH expired AS (
        SELECT "id" FROM "DdosTrafficBucket"
        WHERE "bucketAt" < ${bucketCutoff}
        ORDER BY "bucketAt" ASC LIMIT 5000
      )
      DELETE FROM "DdosTrafficBucket" AS bucket
      USING expired WHERE bucket."id" = expired."id"
    `;
    await this.prisma.$executeRaw`
      WITH expired AS (
        SELECT "id" FROM "DdosMitigation"
        WHERE "expiresAt" <= ${now}
        ORDER BY "expiresAt" ASC LIMIT 5000
      )
      DELETE FROM "DdosMitigation" AS mitigation
      USING expired WHERE mitigation."id" = expired."id"
    `;
    await this.prisma.$executeRaw`
      WITH expired AS (
        SELECT "id" FROM "DdosProtectionEvent"
        WHERE "firstSeenAt" < ${eventCutoff}
        ORDER BY "firstSeenAt" ASC LIMIT 5000
      )
      DELETE FROM "DdosProtectionEvent" AS event
      USING expired WHERE event."id" = expired."id"
    `;
  }

  private async recordEvent(
    transaction: Prisma.TransactionClient,
    policy: ProxyRouteDdosProtection,
    event: {
      readonly category: string;
      readonly originId?: string | null;
      readonly action: "LOG" | "THROTTLE" | "BLOCK";
      readonly confidence: number;
      readonly observedRequests: bigint;
      readonly baselineRequests: bigint;
      readonly observedDurationMs?: number;
      readonly observedSharePercent?: number;
      readonly correlationId: string;
      readonly windowStart: Date;
      readonly mitigationExpiresAt: Date | null;
      readonly now: Date;
      readonly incrementBy?: bigint;
    },
  ): Promise<void> {
    await transaction.ddosProtectionEvent.upsert({
      where: {
        policyId_windowStart_category_originKey: {
          policyId: policy.id,
          windowStart: event.windowStart,
          category: event.category,
          originKey: event.originId ?? "",
        },
      },
      create: {
        organizationId: policy.organizationId,
        proxyApplicationId: policy.proxyApplicationId,
        policyId: policy.id,
        hostname: policy.hostname,
        category: event.category,
        originId: event.originId ?? null,
        originKey: event.originId ?? "",
        confidence: event.confidence,
        action: event.action,
        policyVersion: policy.version,
        observedRequests: event.observedRequests,
        baselineRequests: event.baselineRequests,
        observedDurationMs: event.observedDurationMs ?? null,
        observedSharePercent: event.observedSharePercent ?? null,
        correlationId: event.correlationId.slice(0, 100),
        windowStart: event.windowStart,
        mitigationExpiresAt: event.mitigationExpiresAt,
        firstSeenAt: event.now,
        lastSeenAt: event.now,
      },
      update: {
        confidence: event.confidence,
        action: event.action,
        observedRequests: { increment: event.incrementBy ?? 1n },
        baselineRequests: event.baselineRequests,
        observedDurationMs: event.observedDurationMs ?? null,
        observedSharePercent: event.observedSharePercent ?? null,
        correlationId: event.correlationId.slice(0, 100),
        mitigationExpiresAt: event.mitigationExpiresAt,
        lastSeenAt: event.now,
      },
    });
  }
}
