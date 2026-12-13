import { createHmac } from "node:crypto";
import { lookup, reverse } from "node:dns/promises";
import ipaddr from "ipaddr.js";
import type { PrismaClient } from "./generated/prisma/client.js";

export const botClassifications = [
  "VERIFIED_BOT",
  "LIKELY_BOT",
  "SUSPICIOUS_AUTOMATION",
  "HUMAN_LIKE",
  "UNKNOWN",
] as const;

export type BotClassification = typeof botClassifications[number];
export type BotAction = "ALLOW" | "LOG" | "RATE_LIMIT" | "BLOCK";

export interface BotPolicyRuleRuntime {
  readonly id: string;
  readonly priority: number;
  readonly classification: BotClassification;
  readonly crawler?: string | undefined;
  readonly action: BotAction;
  readonly rateLimitPolicyId?: string | undefined;
}

export interface BotManagementPolicyRuntime {
  readonly id: string;
  readonly organizationId: string;
  readonly proxyApplicationId: string;
  readonly hostname: string | null;
  readonly enabled: boolean;
  readonly defaultAction: "ALLOW" | "LOG";
  readonly rules: readonly BotPolicyRuleRuntime[];
  readonly frequencyLimit: number;
  readonly burstIntervalMs: number;
  readonly mitigationSeconds: number;
  readonly version: number;
}

export interface BotRequestObservation {
  readonly sourceIp: string;
  readonly hostname: string;
  readonly method: string;
  readonly normalizedPath: string;
  readonly userAgent: string;
  readonly accept: string;
  readonly acceptLanguage: string;
  readonly secFetchDest: string;
  readonly secFetchMode: string;
  readonly secFetchSite: string;
  readonly secChUa: string;
  readonly hasCookie: boolean;
  readonly hasReferer: boolean;
  readonly correlationId: string;
  readonly now?: Date | undefined;
}

export interface BotAssessment {
  readonly classification: BotClassification;
  readonly confidence: number;
  readonly reasons: readonly string[];
  readonly verifiedCrawler?: string | undefined;
}

export interface BotDecision extends BotAssessment {
  readonly action: BotAction;
  readonly ruleId: string | null;
  readonly rateLimitPolicyId?: string | undefined;
  readonly sourceKey: string;
  readonly bucketAt: Date;
  readonly retryAfterSeconds?: number | undefined;
}

export interface CrawlerDnsResolver {
  reverse(address: string): Promise<readonly string[]>;
  forward(hostname: string): Promise<readonly string[]>;
}

export interface CrawlerVerification {
  readonly verified: boolean;
  readonly reason: "VERIFIED" | "UNAPPROVED_PTR" | "FORWARD_MISMATCH" | "DNS_ERROR" | "VERIFICATION_CAPACITY";
}

const crawlerDomains: Readonly<Record<string, readonly string[]>> = {
  googlebot: ["googlebot.com"],
  bingbot: ["search.msn.com"],
  duckduckbot: ["duckduckgo.com"],
};

const crawlerClaimPatterns: readonly [string, RegExp][] = [
  ["googlebot", /\bgooglebot\b/i],
  ["bingbot", /\bbingbot\b/i],
  ["duckduckbot", /\bduckduckbot\b/i],
];

const automationPatterns: readonly [RegExp, string][] = [
  [/\bheadlesschrome\b/i, "HEADLESS_BROWSER"],
  [/\bphantomjs\b/i, "HEADLESS_BROWSER"],
  [/\bselenium\b/i, "AUTOMATION_FRAMEWORK"],
  [/\bplaywright\b/i, "AUTOMATION_FRAMEWORK"],
  [/\bpuppeteer\b/i, "AUTOMATION_FRAMEWORK"],
  [/\bwebdriver\b/i, "AUTOMATION_FRAMEWORK"],
  [/\b(?:curl|wget|python-requests|go-http-client|java\/)\b/i, "SCRIPTED_CLIENT"],
];

const maximumBehaviorIdentities = 5_000;
const maximumEventsPerPolicy = 5_000;
const behaviorWindowMs = 60_000;
const eventBucketMs = 10 * 60_000;
const eventRetentionMs = 30 * 24 * 60 * 60_000;

export function claimedCrawler(userAgent: string): string | undefined {
  return crawlerClaimPatterns.find(([, pattern]) => pattern.test(userAgent))?.[0];
}

function isApprovedHostname(hostname: string, crawler: string): boolean {
  const normalized = hostname.toLowerCase().replace(/\.$/, "");
  return (crawlerDomains[crawler] ?? []).some((domain) =>
    normalized === domain || normalized.endsWith(`.${domain}`),
  );
}

function normalizedIp(address: string): string {
  try {
    return ipaddr.process(address).toString().toLowerCase();
  } catch {
    return address.trim().toLowerCase();
  }
}

export class ForwardConfirmedCrawlerVerifier {
  private readonly cache = new Map<string, {
    readonly expiresAt: number;
    readonly verification: CrawlerVerification;
  }>();
  private readonly pending = new Map<string, Promise<CrawlerVerification>>();
  private readonly maximumCacheEntries = 512;
  private readonly maximumConcurrentLookups = 4;
  private readonly maximumLookupsPerMinute = 30;
  private activeLookups = 0;
  private lookupWindowStartedAt = 0;
  private lookupsThisWindow = 0;

  constructor(
    private readonly resolver: CrawlerDnsResolver = {
      reverse: async (address) => reverse(address),
      forward: async (hostname) =>
        (await lookup(hostname, { all: true, verbatim: true })).map((entry) => entry.address),
    },
  ) {}

  async verify(
    address: string,
    crawler: string,
    now = Date.now(),
  ): Promise<CrawlerVerification> {
    const key = `${crawler}:${normalizedIp(address)}`;
    const cached = this.cache.get(key);
    if (cached && cached.expiresAt > now) {
      this.cache.delete(key);
      this.cache.set(key, cached);
      return cached.verification;
    }
    this.cache.delete(key);
    const pending = this.pending.get(key);
    if (pending) return pending;
    if (this.activeLookups >= this.maximumConcurrentLookups) {
      return { verified: false, reason: "VERIFICATION_CAPACITY" };
    }
    if (now - this.lookupWindowStartedAt >= 60_000) {
      this.lookupWindowStartedAt = now;
      this.lookupsThisWindow = 0;
    }
    if (this.lookupsThisWindow >= this.maximumLookupsPerMinute) {
      return { verified: false, reason: "VERIFICATION_CAPACITY" };
    }

    this.activeLookups += 1;
    this.lookupsThisWindow += 1;
    const operation = this.verifyUncached(address, crawler);
    this.pending.set(key, operation);
    try {
      const verification = await operation;
      this.cache.set(key, {
        expiresAt: now + (verification.verified ? 10 * 60_000 : 15_000),
        verification,
      });
      while (this.cache.size > this.maximumCacheEntries) {
        const oldest = this.cache.keys().next().value;
        if (oldest === undefined) break;
        this.cache.delete(oldest);
      }
      return verification;
    } finally {
      this.pending.delete(key);
      this.activeLookups -= 1;
    }
  }

  private async verifyUncached(
    address: string,
    crawler: string,
  ): Promise<CrawlerVerification> {
    if (!crawlerDomains[crawler]) return { verified: false, reason: "UNAPPROVED_PTR" };
    try {
      const reverseNames = await this.resolver.reverse(address);
      const approvedNames = reverseNames
        .map((name) => name.toLowerCase().replace(/\.$/, ""))
        .filter((name) => isApprovedHostname(name, crawler));
      if (approvedNames.length === 0) {
        return { verified: false, reason: "UNAPPROVED_PTR" };
      }
      const expectedAddress = normalizedIp(address);
      for (const hostname of approvedNames) {
        const forwardAddresses = await this.resolver.forward(hostname);
        if (forwardAddresses.some((value) => normalizedIp(value) === expectedAddress)) {
          return { verified: true, reason: "VERIFIED" };
        }
      }
      return { verified: false, reason: "FORWARD_MISMATCH" };
    } catch {
      return { verified: false, reason: "DNS_ERROR" };
    }
  }
}

export interface BotBehaviorSample {
  readonly requestCount: number;
  readonly rapidRequests: number;
  readonly getRequests: number;
  readonly headRequests: number;
  readonly postRequests: number;
  readonly otherMethodRequests: number;
  readonly navigationRequests: number;
  readonly apiRequests: number;
  readonly assetRequests: number;
  readonly cookieRequests: number;
  readonly refererRequests: number;
  readonly clientErrorResponses: number;
  readonly serverErrorResponses: number;
  readonly repeatedEndpointRequests: number;
}

export interface BotManagementStorage {
  observe(
    policy: BotManagementPolicyRuntime,
    observation: BotRequestObservation,
    sourceKey: string,
    endpointKey: string,
  ): Promise<BotBehaviorSample | null>;
  recordResponse(
    policyId: string,
    sourceKey: string,
    bucketAt: Date,
    statusCode: number,
  ): Promise<void>;
  findMitigation(
    policy: BotManagementPolicyRuntime,
    hostname: string,
    sourceKey: string,
    now: Date,
  ): Promise<{ readonly classification: BotClassification; readonly action: BotAction } | null>;
  createMitigation(
    policy: BotManagementPolicyRuntime,
    hostname: string,
    sourceKey: string,
    classification: BotClassification,
    action: BotAction,
    expiresAt: Date,
  ): Promise<void>;
  recordEvent(
    policy: BotManagementPolicyRuntime,
    observation: BotRequestObservation,
    decision: BotDecision,
  ): Promise<void>;
  maybeCleanup(now: Date): Promise<void>;
}

function methodColumn(method: string):
  | "getRequests"
  | "headRequests"
  | "postRequests"
  | "otherMethodRequests" {
  if (method === "GET") return "getRequests";
  if (method === "HEAD") return "headRequests";
  if (method === "POST") return "postRequests";
  return "otherMethodRequests";
}

function pathCategory(observation: BotRequestObservation): "navigation" | "api" | "asset" | "other" {
  const path = observation.normalizedPath.toLowerCase();
  if (/\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|woff2?|ttf|webp|avif)$/.test(path)) {
    return "asset";
  }
  if (path.startsWith("/api/") || /application\/json/i.test(observation.accept)) {
    return "api";
  }
  if (/text\/html/i.test(observation.accept)) return "navigation";
  return "other";
}

export class PostgresBotManagementStorage implements BotManagementStorage {
  private cleanupCalls = 0;

  constructor(private readonly database: PrismaClient) {}

  async observe(
    policy: BotManagementPolicyRuntime,
    observation: BotRequestObservation,
    sourceKey: string,
    endpointKey: string,
  ): Promise<BotBehaviorSample | null> {
    const now = observation.now ?? new Date();
    const bucketAt = new Date(Math.floor(now.getTime() / behaviorWindowMs) * behaviorWindowMs);
    const expiresAt = new Date(bucketAt.getTime() + 2 * behaviorWindowMs);
    const method = methodColumn(observation.method);
    const kind = pathCategory(observation);
    return this.database.$transaction(async (transaction) => {
      const where = {
        policyId_sourceKey_bucketAt: { policyId: policy.id, sourceKey, bucketAt },
      };
      let existing = await transaction.botBehaviorBucket.findUnique({ where });
      if (!existing) {
        await transaction.$queryRaw<Array<{ locked: string }>>`
          SELECT pg_advisory_xact_lock(
            hashtextextended(${`bot-behavior:${policy.id}:${bucketAt.toISOString()}`}, 0)
          )::text AS "locked"
        `;
        existing = await transaction.botBehaviorBucket.findUnique({ where });
        if (!existing) {
          const count = await transaction.botBehaviorBucket.count({
            where: { policyId: policy.id, bucketAt, expiresAt: { gt: now } },
          });
          if (count >= maximumBehaviorIdentities) return null;
          await transaction.botBehaviorBucket.create({
            data: {
              policyId: policy.id,
              sourceKey,
              bucketAt,
              expiresAt,
              requestCount: 1,
              rapidRequests: 0,
              [method]: 1,
              [`${kind}Requests`]: 1,
              ...(observation.hasCookie ? { cookieRequests: 1 } : {}),
              ...(observation.hasReferer ? { refererRequests: 1 } : {}),
              lastEndpointKey: endpointKey,
              lastRequestAt: now,
            },
          });
          existing = await transaction.botBehaviorBucket.findUnique({ where });
          if (!existing) throw new Error("Bot behavior bucket insert was not visible");
          return {
            requestCount: existing.requestCount,
            rapidRequests: existing.rapidRequests,
            navigationRequests: existing.navigationRequests,
            apiRequests: existing.apiRequests,
            assetRequests: existing.assetRequests,
            cookieRequests: existing.cookieRequests,
            refererRequests: existing.refererRequests,
            clientErrorResponses: existing.clientErrorResponses,
            serverErrorResponses: existing.serverErrorResponses,
            repeatedEndpointRequests: existing.repeatedEndpointRequests,
            getRequests: existing.getRequests,
            headRequests: existing.headRequests,
            postRequests: existing.postRequests,
            otherMethodRequests: existing.otherMethodRequests,
          };
        }
      }
      const repeatedEndpoint = existing.lastEndpointKey === endpointKey;
      const rapidRequest = now.getTime() >= existing.lastRequestAt.getTime() &&
        now.getTime() - existing.lastRequestAt.getTime() <= policy.burstIntervalMs;
      await transaction.botBehaviorBucket.update({
        where: { id: existing.id },
        data: {
          requestCount: { increment: 1 },
          ...(rapidRequest ? { rapidRequests: { increment: 1 } } : {}),
          [method]: { increment: 1 },
          [`${kind}Requests`]: { increment: 1 },
          ...(observation.hasCookie ? { cookieRequests: { increment: 1 } } : {}),
          ...(observation.hasReferer ? { refererRequests: { increment: 1 } } : {}),
          ...(repeatedEndpoint
            ? { repeatedEndpointRequests: { increment: 1 } }
            : {}),
          lastEndpointKey: endpointKey,
          expiresAt,
        },
      });
      await transaction.$executeRaw`
        UPDATE "BotBehaviorBucket"
        SET "lastRequestAt" = GREATEST("lastRequestAt", ${now})
        WHERE "id" = ${existing.id}::uuid
      `;
      const updated = await transaction.botBehaviorBucket.findUnique({ where });
      if (!updated) throw new Error("Bot behavior bucket update was not visible");
      return {
        requestCount: updated.requestCount,
        rapidRequests: updated.rapidRequests,
        navigationRequests: updated.navigationRequests,
        apiRequests: updated.apiRequests,
        assetRequests: updated.assetRequests,
        cookieRequests: updated.cookieRequests,
        refererRequests: updated.refererRequests,
        clientErrorResponses: updated.clientErrorResponses,
        serverErrorResponses: updated.serverErrorResponses,
        repeatedEndpointRequests: updated.repeatedEndpointRequests,
        getRequests: updated.getRequests,
        headRequests: updated.headRequests,
        postRequests: updated.postRequests,
        otherMethodRequests: updated.otherMethodRequests,
      };
    });
  }

  async recordResponse(
    policyId: string,
    sourceKey: string,
    bucketAt: Date,
    statusCode: number,
  ): Promise<void> {
    const field = statusCode >= 500
      ? "serverErrorResponses"
      : statusCode >= 400
        ? "clientErrorResponses"
        : null;
    if (!field) return;
    if (field === "serverErrorResponses") {
      await this.database.$executeRaw`
        UPDATE "BotBehaviorBucket"
        SET "serverErrorResponses" = LEAST(1000000, "serverErrorResponses" + 1)
        WHERE "policyId" = ${policyId}::uuid
          AND "sourceKey" = ${sourceKey}
          AND "bucketAt" = ${bucketAt}
      `;
    } else {
      await this.database.$executeRaw`
        UPDATE "BotBehaviorBucket"
        SET "clientErrorResponses" = LEAST(1000000, "clientErrorResponses" + 1)
        WHERE "policyId" = ${policyId}::uuid
          AND "sourceKey" = ${sourceKey}
          AND "bucketAt" = ${bucketAt}
      `;
    }
  }

  async findMitigation(
    policy: BotManagementPolicyRuntime,
    hostname: string,
    sourceKey: string,
    now: Date,
  ): Promise<{ readonly classification: BotClassification; readonly action: BotAction } | null> {
    const row = await this.database.botMitigation.findFirst({
      where: {
        policyId: policy.id,
        hostname,
        sourceKey,
        policyVersion: policy.version,
        expiresAt: { gt: now },
      },
      select: { classification: true, action: true },
    });
    return row
      ? { classification: row.classification, action: row.action }
      : null;
  }

  async createMitigation(
    policy: BotManagementPolicyRuntime,
    hostname: string,
    sourceKey: string,
    classification: BotClassification,
    action: BotAction,
    expiresAt: Date,
  ): Promise<void> {
    if (action !== "BLOCK") return;
    await this.database.$transaction(async (transaction) => {
      await transaction.$queryRaw<Array<{ locked: string }>>`
        SELECT pg_advisory_xact_lock(
          hashtextextended(${`bot-mitigations:${policy.id}`}, 0)
        )::text AS "locked"
      `;
      const existing = await transaction.botMitigation.findUnique({
        where: {
          policyId_hostname_sourceKey: {
            policyId: policy.id,
            hostname,
            sourceKey,
          },
        },
      });
      if (!existing) {
        const count = await transaction.botMitigation.count({
          where: { policyId: policy.id, expiresAt: { gt: new Date() } },
        });
        if (count >= maximumBehaviorIdentities) {
          throw new Error("Bot mitigation capacity is exhausted");
        }
      }
      await transaction.botMitigation.upsert({
        where: {
          policyId_hostname_sourceKey: {
            policyId: policy.id,
            hostname,
            sourceKey,
          },
        },
        create: {
          organizationId: policy.organizationId,
          proxyApplicationId: policy.proxyApplicationId,
          policyId: policy.id,
          hostname,
          sourceKey,
          policyVersion: policy.version,
          classification,
          action,
          expiresAt,
        },
        update: {
          policyVersion: policy.version,
          classification,
          action,
          expiresAt,
        },
      });
    });
  }

  async recordEvent(
    policy: BotManagementPolicyRuntime,
    observation: BotRequestObservation,
    decision: BotDecision,
  ): Promise<void> {
    const now = observation.now ?? new Date();
    const bucketAt = new Date(Math.floor(now.getTime() / eventBucketMs) * eventBucketMs);
    const crawlerKey = decision.verifiedCrawler ?? "";
    await this.database.$transaction(async (transaction) => {
      await transaction.$queryRaw<Array<{ locked: string }>>`
        SELECT pg_advisory_xact_lock(
          hashtextextended(${`bot-events:${policy.id}`}, 0)
        )::text AS "locked"
      `;
      const where = {
        policyId_bucketAt_classification_action_crawlerKey: {
          policyId: policy.id,
          bucketAt,
          classification: decision.classification,
          action: decision.action,
          crawlerKey,
        },
      };
      const existing = await transaction.botManagementEvent.findUnique({ where });
      if (existing) {
        const priorReasons = Array.isArray(existing.reasonSignals)
          ? existing.reasonSignals.filter((value): value is string => typeof value === "string")
          : [];
        await transaction.botManagementEvent.update({
          where: { id: existing.id },
          data: {
            confidenceMax: Math.max(existing.confidenceMax, decision.confidence),
            reasonSignals: [...new Set([...priorReasons, ...decision.reasons])].sort(),
            requestCount: { increment: 1n },
            lastSeenAt: now,
            correlationId: observation.correlationId.slice(0, 100),
          },
        });
        return;
      }
      const count = await transaction.botManagementEvent.count({
        where: { policyId: policy.id },
      });
      if (count >= maximumEventsPerPolicy) {
        const oldest = await transaction.botManagementEvent.findMany({
          where: { policyId: policy.id },
          orderBy: [{ createdAt: "asc" }, { id: "asc" }],
          take: 100,
          select: { id: true },
        });
        if (oldest.length > 0) {
          await transaction.botManagementEvent.deleteMany({
            where: { id: { in: oldest.map((row) => row.id) } },
          });
        }
      }
      await transaction.botManagementEvent.create({
        data: {
          organizationId: policy.organizationId,
          proxyApplicationId: policy.proxyApplicationId,
          policyId: policy.id,
          hostname: observation.hostname || policy.hostname || "",
          classification: decision.classification,
          confidenceMax: decision.confidence,
          reasonSignals: [...decision.reasons],
          action: decision.action,
          policyVersion: policy.version,
          crawlerKey,
          verifiedCrawler: decision.verifiedCrawler ?? null,
          requestCount: 1n,
          bucketAt,
          lastSeenAt: now,
          correlationId: observation.correlationId.slice(0, 100),
        },
      });
    });
  }

  async maybeCleanup(now: Date): Promise<void> {
    this.cleanupCalls += 1;
    if (this.cleanupCalls % 1_000 !== 0) return;
    await this.database.$executeRaw`
      WITH expired AS (
        SELECT "id" FROM "BotBehaviorBucket"
        WHERE "expiresAt" < ${now}
        ORDER BY "expiresAt"
        LIMIT 5000
      )
      DELETE FROM "BotBehaviorBucket" WHERE "id" IN (SELECT "id" FROM expired)
    `;
    await this.database.$executeRaw`
      WITH expired AS (
        SELECT "id" FROM "BotMitigation"
        WHERE "expiresAt" < ${now}
        ORDER BY "expiresAt"
        LIMIT 5000
      )
      DELETE FROM "BotMitigation" WHERE "id" IN (SELECT "id" FROM expired)
    `;
    await this.database.$executeRaw`
      WITH expired AS (
        SELECT "id" FROM "BotManagementEvent"
        WHERE "createdAt" < ${new Date(now.getTime() - eventRetentionMs)}
        ORDER BY "createdAt"
        LIMIT 5000
      )
      DELETE FROM "BotManagementEvent" WHERE "id" IN (SELECT "id" FROM expired)
    `;
  }
}

function assessSignals(
  policy: BotManagementPolicyRuntime,
  observation: BotRequestObservation,
  sample: BotBehaviorSample | null,
  verifiedCrawler: string | undefined,
  crawlerVerification: CrawlerVerification | undefined,
): BotAssessment {
  const reasons = new Set<string>();
  if (verifiedCrawler) {
    return {
      classification: "VERIFIED_BOT",
      confidence: 100,
      reasons: ["CRAWLER_FCRDNS_VERIFIED"],
      verifiedCrawler,
    };
  }
  const userAgent = observation.userAgent.slice(0, 512);
  const automation = automationPatterns.find(([pattern]) => pattern.test(userAgent));
  if (automation) reasons.add(automation[1]);
  if (crawlerVerification && !crawlerVerification.verified) {
    reasons.add(`CRAWLER_${crawlerVerification.reason}`);
  }

  const browserUa = /\b(?:chrome|chromium|firefox|safari|edg)\//i.test(userAgent);
  const fetchMode = observation.secFetchMode.toLowerCase();
  const fetchDest = observation.secFetchDest.toLowerCase();
  const hasFetchMetadata = Boolean(fetchMode || fetchDest || observation.secFetchSite);
  const consistentBrowserHeaders = browserUa &&
    ["navigate", "cors", "no-cors", "same-origin", "websocket"].includes(fetchMode) &&
    fetchDest.length > 0;
  if (hasFetchMetadata && browserUa && !consistentBrowserHeaders) {
    reasons.add("UA_HEADER_INCONSISTENT");
  }
  if (hasFetchMetadata && !browserUa && !automation) {
    reasons.add("CLIENT_HEADER_PROFILE_MISMATCH");
  }
  if (observation.secChUa && !browserUa) reasons.add("CLIENT_HINT_MISMATCH");
  if (!sample) reasons.add("BEHAVIOR_CAPACITY_REACHED");

  if (sample) {
    if (sample.requestCount >= policy.frequencyLimit) reasons.add("HIGH_REQUEST_FREQUENCY");
    if (
      sample.requestCount >= policy.frequencyLimit &&
      sample.rapidRequests >= Math.max(10, Math.floor(policy.frequencyLimit / 2))
    ) reasons.add("RAPID_REQUEST_BURST");
    if (
      sample.requestCount >= Math.max(10, Math.floor(policy.frequencyLimit / 4)) &&
      sample.apiRequests > sample.navigationRequests * 4 &&
      sample.navigationRequests === 0
    ) reasons.add("API_WITHOUT_NAVIGATION");
    if (sample.repeatedEndpointRequests >= Math.max(5, Math.floor(policy.frequencyLimit / 5))) {
      reasons.add("REPEATED_ENDPOINT_PATTERN");
    }
    if (
      sample.requestCount >= 5 &&
      sample.clientErrorResponses + sample.serverErrorResponses >= 4
    ) reasons.add("REPEATED_ERRORS");
    if (
      sample.requestCount >= 20 &&
      sample.otherMethodRequests / sample.requestCount >= 0.25
    ) {
      reasons.add("UNUSUAL_METHOD_DISTRIBUTION");
    }
  }
  if (observation.hasCookie) reasons.add("COOKIE_PRESENT");
  if (observation.hasReferer) reasons.add("REFERER_PRESENT");
  if (consistentBrowserHeaders) reasons.add("BROWSER_HEADERS_CONSISTENT");
  if (sample && sample.navigationRequests > 0) reasons.add("HTML_NAVIGATION_OBSERVED");
  if (sample && sample.assetRequests > 0) reasons.add("ASSET_REQUESTS_OBSERVED");

  const behaviorAnomaly = reasons.has("HIGH_REQUEST_FREQUENCY") ||
  reasons.has("RAPID_REQUEST_BURST") ||
    reasons.has("API_WITHOUT_NAVIGATION") ||
    reasons.has("REPEATED_ENDPOINT_PATTERN") ||
    reasons.has("REPEATED_ERRORS") ||
    reasons.has("UNUSUAL_METHOD_DISTRIBUTION");
  const profileMismatch = reasons.has("UA_HEADER_INCONSISTENT") ||
    reasons.has("CLIENT_HEADER_PROFILE_MISMATCH") ||
    reasons.has("CLIENT_HINT_MISMATCH");
  if ((automation && (behaviorAnomaly || profileMismatch)) || (profileMismatch && behaviorAnomaly)) {
    return {
      classification: "SUSPICIOUS_AUTOMATION",
      confidence: automation ? 80 : 70,
      reasons: [...reasons].sort(),
    };
  }
  if (
    reasons.has("HIGH_REQUEST_FREQUENCY") &&
    (
      reasons.has("API_WITHOUT_NAVIGATION") ||
      reasons.has("REPEATED_ENDPOINT_PATTERN") ||
      reasons.has("REPEATED_ERRORS") ||
      reasons.has("UNUSUAL_METHOD_DISTRIBUTION")
    )
  ) {
    return { classification: "LIKELY_BOT", confidence: 70, reasons: [...reasons].sort() };
  }
  if (
    consistentBrowserHeaders &&
    sample?.navigationRequests &&
    sample.requestCount < policy.frequencyLimit &&
    sample.clientErrorResponses + sample.serverErrorResponses < 4
  ) {
    return { classification: "HUMAN_LIKE", confidence: 55, reasons: [...reasons].sort() };
  }
  return { classification: "UNKNOWN", confidence: 0, reasons: [...reasons].sort() };
}

export class BotManagementEngine {
  constructor(
    private readonly storage: BotManagementStorage,
    private readonly secret: string,
    private readonly crawlerVerifier = new ForwardConfirmedCrawlerVerifier(),
  ) {
    if (secret.length < 32) throw new Error("Bot management identity secret must contain at least 32 characters");
  }

  async inspect(
    policy: BotManagementPolicyRuntime,
    observation: BotRequestObservation,
  ): Promise<BotDecision> {
    const now = observation.now ?? new Date();
    const sourceKey = createHmac("sha256", this.secret)
      .update("novaedge:bot:v1\0")
      .update(policy.organizationId)
      .update("\0")
      .update(policy.id)
      .update("\0")
      .update(observation.hostname.toLowerCase())
      .update("\0")
      .update(normalizedIp(observation.sourceIp))
      .digest("hex");
    const bucketAt = new Date(Math.floor(now.getTime() / behaviorWindowMs) * behaviorWindowMs);

    const activeMitigation = await this.storage.findMitigation(
      policy,
      observation.hostname,
      sourceKey,
      now,
    );
    if (activeMitigation) {
      const decision: BotDecision = {
        classification: activeMitigation.classification,
        confidence: 100,
        reasons: ["ACTIVE_TEMPORARY_MITIGATION"],
        action: activeMitigation.action,
        ruleId: null,
        sourceKey,
        bucketAt,
      };
      await this.storage.recordEvent(policy, observation, decision);
      return decision;
    }

    const endpointKey = createHmac("sha256", this.secret)
      .update("novaedge:bot:endpoint:v1\0")
      .update(policy.id)
      .update("\0")
      .update(observation.normalizedPath.slice(0, 512))
      .digest("hex");
    const sample = await this.storage.observe(policy, observation, sourceKey, endpointKey);
    const crawler = claimedCrawler(observation.userAgent);
    const crawlerVerification = crawler
      ? await this.crawlerVerifier.verify(observation.sourceIp, crawler, now.getTime())
      : undefined;
    const assessment = assessSignals(
      policy,
      observation,
      sample,
      crawlerVerification?.verified ? crawler : undefined,
      crawlerVerification,
    );
    const orderedRules = [...policy.rules].sort((left, right) =>
      left.priority - right.priority || left.id.localeCompare(right.id),
    );
    const matchedRule = orderedRules.find((rule) =>
      rule.classification === assessment.classification &&
      (!rule.crawler || rule.crawler === assessment.verifiedCrawler),
    );
    const action = matchedRule?.action ?? policy.defaultAction;
    const decision: BotDecision = {
      ...assessment,
      action,
      ruleId: matchedRule?.id ?? null,
      ...(matchedRule?.rateLimitPolicyId
        ? { rateLimitPolicyId: matchedRule.rateLimitPolicyId }
        : {}),
      sourceKey,
      bucketAt,
      ...(action === "RATE_LIMIT"
        ? { retryAfterSeconds: policy.mitigationSeconds }
        : {}),
    };
    if (action === "BLOCK") {
      await this.storage.createMitigation(
        policy,
        observation.hostname,
        sourceKey,
        assessment.classification,
        action,
        new Date(now.getTime() + policy.mitigationSeconds * 1_000),
      );
    }
    await this.storage.recordEvent(policy, observation, decision);
    await this.storage.maybeCleanup(now);
    return decision;
  }

  recordResponse(
    policyId: string,
    sourceKey: string,
    bucketAt: Date,
    statusCode: number,
  ): Promise<void> {
    return this.storage.recordResponse(policyId, sourceKey, bucketAt, statusCode);
  }
}
