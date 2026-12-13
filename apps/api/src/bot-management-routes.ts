import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { Prisma } from "./generated/prisma/client.js";
import { requireSession } from "./auth.js";
import { elevatedOrganizationRoles, requireOrganizationMember } from "./authorization.js";
import { createRateLimit, recordAudit, sendApiError } from "./common.js";
import { normalizeProxyHostname } from "./proxy-config.js";
import {
  activateProxyConfigurationVersion,
  createProxyConfigurationVersion,
  ProxyControlError,
} from "./proxy-control.js";

const classifications = [
  "VERIFIED_BOT",
  "LIKELY_BOT",
  "SUSPICIOUS_AUTOMATION",
  "HUMAN_LIKE",
  "UNKNOWN",
] as const;
const actions = ["ALLOW", "LOG", "RATE_LIMIT", "BLOCK"] as const;

const policyParams = z.object({ applicationId: z.uuid() });
const eventQuery = z.object({
  organizationId: z.uuid(),
  classification: z.enum(classifications).optional(),
  action: z.enum(actions).optional(),
  hostname: z.string().max(253).optional(),
  limit: z.coerce.number().int().min(1).max(100).default(50),
  cursor: z.uuid().optional(),
});

const ruleSchema = z.object({
  id: z.string().trim().min(1).max(80).regex(/^[A-Za-z0-9._-]+$/),
  priority: z.number().int().min(0).max(100_000),
  classification: z.enum(classifications),
  crawler: z.enum(["googlebot", "bingbot", "duckduckbot"]).optional(),
  action: z.enum(actions),
  rateLimitPolicyId: z.uuid().optional(),
}).strict().superRefine((rule, context) => {
  if ((rule.action === "RATE_LIMIT") !== (rule.rateLimitPolicyId !== undefined)) {
    context.addIssue({
      code: "custom",
      path: ["rateLimitPolicyId"],
      message: "RATE_LIMIT rules require exactly one linked rate-limit policy",
    });
  }
  if (rule.classification === "HUMAN_LIKE" && !["ALLOW", "LOG"].includes(rule.action)) {
    context.addIssue({
      code: "custom",
      path: ["action"],
      message: "Human-like classifications may only be allowed or logged",
    });
  }
  if (rule.crawler && rule.classification !== "VERIFIED_BOT") {
    context.addIssue({
      code: "custom",
      path: ["crawler"],
      message: "Crawler rules require VERIFIED_BOT classification",
    });
  }
});

const policyUpdateSchema = z.object({
  expectedVersion: z.number().int().positive().optional(),
  hostname: z.string().trim().min(1).max(253).nullable(),
  enabled: z.boolean(),
  defaultAction: z.enum(["ALLOW", "LOG"]),
  frequencyLimit: z.number().int().min(10).max(10_000),
  burstIntervalMs: z.number().int().min(10).max(10_000).default(100),
  mitigationSeconds: z.number().int().min(1).max(300),
  rules: z.array(ruleSchema).max(100),
}).strict().superRefine((input, context) => {
  const ids = new Set<string>();
  for (const [index, rule] of input.rules.entries()) {
    if (ids.has(rule.id)) {
      context.addIssue({
        code: "custom",
        path: ["rules", index, "id"],
        message: "Bot rule IDs must be unique",
      });
    }
    ids.add(rule.id);
  }
});
const policyVersionSnapshotSchema = z.object({
  hostname: z.string().trim().min(1).max(253).nullable(),
  enabled: z.boolean(),
  defaultAction: z.enum(["ALLOW", "LOG"]),
  frequencyLimit: z.number().int().min(10).max(10_000),
  burstIntervalMs: z.number().int().min(10).max(10_000).default(100),
  mitigationSeconds: z.number().int().min(1).max(300),
  rules: z.array(ruleSchema).max(100),
  version: z.number().int().positive(),
}).strict().superRefine((input, context) => {
  const ids = new Set<string>();
  for (const [index, rule] of input.rules.entries()) {
    if (ids.has(rule.id)) {
      context.addIssue({
        code: "custom",
        path: ["rules", index, "id"],
        message: "Bot rule IDs must be unique",
      });
    }
    ids.add(rule.id);
  }
});
type BotPolicyUpdate = z.infer<typeof policyUpdateSchema>;

function rulesToJson(rules: BotPolicyUpdate["rules"]): Prisma.InputJsonArray {
  return rules.map((rule): Prisma.InputJsonValue => ({
    id: rule.id,
    priority: rule.priority,
    classification: rule.classification,
    ...(rule.crawler ? { crawler: rule.crawler } : {}),
    action: rule.action,
    ...(rule.rateLimitPolicyId ? { rateLimitPolicyId: rule.rateLimitPolicyId } : {}),
  }));
}

function policySnapshot(policy: {
  readonly hostname: string | null;
  readonly enabled: boolean;
  readonly defaultAction: "ALLOW" | "LOG";
  readonly rules: Prisma.InputJsonArray;
  readonly frequencyLimit: number;
  readonly burstIntervalMs: number;
  readonly mitigationSeconds: number;
  readonly version: number;
}): Prisma.InputJsonObject {
  return {
    hostname: policy.hostname,
    enabled: policy.enabled,
    defaultAction: policy.defaultAction,
    rules: policy.rules,
    frequencyLimit: policy.frequencyLimit,
    burstIntervalMs: policy.burstIntervalMs,
    mitigationSeconds: policy.mitigationSeconds,
    version: policy.version,
  };
}

function defaultActionForSnapshot(action: string): "ALLOW" | "LOG" {
  if (action === "ALLOW" || action === "LOG") return action;
  throw new Error("Stored bot policy has an unsupported default action");
}

async function findApplication(
  server: FastifyInstance,
  organizationId: string,
  applicationId: string,
) {
  return server.prisma.proxyApplication.findFirst({
    where: { id: applicationId, organizationId, archivedAt: null },
    select: { id: true, organizationId: true },
  });
}

export async function registerBotManagementRoutes(server: FastifyInstance): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.get("/proxy-applications/:applicationId/bots", {
    preHandler: requireSession,
    schema: {
      tags: ["Bot Management"],
      params: policyParams,
      querystring: z.object({ organizationId: z.uuid() }),
    },
  }, async (request, reply) => {
    const application = await findApplication(
      server,
      request.query.organizationId,
      request.params.applicationId,
    );
    if (!application) {
      return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    }
    const member = await requireOrganizationMember(request, reply, application.organizationId);
    if (!member) return;
    const policies = await server.prisma.botManagementPolicy.findMany({
      where: {
        organizationId: application.organizationId,
        proxyApplicationId: application.id,
      },
      orderBy: [{ hostname: "asc" }, { createdAt: "asc" }],
    });
    return reply.send({
      policies,
      crawlerVerification: {
        supported: ["googlebot", "bingbot", "duckduckbot"],
        method: "forward-confirmed reverse DNS",
        userAgentClaimsAreUntrusted: true,
      },
    });
  });

  app.put("/proxy-applications/:applicationId/bots/policies", {
    preHandler: [requireSession, createRateLimit(20, 60_000)],
    schema: {
      tags: ["Bot Management"],
      params: policyParams,
      querystring: z.object({ organizationId: z.uuid() }),
      body: policyUpdateSchema,
    },
  }, async (request, reply) => {
    const application = await findApplication(
      server,
      request.query.organizationId,
      request.params.applicationId,
    );
    if (!application) {
      return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    }
    const member = await requireOrganizationMember(
      request,
      reply,
      application.organizationId,
      elevatedOrganizationRoles,
    );
    if (!member) return;

    let hostname: string | null = request.body.hostname;
    if (hostname) {
      try {
        hostname = normalizeProxyHostname(hostname);
      } catch {
        return sendApiError(reply, request.id, 400, "invalid_hostname", "Bot policy hostname is invalid");
      }
      const assigned = await server.prisma.proxyHostname.findFirst({
        where: {
          organizationId: application.organizationId,
          proxyApplicationId: application.id,
          hostname,
          removedAt: null,
        },
        select: { id: true },
      });
      if (!assigned) {
        return sendApiError(reply, request.id, 404, "hostname_not_found", "Hostname is not assigned to this application");
      }
    }

    const rateLimitIds = [...new Set(request.body.rules.flatMap((rule) =>
      rule.rateLimitPolicyId ? [rule.rateLimitPolicyId] : [],
    ))];
    if (rateLimitIds.length > 0) {
      const ratePolicies = await server.prisma.rateLimitPolicy.findMany({
        where: {
          id: { in: rateLimitIds },
          organizationId: application.organizationId,
          proxyApplicationId: application.id,
          enabled: true,
          action: "BLOCK",
          activationStatus: "ACTIVE",
          scopeTypes: { equals: ["SOURCE_IP"] },
          endpointPattern: null,
          methods: { isEmpty: true },
          OR: [
            { hostname: null },
            ...(hostname ? [{ hostname }] : []),
          ],
        },
        select: { id: true },
      });
      if (ratePolicies.length !== rateLimitIds.length) {
        return sendApiError(
          reply,
          request.id,
          400,
          "invalid_bot_rate_limit",
          "Bot RATE_LIMIT rules must use an active blocking source-IP policy for this application and hostname",
        );
      }
    }

    const { expectedVersion, ...policyFields } = request.body;
    const rules = rulesToJson(policyFields.rules);
    const result = await server.prisma.$transaction(async (transaction) => {
      await transaction.$queryRaw<Array<{ locked: string }>>`
        SELECT pg_advisory_xact_lock(
          hashtextextended(${`bot-policy:${application.organizationId}:${application.id}`}, 0)
        )::text AS "locked"
      `;
      const existing = await transaction.botManagementPolicy.findFirst({
        where: hostname === null
          ? {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            hostname: null,
          }
          : {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            hostname,
          },
      });
      if (!existing) {
        if (expectedVersion !== undefined) return "stale" as const;
        const count = await transaction.botManagementPolicy.count({
          where: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
          },
        });
        if (count >= 100) return null;
      } else if (expectedVersion !== undefined && expectedVersion !== existing.version) {
        return "stale" as const;
      }
      const data = {
        hostname,
        enabled: policyFields.enabled,
        defaultAction: policyFields.defaultAction,
        rules,
        frequencyLimit: policyFields.frequencyLimit,
        burstIntervalMs: policyFields.burstIntervalMs,
        mitigationSeconds: policyFields.mitigationSeconds,
        status: "PENDING" as const,
        desiredHash: null,
        failureCode: null,
        ...(existing ? { version: existing.version + 1 } : {}),
      };
      const policy = existing
        ? await transaction.botManagementPolicy.update({
          where: { id: existing.id },
          data,
        })
        : await transaction.botManagementPolicy.create({
          data: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            ...data,
          },
        });
      const snapshot = policySnapshot({
        hostname: policy.hostname,
        enabled: policy.enabled,
        defaultAction: defaultActionForSnapshot(policy.defaultAction),
        rules,
        frequencyLimit: policy.frequencyLimit,
        burstIntervalMs: policy.burstIntervalMs,
        mitigationSeconds: policy.mitigationSeconds,
        version: policy.version,
      });
      await transaction.botManagementPolicyVersion.create({
        data: {
          organizationId: application.organizationId,
          policyId: policy.id,
          version: policy.version,
          snapshot,
          createdById: member.userId,
        },
      });
      const history = await transaction.botManagementPolicyVersion.findMany({
        where: { policyId: policy.id },
        orderBy: [{ version: "desc" }],
        skip: 100,
        select: { id: true },
      });
      if (history.length > 0) {
        await transaction.botManagementPolicyVersion.deleteMany({
          where: { id: { in: history.map((row) => row.id) } },
        });
      }
      await recordAudit(transaction, {
        actorId: member.userId,
        organizationId: application.organizationId,
        action: existing ? "bot_management.policy_updated" : "bot_management.policy_created",
        resourceType: "bot_management_policy",
        resourceId: policy.id,
        requestId: request.id,
        metadata: {
          proxyApplicationId: application.id,
          hostname,
          enabled: policy.enabled,
          version: policy.version,
          ruleCount: policyFields.rules.length,
        },
      });
      return policy;
    });
    if (result === "stale") {
      return sendApiError(reply, request.id, 409, "stale_policy_version", "Bot policy was changed by another request; reload and retry");
    }
    if (!result) {
      return sendApiError(reply, request.id, 409, "policy_limit_reached", "An application may configure at most 100 bot policies");
    }
    return reply.send({ policy: result });
  });

  app.post("/proxy-applications/:applicationId/bots/activate", {
    preHandler: [requireSession, createRateLimit(10, 60_000)],
    schema: {
      tags: ["Bot Management"],
      params: policyParams,
      querystring: z.object({ organizationId: z.uuid() }),
    },
  }, async (request, reply) => {
    const application = await findApplication(
      server,
      request.query.organizationId,
      request.params.applicationId,
    );
    if (!application) {
      return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    }
    const member = await requireOrganizationMember(
      request,
      reply,
      application.organizationId,
      elevatedOrganizationRoles,
    );
    if (!member) return;
    try {
      const activated = await server.prisma.$transaction(async (transaction) => {
        const version = await createProxyConfigurationVersion(
          transaction,
          application.organizationId,
          application.id,
          member.userId,
          {
            localDevelopmentOriginAddresses:
              server.appConfig.proxyLocalDevelopmentOriginAddresses,
          },
        );
        const activation = await activateProxyConfigurationVersion(
          transaction,
          application.organizationId,
          application.id,
          version.id,
          member.userId,
          request.id,
        );
        await transaction.botManagementPolicy.updateMany({
          where: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
          },
          data: {
            status: "PENDING",
            desiredHash: version.snapshotHash,
            failureCode: null,
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: application.organizationId,
          action: "bot_management.configuration_activated",
          resourceType: "bot_management_policy",
          resourceId: application.id,
          requestId: request.id,
          metadata: { version: version.version, snapshotHash: version.snapshotHash },
        });
        return { version, activation };
      });
      return reply.send({
        status: "PENDING",
        configurationVersion: activated.version.version,
        snapshotHash: activated.version.snapshotHash,
        activation: activated.activation.status,
      });
    } catch (error) {
      if (error instanceof ProxyControlError) {
        return sendApiError(reply, request.id, 400, error.code, error.message);
      }
      throw error;
    }
  });

  app.get("/proxy-applications/:applicationId/bots/events", {
    preHandler: requireSession,
    schema: {
      tags: ["Bot Management"],
      params: policyParams,
      querystring: eventQuery,
    },
  }, async (request, reply) => {
    const application = await findApplication(
      server,
      request.query.organizationId,
      request.params.applicationId,
    );
    if (!application) {
      return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    }
    const member = await requireOrganizationMember(request, reply, application.organizationId);
    if (!member) return;
    let hostname: string | undefined;
    if (request.query.hostname) {
      try {
        hostname = normalizeProxyHostname(request.query.hostname);
      } catch {
        return sendApiError(reply, request.id, 400, "invalid_hostname", "Hostname filter is invalid");
      }
    }
    const events = await server.prisma.botManagementEvent.findMany({
      where: {
        organizationId: application.organizationId,
        proxyApplicationId: application.id,
        ...(request.query.classification ? { classification: request.query.classification } : {}),
        ...(request.query.action ? { action: request.query.action } : {}),
        ...(hostname ? { hostname } : {}),
      },
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      take: request.query.limit + 1,
      ...(request.query.cursor ? { cursor: { id: request.query.cursor }, skip: 1 } : {}),
      select: {
        id: true,
        hostname: true,
        classification: true,
        confidenceMax: true,
        reasonSignals: true,
        action: true,
        policyVersion: true,
        verifiedCrawler: true,
        requestCount: true,
        bucketAt: true,
        lastSeenAt: true,
        correlationId: true,
      },
    });
    const page = events.slice(0, request.query.limit);
    return reply.send({
      events: page.map((event) => ({ ...event, requestCount: Number(event.requestCount) })),
      nextCursor: events.length > request.query.limit ? page.at(-1)?.id ?? null : null,
    });
  });

  app.get("/proxy-applications/:applicationId/bots/analytics", {
    preHandler: requireSession,
    schema: {
      tags: ["Bot Management"],
      params: policyParams,
      querystring: z.object({
        organizationId: z.uuid(),
        hours: z.coerce.number().int().min(1).max(720).default(24),
      }),
    },
  }, async (request, reply) => {
    const application = await findApplication(
      server,
      request.query.organizationId,
      request.params.applicationId,
    );
    if (!application) {
      return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    }
    const member = await requireOrganizationMember(request, reply, application.organizationId);
    if (!member) return;
    const since = new Date(Date.now() - request.query.hours * 60 * 60_000);
    const [groups, botRateLimited] = await Promise.all([
      server.prisma.botManagementEvent.groupBy({
        by: ["classification", "action", "verifiedCrawler"],
        where: {
          organizationId: application.organizationId,
          proxyApplicationId: application.id,
          createdAt: { gte: since },
        },
        _sum: { requestCount: true },
      }),
      server.prisma.rateLimitEvent.count({
        where: {
          organizationId: application.organizationId,
          proxyApplicationId: application.id,
          enforcementSource: "BOT_MANAGEMENT",
          action: "BLOCK",
          exceeded: true,
          createdAt: { gte: since },
        },
      }),
    ]);
    const classifications: Record<string, number> = {};
    const actions: Record<string, number> = {};
    const crawlers: Record<string, number> = {};
    let requests = 0;
    for (const group of groups) {
      const count = Number(group._sum.requestCount ?? 0n);
      requests += count;
      classifications[group.classification] =
        (classifications[group.classification] ?? 0) + count;
      actions[group.action] = (actions[group.action] ?? 0) + count;
      if (group.verifiedCrawler) {
        crawlers[group.verifiedCrawler] = (crawlers[group.verifiedCrawler] ?? 0) + count;
      }
    }
    return reply.send({
      since,
      requests,
      classifications,
      actions,
      verifiedCrawlers: crawlers,
      botRateLimited,
    });
  });

  app.get("/proxy-applications/:applicationId/bots/policies/:policyId/versions", {
    preHandler: requireSession,
    schema: {
      tags: ["Bot Management"],
      params: z.object({ applicationId: z.uuid(), policyId: z.uuid() }),
      querystring: z.object({ organizationId: z.uuid() }),
    },
  }, async (request, reply) => {
    const application = await findApplication(
      server,
      request.query.organizationId,
      request.params.applicationId,
    );
    if (!application) {
      return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    }
    const member = await requireOrganizationMember(request, reply, application.organizationId);
    if (!member) return;
    const versions = await server.prisma.botManagementPolicyVersion.findMany({
      where: {
        organizationId: application.organizationId,
        policy: {
          proxyApplicationId: application.id,
          id: request.params.policyId,
        },
      },
      orderBy: [{ version: "desc" }],
      take: 100,
      select: { id: true, version: true, snapshot: true, createdAt: true, createdById: true },
    });
    return reply.send({ versions });
  });

  app.post("/proxy-applications/:applicationId/bots/policies/:policyId/rollback", {
    preHandler: [requireSession, createRateLimit(10, 60_000)],
    schema: {
      tags: ["Bot Management"],
      params: z.object({ applicationId: z.uuid(), policyId: z.uuid() }),
      querystring: z.object({ organizationId: z.uuid() }),
      body: z.object({
        version: z.number().int().positive(),
        expectedVersion: z.number().int().positive().optional(),
      }).strict(),
    },
  }, async (request, reply) => {
    const application = await findApplication(
      server,
      request.query.organizationId,
      request.params.applicationId,
    );
    if (!application) {
      return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    }
    const member = await requireOrganizationMember(
      request,
      reply,
      application.organizationId,
      elevatedOrganizationRoles,
    );
    if (!member) return;

    const result = await server.prisma.$transaction(async (transaction) => {
      await transaction.$queryRaw<Array<{ locked: string }>>`
        SELECT pg_advisory_xact_lock(
          hashtextextended(${`bot-policy:${application.organizationId}:${application.id}`}, 0)
        )::text AS "locked"
      `;
      const policy = await transaction.botManagementPolicy.findFirst({
        where: {
          id: request.params.policyId,
          organizationId: application.organizationId,
          proxyApplicationId: application.id,
        },
      });
      if (!policy) return { error: "not_found" as const };
      if (
        request.body.expectedVersion !== undefined &&
        request.body.expectedVersion !== policy.version
      ) {
        return { error: "stale" as const };
      }
      const historicalVersion = await transaction.botManagementPolicyVersion.findFirst({
        where: {
          organizationId: application.organizationId,
          policyId: policy.id,
          version: request.body.version,
        },
        select: { snapshot: true },
      });
      if (!historicalVersion) return { error: "version_not_found" as const };
      const snapshot = policyVersionSnapshotSchema.safeParse(historicalVersion.snapshot);
      if (!snapshot.success) return { error: "invalid_snapshot" as const };

      let hostname: string | null = snapshot.data.hostname;
      if (hostname) {
        try {
          hostname = normalizeProxyHostname(hostname);
        } catch {
          return { error: "invalid_snapshot" as const };
        }
        const assigned = await transaction.proxyHostname.findFirst({
          where: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            hostname,
            removedAt: null,
          },
          select: { id: true },
        });
        if (!assigned) return { error: "hostname_not_found" as const };
      }

      const rules = rulesToJson(snapshot.data.rules);
      const rateLimitIds = [...new Set(snapshot.data.rules.flatMap((rule) =>
        rule.rateLimitPolicyId ? [rule.rateLimitPolicyId] : [],
      ))];
      if (rateLimitIds.length > 0) {
        const ratePolicies = await transaction.rateLimitPolicy.findMany({
          where: {
            id: { in: rateLimitIds },
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            enabled: true,
            action: "BLOCK",
            activationStatus: "ACTIVE",
            scopeTypes: { equals: ["SOURCE_IP"] },
            endpointPattern: null,
            methods: { isEmpty: true },
            OR: [
              { hostname: null },
              ...(hostname ? [{ hostname }] : []),
            ],
          },
          select: { id: true },
        });
        if (ratePolicies.length !== rateLimitIds.length) {
          return { error: "invalid_rate_limit" as const };
        }
      }

      const version = policy.version + 1;
      const rolledBack = await transaction.botManagementPolicy.update({
        where: { id: policy.id },
        data: {
          hostname,
          enabled: snapshot.data.enabled,
          defaultAction: snapshot.data.defaultAction,
          rules,
          frequencyLimit: snapshot.data.frequencyLimit,
          burstIntervalMs: snapshot.data.burstIntervalMs,
          mitigationSeconds: snapshot.data.mitigationSeconds,
          version,
          status: "PENDING",
          desiredHash: null,
          failureCode: null,
        },
      });
      const nextSnapshot = policySnapshot({
        hostname,
        enabled: rolledBack.enabled,
        defaultAction: defaultActionForSnapshot(rolledBack.defaultAction),
        rules,
        frequencyLimit: rolledBack.frequencyLimit,
        burstIntervalMs: rolledBack.burstIntervalMs,
        mitigationSeconds: rolledBack.mitigationSeconds,
        version,
      });
      await transaction.botManagementPolicyVersion.create({
        data: {
          organizationId: application.organizationId,
          policyId: policy.id,
          version,
          snapshot: nextSnapshot,
          createdById: member.userId,
        },
      });
      const history = await transaction.botManagementPolicyVersion.findMany({
        where: { policyId: policy.id },
        orderBy: [{ version: "desc" }],
        skip: 100,
        select: { id: true },
      });
      if (history.length > 0) {
        await transaction.botManagementPolicyVersion.deleteMany({
          where: { id: { in: history.map((row) => row.id) } },
        });
      }
      await recordAudit(transaction, {
        actorId: member.userId,
        organizationId: application.organizationId,
        action: "bot_management.policy_rolled_back",
        resourceType: "bot_management_policy",
        resourceId: policy.id,
        requestId: request.id,
        metadata: {
          proxyApplicationId: application.id,
          restoredVersion: request.body.version,
          version,
          hostname,
        },
      });
      return { policy: rolledBack };
    });

    if ("error" in result) {
      if (result.error === "stale") {
        return sendApiError(reply, request.id, 409, "stale_policy_version", "Bot policy was changed by another request; reload and retry");
      }
      if (result.error === "not_found" || result.error === "version_not_found") {
        return sendApiError(reply, request.id, 404, "not_found", "Bot policy version not found");
      }
      if (result.error === "hostname_not_found") {
        return sendApiError(reply, request.id, 400, "hostname_not_found", "Historical hostname is no longer assigned");
      }
      if (result.error === "invalid_rate_limit") {
        return sendApiError(reply, request.id, 400, "invalid_bot_rate_limit", "Historical RATE_LIMIT rule no longer references an active compatible policy");
      }
      return sendApiError(reply, request.id, 409, "invalid_policy_snapshot", "Historical bot policy data is invalid");
    }
    return reply.send({ policy: result.policy });
  });
}
