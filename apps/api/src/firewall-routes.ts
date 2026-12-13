import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { Prisma } from "./generated/prisma/client.js";
import { requireSession } from "./auth.js";
import { elevatedOrganizationRoles, requireOrganizationMember } from "./authorization.js";
import { createRateLimit, recordAudit, sendApiError } from "./common.js";
import {
  firewallPolicyBodySchema,
  firewallSnapshotSchema,
  parseStoredFirewallRules,
  type FirewallPolicyBody,
} from "./firewall-policy.js";
import {
  activateProxyConfigurationVersion,
  createProxyConfigurationVersion,
  ProxyControlError,
} from "./proxy-control.js";

const appParams = z.object({ applicationId: z.uuid() });
const policyParams = z.object({ policyId: z.uuid() });
const organizationQuery = z.object({ organizationId: z.uuid() });
const actions = ["ALLOW", "BLOCK", "LOG"] as const;
const eventQuery = z.object({
  organizationId: z.uuid(),
  action: z.enum(actions).optional(),
  hostname: z.string().trim().min(1).max(253).optional(),
  hours: z.coerce.number().int().min(1).max(168).default(24),
  cursor: z.uuid().optional(),
  limit: z.coerce.number().int().min(1).max(100).default(50),
});

type FirewallPolicySnapshotInput = Omit<FirewallPolicyBody, "expectedVersion"> & {
  readonly version: number;
};

function policySnapshot(
  policy: FirewallPolicySnapshotInput,
): Prisma.InputJsonObject {
  return {
    hostname: policy.hostname,
    enabled: policy.enabled,
    defaultAction: policy.defaultAction,
    rules: policy.rules.map((rule): Prisma.InputJsonValue => ({
      id: rule.id,
      name: rule.name,
      priority: rule.priority,
      network: rule.network,
      action: rule.action,
      enabled: rule.enabled,
      startsAt: rule.startsAt,
      expiresAt: rule.expiresAt,
    })),
    version: policy.version,
  };
}

function rulesToJson(rules: FirewallPolicyBody["rules"]): Prisma.InputJsonArray {
  return rules.map((rule): Prisma.InputJsonValue => ({
    id: rule.id,
    name: rule.name,
    priority: rule.priority,
    network: rule.network,
    action: rule.action,
    enabled: rule.enabled,
    startsAt: rule.startsAt,
    expiresAt: rule.expiresAt,
  }));
}

function policyResponse(policy: {
  readonly id: string;
  readonly hostname: string;
  readonly enabled: boolean;
  readonly defaultAction: "ALLOW" | "BLOCK" | "LOG";
  readonly rules: unknown;
  readonly version: number;
  readonly status: string;
  readonly desiredHash: string | null;
  readonly runtimeHash: string | null;
  readonly runtimeGeneration: number | null;
  readonly failureCode: string | null;
  readonly activatedAt: Date | null;
  readonly updatedAt: Date;
}) {
  return {
    id: policy.id,
    hostname: policy.hostname || null,
    enabled: policy.enabled,
    defaultAction: policy.defaultAction,
    rules: parseStoredFirewallRules(policy.rules),
    version: policy.version,
    status: policy.status,
    desiredHash: policy.desiredHash,
    runtimeHash: policy.runtimeHash,
    runtimeGeneration: policy.runtimeGeneration,
    failureCode: policy.failureCode,
    activatedAt: policy.activatedAt,
    updatedAt: policy.updatedAt,
  };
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

async function validateHostnameAssignment(
  server: FastifyInstance,
  organizationId: string,
  applicationId: string,
  hostname: string | null,
): Promise<boolean> {
  if (hostname === null) return true;
  const assigned = await server.prisma.proxyHostname.findFirst({
    where: {
      organizationId,
      proxyApplicationId: applicationId,
      hostname,
      removedAt: null,
    },
    select: { id: true },
  });
  return assigned !== null;
}

export async function registerFirewallRoutes(server: FastifyInstance): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.get("/proxy-applications/:applicationId/firewall", {
    preHandler: requireSession,
    schema: {
      tags: ["Advanced Firewall"],
      params: appParams,
      querystring: organizationQuery,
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
    const policies = await server.prisma.firewallPolicy.findMany({
      where: {
        organizationId: application.organizationId,
        proxyApplicationId: application.id,
      },
      orderBy: [{ hostname: "asc" }, { createdAt: "asc" }],
    });
    return reply.send({
      policies: policies.map(policyResponse),
      intelligence: {
        asn: {
          available: false,
          provider: null,
          dataVersion: null,
          updatedAt: null,
          reason: "no_authoritative_asn_source_configured",
        },
        geoip: {
          available: false,
          provider: null,
          dataVersion: null,
          updatedAt: null,
          reason: "no_authoritative_geoip_source_configured",
        },
      },
      pipeline: [
        "DDOS",
        "BOT_MANAGEMENT",
        "RATE_LIMITING",
        "WAF",
        "ADVANCED_FIREWALL",
        "API_SECURITY",
        "CACHE",
        "ORIGIN",
      ],
    });
  });

  app.put("/proxy-applications/:applicationId/firewall/policies", {
    preHandler: [requireSession, createRateLimit(20, 60_000)],
    schema: {
      tags: ["Advanced Firewall"],
      params: appParams,
      querystring: organizationQuery,
      body: firewallPolicyBodySchema,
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
    if (!(await validateHostnameAssignment(
      server,
      application.organizationId,
      application.id,
      request.body.hostname,
    ))) {
      return sendApiError(reply, request.id, 404, "hostname_not_found", "Hostname is not assigned to this application");
    }

    const result = await server.prisma.$transaction(async (transaction) => {
      await transaction.$queryRaw<Array<{ locked: string }>>`
        SELECT pg_advisory_xact_lock(
          hashtextextended(${`firewall-policy:${application.organizationId}:${application.id}`}, 0)
        )::text AS "locked"
      `;
      const hostnameKey = request.body.hostname ?? "";
      const existing = await transaction.firewallPolicy.findFirst({
        where: {
          organizationId: application.organizationId,
          proxyApplicationId: application.id,
          hostname: hostnameKey,
        },
      });
      if (!existing) {
        if (request.body.expectedVersion !== undefined) return "stale";
        const count = await transaction.firewallPolicy.count({
          where: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
          },
        });
        if (count >= 100) return null;
      } else if (
        request.body.expectedVersion !== undefined &&
        request.body.expectedVersion !== existing.version
      ) {
        return "stale";
      }
      const rules = rulesToJson(request.body.rules);
      const version = (existing?.version ?? 0) + 1;
      const data = {
        hostname: hostnameKey,
        enabled: request.body.enabled,
        defaultAction: request.body.defaultAction,
        rules,
        version,
        status: "PENDING" as const,
        desiredHash: null,
        failureCode: null,
      };
      const policy = existing
        ? await transaction.firewallPolicy.update({
          where: { id: existing.id },
          data,
        })
        : await transaction.firewallPolicy.create({
          data: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            ...data,
          },
        });
      const snapshot = {
        ...request.body,
        rules: request.body.rules.map((rule) => ({ ...rule })),
        version: policy.version,
      };
      await transaction.firewallPolicyVersion.create({
        data: {
          organizationId: application.organizationId,
          policyId: policy.id,
          version: policy.version,
          snapshot: policySnapshot(snapshot),
          createdById: member.userId,
        },
      });
      const oldVersions = await transaction.firewallPolicyVersion.findMany({
        where: { policyId: policy.id },
        orderBy: [{ version: "desc" }],
        skip: 100,
        select: { id: true },
      });
      if (oldVersions.length > 0) {
        await transaction.firewallPolicyVersion.deleteMany({
          where: { id: { in: oldVersions.map((row) => row.id) } },
        });
      }
      await recordAudit(transaction, {
        actorId: member.userId,
        organizationId: application.organizationId,
        action: existing
          ? "advanced_firewall.policy_updated"
          : "advanced_firewall.policy_created",
        resourceType: "firewall_policy",
        resourceId: policy.id,
        requestId: request.id,
        metadata: {
          proxyApplicationId: application.id,
          hostname: policy.hostname || null,
          enabled: policy.enabled,
          defaultAction: policy.defaultAction,
          version: policy.version,
          ruleCount: request.body.rules.length,
        },
      });
      return policy;
    });
    if (result === "stale") {
      return sendApiError(reply, request.id, 409, "stale_policy_version", "Firewall policy was changed by another request; reload and retry");
    }
    if (!result) {
      return sendApiError(reply, request.id, 409, "policy_limit_reached", "An application may configure at most 100 firewall policies");
    }
    return reply.send({ policy: policyResponse(result) });
  });

  app.delete("/firewall/policies/:policyId", {
    preHandler: [requireSession, createRateLimit(10, 60_000)],
    schema: {
      tags: ["Advanced Firewall"],
      params: policyParams,
      querystring: organizationQuery,
    },
  }, async (request, reply) => {
    const policy = await server.prisma.firewallPolicy.findFirst({
      where: {
        id: request.params.policyId,
        organizationId: request.query.organizationId,
      },
      select: { id: true, organizationId: true, proxyApplicationId: true, hostname: true, version: true },
    });
    if (!policy) {
      return sendApiError(reply, request.id, 404, "not_found", "Firewall policy not found");
    }
    const member = await requireOrganizationMember(
      request,
      reply,
      policy.organizationId,
      elevatedOrganizationRoles,
    );
    if (!member) return;
    await server.prisma.$transaction(async (transaction) => {
      await transaction.$queryRaw<Array<{ locked: string }>>`
        SELECT pg_advisory_xact_lock(
          hashtextextended(${`firewall-policy:${policy.organizationId}:${policy.proxyApplicationId}`}, 0)
        )::text AS "locked"
      `;
      const current = await transaction.firewallPolicy.findFirst({
        where: { id: policy.id, organizationId: policy.organizationId },
        select: { id: true },
      });
      if (!current) return;
      await transaction.firewallPolicy.delete({ where: { id: current.id } });
      await recordAudit(transaction, {
        actorId: member.userId,
        organizationId: policy.organizationId,
        action: "advanced_firewall.policy_deleted",
        resourceType: "firewall_policy",
        resourceId: policy.id,
        requestId: request.id,
        metadata: {
          proxyApplicationId: policy.proxyApplicationId,
          hostname: policy.hostname || null,
          version: policy.version,
        },
      });
    });
    return reply.send({ deleted: true, policyId: policy.id });
  });

  app.post("/proxy-applications/:applicationId/firewall/activate", {
    preHandler: [requireSession, createRateLimit(10, 60_000)],
    schema: {
      tags: ["Advanced Firewall"],
      params: appParams,
      querystring: organizationQuery,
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
      const result = await server.prisma.$transaction(async (transaction) => {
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
        await transaction.firewallPolicy.updateMany({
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
          action: "advanced_firewall.configuration_activated",
          resourceType: "firewall_policy",
          resourceId: application.id,
          requestId: request.id,
          metadata: {
            version: version.version,
            snapshotHash: version.snapshotHash,
          },
        });
        return { version, activation };
      });
      return reply.send({
        status: "PENDING",
        configurationVersion: result.version.version,
        snapshotHash: result.version.snapshotHash,
        activation: result.activation.status,
      });
    } catch (error) {
      if (error instanceof ProxyControlError) {
        return sendApiError(reply, request.id, 400, error.code, error.message);
      }
      throw error;
    }
  });

  app.get("/firewall/policies/:policyId/history", {
    preHandler: requireSession,
    schema: {
      tags: ["Advanced Firewall"],
      params: policyParams,
      querystring: organizationQuery,
    },
  }, async (request, reply) => {
    const policy = await server.prisma.firewallPolicy.findFirst({
      where: {
        id: request.params.policyId,
        organizationId: request.query.organizationId,
      },
      select: { id: true, organizationId: true },
    });
    if (!policy) {
      return sendApiError(reply, request.id, 404, "not_found", "Firewall policy not found");
    }
    const member = await requireOrganizationMember(request, reply, policy.organizationId);
    if (!member) return;
    const versions = await server.prisma.firewallPolicyVersion.findMany({
      where: {
        organizationId: policy.organizationId,
        policyId: policy.id,
      },
      orderBy: [{ version: "desc" }],
      take: 100,
    });
    return reply.send({ versions });
  });

  app.post("/firewall/policies/:policyId/rollback", {
    preHandler: [requireSession, createRateLimit(10, 60_000)],
    schema: {
      tags: ["Advanced Firewall"],
      params: policyParams,
      querystring: organizationQuery,
      body: z.object({
        version: z.number().int().positive(),
        expectedVersion: z.number().int().positive().optional(),
      }).strict(),
    },
  }, async (request, reply) => {
    const policy = await server.prisma.firewallPolicy.findFirst({
      where: {
        id: request.params.policyId,
        organizationId: request.query.organizationId,
      },
    });
    if (!policy) {
      return sendApiError(reply, request.id, 404, "not_found", "Firewall policy not found");
    }
    const member = await requireOrganizationMember(
      request,
      reply,
      policy.organizationId,
      elevatedOrganizationRoles,
    );
    if (!member) return;
    const historical = await server.prisma.firewallPolicyVersion.findFirst({
      where: {
        organizationId: policy.organizationId,
        policyId: policy.id,
        version: request.body.version,
      },
    });
    if (!historical) {
      return sendApiError(reply, request.id, 404, "version_not_found", "Firewall policy version was not found");
    }
    const snapshotResult = firewallSnapshotSchema.safeParse(historical.snapshot);
    if (!snapshotResult.success) {
      return sendApiError(reply, request.id, 409, "invalid_policy_snapshot", "Firewall policy version is invalid");
    }
    const snapshot = snapshotResult.data;
    if ((snapshot.hostname ?? "") !== policy.hostname) {
      return sendApiError(reply, request.id, 409, "invalid_policy_snapshot", "Firewall policy scope cannot be changed by rollback");
    }
    if (!(await validateHostnameAssignment(
      server,
      policy.organizationId,
      policy.proxyApplicationId,
      snapshot.hostname,
    ))) {
      return sendApiError(reply, request.id, 409, "hostname_not_found", "Firewall policy hostname is no longer assigned");
    }
    const result = await server.prisma.$transaction(async (transaction) => {
      await transaction.$queryRaw<Array<{ locked: string }>>`
        SELECT pg_advisory_xact_lock(
          hashtextextended(${`firewall-policy:${policy.organizationId}:${policy.proxyApplicationId}`}, 0)
        )::text AS "locked"
      `;
      const current = await transaction.firewallPolicy.findFirstOrThrow({
        where: { id: policy.id, organizationId: policy.organizationId },
      });
      if (
        request.body.expectedVersion !== undefined &&
        request.body.expectedVersion !== current.version
      ) {
        return "stale" as const;
      }
      const nextVersion = current.version + 1;
      const rules = rulesToJson(snapshot.rules);
      const updated = await transaction.firewallPolicy.update({
        where: { id: current.id },
        data: {
          enabled: snapshot.enabled,
          defaultAction: snapshot.defaultAction,
          rules,
          version: nextVersion,
          status: "PENDING",
          desiredHash: null,
          failureCode: null,
        },
      });
      await transaction.firewallPolicyVersion.create({
        data: {
          organizationId: policy.organizationId,
          policyId: policy.id,
          version: nextVersion,
          snapshot: policySnapshot({ ...snapshot, version: nextVersion }),
          createdById: member.userId,
        },
      });
      await recordAudit(transaction, {
        actorId: member.userId,
        organizationId: policy.organizationId,
        action: "advanced_firewall.policy_rolled_back",
        resourceType: "firewall_policy",
        resourceId: policy.id,
        requestId: request.id,
        metadata: {
          restoredVersion: request.body.version,
          newVersion: nextVersion,
        },
      });
      return updated;
    });
    if (result === "stale") {
      return sendApiError(reply, request.id, 409, "stale_policy_version", "Firewall policy was changed by another request; reload and retry");
    }
    return reply.send({ policy: policyResponse(result) });
  });

  app.get("/proxy-applications/:applicationId/firewall/events", {
    preHandler: requireSession,
    schema: {
      tags: ["Advanced Firewall"],
      params: appParams,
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
    const cutoff = new Date(Date.now() - request.query.hours * 60 * 60 * 1_000);
    const events = await server.prisma.firewallSecurityEvent.findMany({
      where: {
        organizationId: application.organizationId,
        proxyApplicationId: application.id,
        createdAt: { gte: cutoff },
        ...(request.query.action ? { action: request.query.action } : {}),
        ...(request.query.hostname ? { hostname: request.query.hostname } : {}),
      },
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      take: request.query.limit + 1,
      ...(request.query.cursor ? { cursor: { id: request.query.cursor }, skip: 1 } : {}),
    });
    const page = events.slice(0, request.query.limit);
    return reply.send({
      events: page.map((event) => ({
        id: event.id,
        hostname: event.hostname,
        policyId: event.policyId,
        ruleId: event.ruleId || null,
        policyVersion: event.policyVersion,
        action: event.action,
        sourceIdentity: "hashed",
        ipFamily: event.ipFamily,
        matchedNetwork: event.matchedNetwork,
        method: event.method,
        normalizedPath: event.normalizedPath,
        requestCount: event.requestCount.toString(),
        correlationId: event.correlationId,
        createdAt: event.createdAt,
        lastSeenAt: event.lastSeenAt,
      })),
      nextCursor: events.length > request.query.limit
        ? page.at(-1)?.id ?? null
        : null,
    });
  });

  app.get("/proxy-applications/:applicationId/firewall/analytics", {
    preHandler: requireSession,
    schema: {
      tags: ["Advanced Firewall"],
      params: appParams,
      querystring: z.object({
        organizationId: z.uuid(),
        hours: z.coerce.number().int().min(1).max(168).default(24),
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
    const since = new Date(Date.now() - request.query.hours * 60 * 60 * 1_000);
    const grouped = await server.prisma.firewallSecurityEvent.groupBy({
      by: ["action"],
      where: {
        organizationId: application.organizationId,
        proxyApplicationId: application.id,
        createdAt: { gte: since },
      },
      _sum: { requestCount: true },
    });
    const counts = { ALLOW: 0n, BLOCK: 0n, LOG: 0n };
    for (const row of grouped) counts[row.action] = row._sum.requestCount ?? 0n;
    return reply.send({
      since,
      actions: {
        ALLOW: counts.ALLOW.toString(),
        BLOCK: counts.BLOCK.toString(),
        LOG: counts.LOG.toString(),
      },
      total: (counts.ALLOW + counts.BLOCK + counts.LOG).toString(),
    });
  });

  app.post("/proxy-applications/:applicationId/firewall/events/retention", {
    preHandler: [requireSession, createRateLimit(2, 60_000)],
    schema: {
      tags: ["Advanced Firewall"],
      params: appParams,
      querystring: organizationQuery,
      body: z.object({ retentionDays: z.number().int().min(1).max(30) }).strict(),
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
    const cutoff = new Date(Date.now() - request.body.retentionDays * 24 * 60 * 60 * 1_000);
    const deleted = await server.prisma.$queryRaw<Array<{ id: string }>>`
      WITH expired AS (
        SELECT "id" FROM "FirewallSecurityEvent"
        WHERE "organizationId" = ${application.organizationId}::uuid
          AND "proxyApplicationId" = ${application.id}::uuid
          AND "createdAt" < ${cutoff}
        ORDER BY "createdAt" ASC
        LIMIT 5000
      )
      DELETE FROM "FirewallSecurityEvent" AS event
      USING expired
      WHERE event."id" = expired."id"
      RETURNING event."id"::text AS "id"
    `;
    await recordAudit(server.prisma as never, {
      actorId: member.userId,
      organizationId: application.organizationId,
      action: "advanced_firewall.events_retention_applied",
      resourceType: "firewall_security_events",
      resourceId: application.id,
      requestId: request.id,
      metadata: {
        retentionDays: request.body.retentionDays,
        deletedCount: deleted.length,
        moreMayRemain: deleted.length === 5_000,
      },
    });
    return reply.send({
      deleted: deleted.length,
      cutoff,
      moreMayRemain: deleted.length === 5_000,
    });
  });
}
