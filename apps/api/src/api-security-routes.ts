import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { Prisma } from "./generated/prisma/client.js";
import { requireSession } from "./auth.js";
import { projectWriteRoles, requireOrganizationMember } from "./authorization.js";
import { createRateLimit, recordAudit, sendApiError } from "./common.js";
import { parseOpenApiSpec, validateOpenApiReferences } from "./api-security.js";
import { activateProxyConfigurationVersion, createProxyConfigurationVersion, ProxyControlError } from "./proxy-control.js";
import { normalizeProxyHostname } from "./proxy-config.js";

const appParams = z.object({ applicationId: z.uuid() });
const policyParams = z.object({ policyId: z.uuid() });
const schemaParams = z.object({ schemaId: z.uuid() });
const organizationQuery = z.object({ organizationId: z.uuid() });
const schemaVersionParams = z.object({ schemaId: z.uuid(), version: z.coerce.number().int().positive() });
const policyVersionParams = z.object({ policyId: z.uuid(), version: z.coerce.number().int().positive() });
const policySnapshotSchema = z.object({
  hostname: z.string().min(1).max(253),
  enabled: z.boolean(),
  mode: z.enum(["MONITOR", "ENFORCE"]),
  maxRequestBodyBytes: z.number().int().min(1024).max(262144),
  invalidRequestThreshold: z.number().int().positive(),
  invalidRequestWindowMs: z.number().int().positive(),
  endpointRequestThreshold: z.number().int().positive(),
  endpointWindowMs: z.number().int().positive(),
  authFailureThreshold: z.number().int().positive(),
  authFailureWindowMs: z.number().int().positive(),
  expensivePathPrefixes: z.array(z.string().min(1).max(512)).max(100),
  version: z.number().int().positive(),
}).strict();

async function findApplication(server: FastifyInstance, organizationId: string, applicationId: string) {
  return server.prisma.proxyApplication.findFirst({
    where: { id: applicationId, organizationId, archivedAt: null },
    select: { id: true, organizationId: true },
  });
}

async function findEligibleHostname(
  server: FastifyInstance,
  organizationId: string,
  applicationId: string,
  hostname: string,
) {
  let normalized: string;
  try {
    normalized = normalizeProxyHostname(hostname);
  } catch {
    return null;
  }
  const record = await server.prisma.proxyHostname.findFirst({
    where: {
      organizationId,
      proxyApplicationId: applicationId,
      hostname: normalized,
      status: "ENABLED",
      enabled: true,
      verificationStatus: "VERIFIED",
      removedAt: null,
    },
    select: { hostname: true },
  });
  return record;
}

function policySnapshot(policy: {
  hostname: string;
  enabled: boolean;
  mode: "MONITOR"|"ENFORCE";
  maxRequestBodyBytes: number;
  invalidRequestThreshold: number;
  invalidRequestWindowMs: number;
  endpointRequestThreshold: number;
  endpointWindowMs: number;
  authFailureThreshold: number;
  authFailureWindowMs: number;
  expensivePathPrefixes: readonly string[];
  version: number;
}) {
  return {
    hostname: policy.hostname,
    enabled: policy.enabled,
    mode: policy.mode,
    maxRequestBodyBytes: policy.maxRequestBodyBytes,
    invalidRequestThreshold: policy.invalidRequestThreshold,
    invalidRequestWindowMs: policy.invalidRequestWindowMs,
    endpointRequestThreshold: policy.endpointRequestThreshold,
    endpointWindowMs: policy.endpointWindowMs,
    authFailureThreshold: policy.authFailureThreshold,
    authFailureWindowMs: policy.authFailureWindowMs,
    expensivePathPrefixes: [...policy.expensivePathPrefixes],
    version: policy.version,
  };
}

export async function registerApiSecurityRoutes(server: FastifyInstance): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.get("/proxy-applications/:applicationId/api-security/discovery", {
    preHandler: requireSession,
    schema: { tags: ["API Security"], params: appParams, querystring: organizationQuery },
  }, async (request, reply) => {
    const application = await findApplication(server, request.query.organizationId, request.params.applicationId);
    if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    const member = await requireOrganizationMember(request, reply, application.organizationId);
    if (!member) return;
    const endpoints = await server.prisma.apiDiscoveredEndpoint.findMany({
      where: { organizationId: application.organizationId, proxyApplicationId: application.id },
      orderBy: [{ lastSeenAt: "desc" }, { hostname: "asc" }, { routePattern: "asc" }],
      take: 500,
    });
    return reply.send({
      endpoints: endpoints.map((endpoint) => ({
        id: endpoint.id,
        hostname: endpoint.hostname,
        method: endpoint.method,
        routePattern: endpoint.routePattern,
        requestTypes: endpoint.requestTypes,
        responseTypes: endpoint.responseTypes,
        statusCodes: endpoint.statusCodes,
        requestCount: endpoint.requestCount.toString(),
        responseCount: endpoint.responseCount.toString(),
        firstSeenAt: endpoint.firstSeenAt,
        lastSeenAt: endpoint.lastSeenAt,
        firstStatusCode: endpoint.firstStatusCode,
        lastStatusCode: endpoint.lastStatusCode,
        verifiedSchema: endpoint.verifiedSchema,
      })),
      discoveredOnly: endpoints.filter((endpoint) => !endpoint.verifiedSchema).length,
    });
  });

  app.post("/proxy-applications/:applicationId/api-security/schemas/import", {
    preHandler: [requireSession, createRateLimit(10, 60_000)],
    schema: {
      tags: ["API Security"],
      params: appParams,
      querystring: organizationQuery,
      body: z.object({
        hostname: z.string().trim().min(1).max(253),
        name: z.string().trim().min(1).max(120).default("OpenAPI"),
        format: z.enum(["JSON","YAML"]),
        source: z.string().min(1).max(2_000_000),
        mode: z.enum(["MONITOR","ENFORCE"]).default("MONITOR"),
        enabled: z.boolean().default(false),
      }).strict(),
    },
  }, async (request, reply) => {
    const application = await findApplication(server, request.query.organizationId, request.params.applicationId);
    if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    const member = await requireOrganizationMember(request, reply, application.organizationId, projectWriteRoles);
    if (!member) return;
    const assignedHostname = await findEligibleHostname(
      server,
      application.organizationId,
      application.id,
      request.body.hostname,
    );
    if (!assignedHostname) return sendApiError(reply, request.id, 400, "hostname_not_eligible", "Hostname must be enabled, verified, and assigned to this application");
    let parsed;
    try {
      parsed = parseOpenApiSpec(request.body.source, request.body.format);
      validateOpenApiReferences(parsed.document);
    } catch (error) {
      return sendApiError(reply, request.id, 400, "invalid_openapi", error instanceof Error ? error.message : "OpenAPI validation failed");
    }
    const result = await server.prisma.$transaction(async (transaction) => {
      const existing = await transaction.apiSchema.findFirst({
        where: {
          organizationId: application.organizationId,
          proxyApplicationId: application.id,
          hostname: assignedHostname.hostname,
          name: request.body.name,
        },
      });
      const nextVersion = (existing?.version ?? 0) + 1;
      const specification = parsed.document as Prisma.InputJsonObject;
      const schema = existing
        ? await transaction.apiSchema.update({
            where: { id: existing.id },
            data: {
              sourceFormat: request.body.format,
              specification,
              specificationHash: parsed.hash,
              version: nextVersion,
              status: "PENDING",
              mode: request.body.mode,
              enabled: request.body.enabled,
              failureCode: null,
              activatedAt: null,
            },
          })
        : await transaction.apiSchema.create({
            data: {
              organizationId: application.organizationId,
              proxyApplicationId: application.id,
              hostname: assignedHostname.hostname,
              name: request.body.name,
              sourceFormat: request.body.format,
              specification,
              specificationHash: parsed.hash,
              version: nextVersion,
              status: "PENDING",
              mode: request.body.mode,
              enabled: request.body.enabled,
            },
          });
      await transaction.apiSchemaVersion.create({
        data: {
          organizationId: application.organizationId,
          schemaId: schema.id,
          version: nextVersion,
          specification,
          specificationHash: parsed.hash,
          mode: request.body.mode,
          enabled: request.body.enabled,
          createdById: member.userId,
        },
      });
      await recordAudit(transaction, {
        actorId: member.userId,
        organizationId: application.organizationId,
        action: existing ? "api_security.schema_updated" : "api_security.schema_imported",
        resourceType: "api_schema",
        resourceId: schema.id,
        requestId: request.id,
        metadata: { hostname: assignedHostname.hostname, version: nextVersion, operations: parsed.operations.length },
      });
      return schema;
    });
    return reply.code(201).send({
      schema: {
        id: result.id,
        hostname: result.hostname,
        name: result.name,
        version: result.version,
        status: result.status,
        mode: result.mode,
        enabled: result.enabled,
        specificationHash: result.specificationHash,
      },
      operations: parsed.operations.length,
    });
  });

  app.get("/proxy-applications/:applicationId/api-security/schemas", {
    preHandler: requireSession,
    schema: { tags: ["API Security"], params: appParams, querystring: organizationQuery },
  }, async (request, reply) => {
    const application = await findApplication(server, request.query.organizationId, request.params.applicationId);
    if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    const member = await requireOrganizationMember(request, reply, application.organizationId);
    if (!member) return;
    const schemas = await server.prisma.apiSchema.findMany({
      where: { organizationId: application.organizationId, proxyApplicationId: application.id },
      orderBy: [{ hostname: "asc" }, { name: "asc" }],
    });
    return reply.send({ schemas: schemas.map((schema) => ({
      id: schema.id,
      hostname: schema.hostname,
      name: schema.name,
      sourceFormat: schema.sourceFormat,
      version: schema.version,
      status: schema.status,
      mode: schema.mode,
      enabled: schema.enabled,
      specificationHash: schema.specificationHash,
      desiredHash: schema.desiredHash,
      runtimeHash: schema.runtimeHash,
      runtimeGeneration: schema.runtimeGeneration,
      failureCode: schema.failureCode,
      activatedAt: schema.activatedAt,
      updatedAt: schema.updatedAt,
    })) });
  });

  app.get("/api-security/schemas/:schemaId/history", {
    preHandler: requireSession,
    schema: { tags: ["API Security"], params: schemaParams, querystring: organizationQuery },
  }, async (request, reply) => {
    const schema = await server.prisma.apiSchema.findFirst({
      where: { id: request.params.schemaId, organizationId: request.query.organizationId },
      select: { id: true, organizationId: true },
    });
    if (!schema) return sendApiError(reply, request.id, 404, "not_found", "API schema not found");
    const member = await requireOrganizationMember(request, reply, schema.organizationId);
    if (!member) return;
    const versions = await server.prisma.apiSchemaVersion.findMany({
      where: { organizationId: schema.organizationId, schemaId: schema.id },
      orderBy: [{ version: "desc" }],
      take: 100,
    });
    return reply.send({ versions });
  });

  app.post("/api-security/schemas/:schemaId/rollback/:version", {
    preHandler: [requireSession, createRateLimit(10, 60_000)],
    schema: { tags: ["API Security"], params: schemaVersionParams, querystring: organizationQuery },
  }, async (request, reply) => {
    const schema = await server.prisma.apiSchema.findFirst({
      where: { id: request.params.schemaId, organizationId: request.query.organizationId },
    });
    if (!schema) return sendApiError(reply, request.id, 404, "not_found", "API schema not found");
    const member = await requireOrganizationMember(request, reply, schema.organizationId, projectWriteRoles);
    if (!member) return;
    const result = await server.prisma.$transaction(async (transaction) => {
      const historical = await transaction.apiSchemaVersion.findFirst({
        where: {
          organizationId: schema.organizationId,
          schemaId: schema.id,
          version: request.params.version,
        },
      });
      if (!historical) return null;
      const parsed = parseOpenApiSpec(JSON.stringify(historical.specification), "JSON");
      const nextVersion = schema.version + 1;
      const updated = await transaction.apiSchema.update({
        where: { id: schema.id },
        data: {
          specification: parsed.document as Prisma.InputJsonObject,
          specificationHash: parsed.hash,
          version: nextVersion,
          mode: historical.mode,
          enabled: historical.enabled,
          status: "PENDING",
          desiredHash: null,
          runtimeHash: null,
          runtimeGeneration: null,
          failureCode: null,
          activatedAt: null,
        },
      });
      await transaction.apiSchemaVersion.create({
        data: {
          organizationId: schema.organizationId,
          schemaId: schema.id,
          version: nextVersion,
          specification: parsed.document as Prisma.InputJsonObject,
          specificationHash: parsed.hash,
          mode: historical.mode,
          enabled: historical.enabled,
          createdById: member.userId,
        },
      });
      await recordAudit(transaction, {
        actorId: member.userId,
        organizationId: schema.organizationId,
        action: "api_security.schema_rollback_requested",
        resourceType: "api_schema",
        resourceId: schema.id,
        requestId: request.id,
        metadata: { restoredVersion: historical.version, version: nextVersion },
      });
      return updated;
    });
    if (!result) return sendApiError(reply, request.id, 404, "version_not_found", "API schema version not found");
    return reply.send({ schemaId: result.id, version: result.version, status: result.status, activated: false });
  });

  app.put("/proxy-applications/:applicationId/api-security/policies", {
    preHandler: [requireSession, createRateLimit(20, 60_000)],
    schema: {
      tags: ["API Security"],
      params: appParams,
      querystring: organizationQuery,
      body: z.object({
        expectedVersion: z.number().int().positive().optional(),
        hostname: z.string().trim().min(1).max(253),
        enabled: z.boolean(),
        mode: z.enum(["MONITOR","ENFORCE"]),
        maxRequestBodyBytes: z.number().int().min(1024).max(262144),
        invalidRequestThreshold: z.number().int().min(1).max(100000),
        invalidRequestWindowMs: z.number().int().min(1000).max(3600000),
        endpointRequestThreshold: z.number().int().min(1).max(100000),
        endpointWindowMs: z.number().int().min(1000).max(3600000),
        authFailureThreshold: z.number().int().min(1).max(100000),
        authFailureWindowMs: z.number().int().min(1000).max(3600000),
        expensivePathPrefixes: z.array(z.string().trim().min(1).max(512)).max(100).default([]),
      }).strict(),
    },
  }, async (request, reply) => {
    const application = await findApplication(server, request.query.organizationId, request.params.applicationId);
    if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    const member = await requireOrganizationMember(request, reply, application.organizationId, projectWriteRoles);
    if (!member) return;
    const assignedHostname = await findEligibleHostname(
      server,
      application.organizationId,
      application.id,
      request.body.hostname,
    );
    if (!assignedHostname) return sendApiError(reply, request.id, 400, "hostname_not_eligible", "Hostname must be enabled, verified, and assigned to this application");
    const { expectedVersion, ...policyFields } = request.body;
    const result = await server.prisma.$transaction(async (transaction) => {
      await transaction.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtextextended(${`api-security:${application.organizationId}:${application.id}:${assignedHostname.hostname}`}, 0))`;
      const existing = await transaction.apiSecurityPolicy.findFirst({
        where: { organizationId: application.organizationId, proxyApplicationId: application.id, hostname: assignedHostname.hostname },
      });
      if (!existing && expectedVersion !== undefined) return "stale" as const;
      if (existing && expectedVersion !== undefined && expectedVersion !== existing.version) return "stale" as const;
      const nextVersion = (existing?.version ?? 0) + 1;
      const policy = existing
        ? await transaction.apiSecurityPolicy.update({
            where: { id: existing.id },
            data: { ...policyFields, hostname: assignedHostname.hostname, version: nextVersion, status: "PENDING", desiredHash: null, failureCode: null },
          })
        : await transaction.apiSecurityPolicy.create({
            data: { organizationId: application.organizationId, proxyApplicationId: application.id, ...policyFields, hostname: assignedHostname.hostname, version: nextVersion, status: "PENDING" },
          });
      await transaction.apiSecurityPolicyVersion.create({
        data: {
          organizationId: application.organizationId,
          policyId: policy.id,
          version: nextVersion,
          snapshot: policySnapshot({ ...policy, hostname: assignedHostname.hostname, expensivePathPrefixes: policyFields.expensivePathPrefixes }) as Prisma.InputJsonObject,
          createdById: member.userId,
        },
      });
      await recordAudit(transaction, {
        actorId: member.userId,
        organizationId: application.organizationId,
        action: existing ? "api_security.policy_updated" : "api_security.policy_created",
        resourceType: "api_security_policy",
        resourceId: policy.id,
        requestId: request.id,
        metadata: { hostname: policy.hostname, version: nextVersion, mode: policy.mode },
      });
      return policy;
    });
    if (result === "stale") {
      return sendApiError(reply, request.id, 409, "stale_policy_version", "API security policy was changed by another request; reload and retry");
    }
    return reply.send({ policy: {
      id: result.id,
      hostname: result.hostname,
      enabled: result.enabled,
      mode: result.mode,
      version: result.version,
      status: result.status,
      desiredHash: result.desiredHash,
      runtimeHash: result.runtimeHash,
      runtimeGeneration: result.runtimeGeneration,
      failureCode: result.failureCode,
    } });
  });

  app.get("/proxy-applications/:applicationId/api-security/policies", {
    preHandler: requireSession,
    schema: { tags: ["API Security"], params: appParams, querystring: organizationQuery },
  }, async (request, reply) => {
    const application = await findApplication(server, request.query.organizationId, request.params.applicationId);
    if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    const member = await requireOrganizationMember(request, reply, application.organizationId);
    if (!member) return;
    const policies = await server.prisma.apiSecurityPolicy.findMany({
      where: { organizationId: application.organizationId, proxyApplicationId: application.id },
      orderBy: [{ hostname: "asc" }, { version: "desc" }],
    });
    return reply.send({ policies });
  });

  app.get("/api-security/policies/:policyId/history", {
    preHandler: requireSession,
    schema: { tags: ["API Security"], params: policyParams, querystring: organizationQuery },
  }, async (request, reply) => {
    const policy = await server.prisma.apiSecurityPolicy.findFirst({
      where: { id: request.params.policyId, organizationId: request.query.organizationId },
      select: { id: true, organizationId: true },
    });
    if (!policy) return sendApiError(reply, request.id, 404, "not_found", "API security policy not found");
    const member = await requireOrganizationMember(request, reply, policy.organizationId);
    if (!member) return;
    const versions = await server.prisma.apiSecurityPolicyVersion.findMany({
      where: { organizationId: policy.organizationId, policyId: policy.id },
      orderBy: [{ version: "desc" }],
      take: 100,
    });
    return reply.send({ versions });
  });

  app.post("/api-security/policies/:policyId/rollback/:version", {
    preHandler: [requireSession, createRateLimit(10, 60_000)],
    schema: {
      tags: ["API Security"],
      params: policyVersionParams,
      querystring: organizationQuery,
      body: z.object({ expectedVersion: z.number().int().positive().optional() }).strict().optional(),
    },
  }, async (request, reply) => {
    const policy = await server.prisma.apiSecurityPolicy.findFirst({
      where: { id: request.params.policyId, organizationId: request.query.organizationId },
    });
    if (!policy) return sendApiError(reply, request.id, 404, "not_found", "API security policy not found");
    const member = await requireOrganizationMember(request, reply, policy.organizationId, projectWriteRoles);
    if (!member) return;
    const result = await server.prisma.$transaction(async (transaction) => {
      await transaction.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtextextended(${`api-security:${policy.organizationId}:${policy.proxyApplicationId}:${policy.hostname}`}, 0))`;
      const current = await transaction.apiSecurityPolicy.findUniqueOrThrow({
        where: { id: policy.id },
        select: { version: true },
      });
      if (
        request.body?.expectedVersion !== undefined &&
        request.body.expectedVersion !== current.version
      ) {
        return "stale" as const;
      }
      const historical = await transaction.apiSecurityPolicyVersion.findFirst({
        where: {
          organizationId: policy.organizationId,
          policyId: policy.id,
          version: request.params.version,
        },
      });
      if (!historical) return null;
      const snapshot = policySnapshotSchema.safeParse(historical.snapshot);
      if (!snapshot.success || snapshot.data.hostname !== policy.hostname) {
        throw new Error("Stored API policy version is invalid");
      }
      const nextVersion = policy.version + 1;
      const updated = await transaction.apiSecurityPolicy.update({
        where: { id: policy.id },
        data: {
          ...snapshot.data,
          version: nextVersion,
          status: "PENDING",
          desiredHash: null,
          runtimeHash: null,
          runtimeGeneration: null,
          failureCode: null,
          activatedAt: null,
        },
      });
      await transaction.apiSecurityPolicyVersion.create({
        data: {
          organizationId: policy.organizationId,
          policyId: policy.id,
          version: nextVersion,
          snapshot: policySnapshot({ ...snapshot.data, version: nextVersion }) as Prisma.InputJsonObject,
          createdById: member.userId,
        },
      });
      await recordAudit(transaction, {
        actorId: member.userId,
        organizationId: policy.organizationId,
        action: "api_security.policy_rollback_requested",
        resourceType: "api_security_policy",
        resourceId: policy.id,
        requestId: request.id,
        metadata: { restoredVersion: historical.version, version: nextVersion },
      });
      return updated;
    });
    if (result === "stale") {
      return sendApiError(reply, request.id, 409, "stale_policy_version", "API security policy was changed by another request; reload and retry");
    }
    if (!result) return sendApiError(reply, request.id, 404, "version_not_found", "API security policy version not found");
    return reply.send({ policyId: result.id, version: result.version, status: result.status, activated: false });
  });

  app.post("/proxy-applications/:applicationId/api-security/activate", {
    preHandler: [requireSession, createRateLimit(10, 60_000)],
    schema: { tags: ["API Security"], params: appParams, querystring: organizationQuery },
  }, async (request, reply) => {
    const application = await findApplication(server, request.query.organizationId, request.params.applicationId);
    if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    const member = await requireOrganizationMember(request, reply, application.organizationId, projectWriteRoles);
    if (!member) return;
    try {
      const result = await server.prisma.$transaction(async (transaction) => {
        const enforcingPolicies = await transaction.apiSecurityPolicy.findMany({
          where: {
            organizationId: application.organizationId,
            proxyApplicationId: application.id,
            enabled: true,
            mode: "ENFORCE",
          },
          select: { hostname: true },
        });
        for (const policy of enforcingPolicies) {
          const schema = await transaction.apiSchema.findFirst({
            where: {
              organizationId: application.organizationId,
              proxyApplicationId: application.id,
              hostname: policy.hostname,
              enabled: true,
              status: { in: ["ACTIVE", "PENDING"] },
            },
            select: { id: true },
          });
          if (!schema) {
            throw new ProxyControlError(
              "enforcement_requires_schema",
              `An enabled OpenAPI schema is required for enforcement on ${policy.hostname}`,
            );
          }
        }
        const version = await createProxyConfigurationVersion(transaction, application.organizationId, application.id, member.userId, {});
        await activateProxyConfigurationVersion(transaction, application.organizationId, application.id, version.id, member.userId, request.id);
        await transaction.apiSecurityPolicy.updateMany({
          where: { organizationId: application.organizationId, proxyApplicationId: application.id },
          data: {
            status: "PENDING",
            desiredHash: version.snapshotHash,
            failureCode: null,
            activatedAt: null,
          },
        });
        await transaction.apiSchema.updateMany({
          where: { organizationId: application.organizationId, proxyApplicationId: application.id },
          data: {
            status: "PENDING",
            desiredHash: version.snapshotHash,
            failureCode: null,
            activatedAt: null,
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: application.organizationId,
          action: "api_security.configuration_activated",
          resourceType: "api_security_policy",
          resourceId: application.id,
          requestId: request.id,
          metadata: { version: version.version, snapshotHash: version.snapshotHash },
        });
        return { version };
      });
      return reply.send({ status: "PENDING", configurationVersion: result.version.version, snapshotHash: result.version.snapshotHash });
    } catch (error) {
      if (error instanceof ProxyControlError) return sendApiError(reply, request.id, 400, error.code, error.message);
      throw error;
    }
  });

  app.get("/proxy-applications/:applicationId/api-security/abuse-events", {
    preHandler: requireSession,
    schema: { tags: ["API Security"], params: appParams, querystring: organizationQuery.extend({
      hours: z.coerce.number().int().min(1).max(168).default(24),
      limit: z.coerce.number().int().min(1).max(100).default(50),
    }) },
  }, async (request, reply) => {
    const application = await findApplication(server, request.query.organizationId, request.params.applicationId);
    if (!application) return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
    const member = await requireOrganizationMember(request, reply, application.organizationId);
    if (!member) return;
    const cutoff = new Date(Date.now() - request.query.hours * 60 * 60 * 1000);
    const events = await server.prisma.apiAbuseEvent.findMany({
      where: { organizationId: application.organizationId, proxyApplicationId: application.id, createdAt: { gte: cutoff } },
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
      take: request.query.limit,
    });
    return reply.send({ events: events.map((event) => ({
      id: event.id,
      hostname: event.hostname,
      endpointPattern: event.endpointPattern,
      category: event.category,
      action: event.action,
      method: event.method,
      sourceIdentity: "hashed",
      requestCount: event.requestCount.toString(),
      bucketAt: event.bucketAt,
      lastSeenAt: event.lastSeenAt,
      createdAt: event.createdAt,
    })) });
  });
}
