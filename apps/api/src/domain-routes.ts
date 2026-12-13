import type { FastifyInstance, FastifyReply } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { Prisma } from "./generated/prisma/client.js";
import { requireSession } from "./auth.js";
import {
  elevatedOrganizationRoles,
  projectWriteRoles,
  requireOrganizationMember,
} from "./authorization.js";
import { createRateLimit, recordAudit, sendApiError } from "./common.js";
import { lookupDns } from "./dns-lookup.js";
import {
  domainBelongsToZone,
  normalizeDomainNameserver,
  normalizeManagedDomain,
  verificationMethods,
  type DomainVerificationMethod,
} from "./domain-validation.js";
import { deriveDomainStatus } from "./domain-status.js";
import {
  createDomainVerificationToken,
  createVerificationInstructions,
  verifyDnsChallenge,
  verifyHttpChallenge,
} from "./domain-verification.js";
import { digestToken } from "./security.js";

const paginationQuerySchema = {
  limit: z.coerce.number().int().min(1).max(100).default(20),
  cursor: z.uuid().optional(),
};

const domainParamsSchema = z.object({ id: z.uuid() });
const createDomainSchema = z.object({
  organizationId: z.uuid(),
  projectId: z.uuid().nullable().optional(),
  domain: z.string().trim().min(1).max(253),
});
const domainListQuerySchema = z.object({
  ...paginationQuerySchema,
  organizationId: z.uuid().optional(),
  projectId: z.uuid().optional(),
  search: z.string().trim().min(1).max(253).optional(),
  status: z.enum([
    "PENDING_VERIFICATION",
    "VERIFIED",
    "VERIFICATION_FAILED",
    "DNS_NOT_CONFIGURED",
    "DNS_PENDING_ACTIVATION",
    "DNS_ACTIVE",
    "DNS_ERROR",
    "PAUSED",
    "REMOVED",
  ]).optional(),
});
const overviewQuerySchema = z.object({ organizationId: z.uuid() });
const updateDomainSchema = z.object({
  projectId: z.uuid().nullable().optional(),
  label: z.string().trim().max(120).nullable().optional(),
  notes: z.string().trim().max(500).nullable().optional(),
  expectedNameservers: z.array(z.string().trim().min(1).max(253)).max(10).optional(),
}).strict().refine((value) => Object.keys(value).length > 0);
const verificationBodySchema = z.object({
  method: z.enum(verificationMethods),
}).strict();
const dnsAssociateSchema = z.object({
  zoneId: z.uuid().nullable(),
}).strict();
const historyQuerySchema = z.object(paginationQuerySchema);

const domainSelect = {
  id: true,
  organizationId: true,
  projectId: true,
  dnsZoneId: true,
  domain: true,
  lastCheckedAt: true,
  createdAt: true,
  updatedAt: true,
  settings: { select: { label: true, notes: true, updatedAt: true } },
  dnsZone: {
    select: {
      id: true,
      domain: true,
      status: true,
      _count: { select: { records: true } },
    },
  },
  verifications: {
    orderBy: [{ createdAt: "desc" as const }, { id: "desc" as const }],
    take: 1,
    select: {
      id: true,
      method: true,
      status: true,
      tokenHash: true,
      expiresAt: true,
      attemptCount: true,
      lastCheckedAt: true,
      verifiedAt: true,
      createdAt: true,
    },
  },
  nameservers: {
    orderBy: [{ kind: "asc" as const }, { hostname: "asc" as const }],
    select: { hostname: true, kind: true, lastCheckedAt: true },
  },
  monitoring: {
    select: {
      status: true,
      intervalMs: true,
      nextCheckAt: true,
      lastCheckedAt: true,
      lastSuccessAt: true,
      lastFailureAt: true,
      consecutiveFailures: true,
      failureCount: true,
    },
  },
} satisfies Prisma.ManagedDomainSelect;

type StoredDomain = Prisma.ManagedDomainGetPayload<{ select: typeof domainSelect }>;
type StoredVerification = StoredDomain["verifications"][number];

function sendDomainError(
  reply: FastifyReply,
  requestId: string,
  message: string,
): FastifyReply {
  return reply.code(400).send({
    error: {
      code: "domain_validation_failed",
      message: "Domain input validation failed",
      requestId,
      details: { issues: [message] },
    },
  });
}

function currentVerificationStatus(
  verification: StoredVerification | undefined,
  now = new Date(),
):
  | "PENDING"
  | "VERIFIED"
  | "FAILED"
  | "EXPIRED"
  | null {
  if (!verification) return null;
  if (verification.status === "RUNNING" || verification.status === "RETRY_SCHEDULED") {
    return "PENDING";
  }
  if (verification.status === "PENDING" && verification.expiresAt <= now) {
    return "EXPIRED";
  }
  return verification.status;
}

function verificationInstructions(
  domain: string,
  verification: StoredVerification | undefined,
  token?: string,
) {
  if (!verification) return null;
  if (token) {
    return createVerificationInstructions(
      verification.method,
      domain,
      verification.tokenHash,
      token,
    );
  }
  return {
    method: verification.method,
    recordName: `_novaedge-verification.${domain}`,
    recordType:
      verification.method === "HTTP" || verification.method === "HTTPS"
        ? null
        : verification.method,
    recordValue:
      verification.method === "CNAME"
        ? `${verification.tokenHash.slice(0, 32)}.${verification.tokenHash.slice(32)}.${domain}.`
        : null,
    httpPath:
      verification.method === "HTTP" || verification.method === "HTTPS"
        ? "/.well-known/novaedge-domain-verification"
        : null,
    responseBody: null,
  };
}

function serializeVerification(
  domain: string,
  verification: StoredVerification | undefined,
  now = new Date(),
) {
  if (!verification) return null;
  return {
    id: verification.id,
    method: verification.method,
    status: currentVerificationStatus(verification, now),
    expiresAt: verification.expiresAt,
    attemptCount: verification.attemptCount,
    lastCheckedAt: verification.lastCheckedAt,
    verifiedAt: verification.verifiedAt,
    createdAt: verification.createdAt,
    instructions: verificationInstructions(domain, verification),
  };
}

function serializeDomain(domain: StoredDomain) {
  const verification = domain.verifications[0];
  const verificationStatus = currentVerificationStatus(verification);
  const state = deriveDomainStatus(
    verificationStatus,
    domain.dnsZone?.status ?? null,
  );
  return {
    id: domain.id,
    organizationId: domain.organizationId,
    projectId: domain.projectId,
    dnsZoneId: domain.dnsZoneId,
    domain: domain.domain,
    status: state.status,
    verificationStatus: state.verificationStatus,
    dnsStatus: state.dnsStatus,
    lastCheckedAt: domain.lastCheckedAt,
    createdAt: domain.createdAt,
    updatedAt: domain.updatedAt,
    settings: domain.settings,
    dnsZone: domain.dnsZone,
    verification: serializeVerification(domain.domain, verification),
    nameservers: domain.nameservers,
    monitoring: domain.monitoring,
  };
}

function eventSnapshot(value: Record<string, unknown>): Prisma.InputJsonObject {
  return JSON.parse(JSON.stringify(value)) as Prisma.InputJsonObject;
}

async function writeDomainEvent(
  transaction: Prisma.TransactionClient,
  entry: {
    readonly organizationId: string;
    readonly domainId: string;
    readonly actorId: string;
    readonly requestId: string;
    readonly operation: string;
    readonly previousValue?: Prisma.InputJsonObject;
    readonly newValue?: Prisma.InputJsonObject;
  },
): Promise<void> {
  await transaction.domainEvent.create({
    data: {
      organizationId: entry.organizationId,
      domainId: entry.domainId,
      domainIdSnapshot: entry.domainId,
      actorId: entry.actorId,
      requestId: entry.requestId,
      operation: entry.operation,
      ...(entry.previousValue ? { previousValue: entry.previousValue } : {}),
      ...(entry.newValue ? { newValue: entry.newValue } : {}),
    },
  });
}

async function getDomain(
  server: FastifyInstance,
  id: string,
): Promise<StoredDomain | null> {
  return server.prisma.managedDomain.findUnique({
    where: { id },
    select: domainSelect,
  });
}

async function issueVerification(
  server: FastifyInstance,
  entry: {
    readonly domain: StoredDomain;
    readonly method: DomainVerificationMethod;
    readonly actorId: string;
    readonly requestId: string;
  },
) {
  const token = createDomainVerificationToken();
  const tokenHash = digestToken(token);
  const expiresAt = new Date(
    Date.now() + server.appConfig.domainVerificationTtlHours * 60 * 60 * 1000,
  );

  const verification = await server.prisma.$transaction(async (transaction) => {
    await transaction.$queryRaw`
      SELECT 1 FROM pg_advisory_xact_lock(hashtextextended(${entry.domain.id}, 0))
    `;
    const previous = await transaction.domainVerification.findFirst({
      where: { domainId: entry.domain.id },
      orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    });
    if (previous?.status === "PENDING") {
      await transaction.domainVerification.update({
        where: { id: previous.id },
        data: { status: "EXPIRED" },
      });
    }
    const created = await transaction.domainVerification.create({
      data: {
        domainId: entry.domain.id,
        method: entry.method,
        tokenHash,
        expiresAt,
      },
      select: {
        id: true,
        method: true,
        status: true,
        tokenHash: true,
        expiresAt: true,
        attemptCount: true,
        lastCheckedAt: true,
        verifiedAt: true,
        createdAt: true,
      },
    });
    await writeDomainEvent(transaction, {
      organizationId: entry.domain.organizationId,
      domainId: entry.domain.id,
      actorId: entry.actorId,
      requestId: entry.requestId,
      operation: "domain.verification.started",
      ...(previous
        ? {
            previousValue: eventSnapshot({
              method: previous.method,
              status: previous.status,
            }),
          }
        : {}),
      newValue: eventSnapshot({
        method: created.method,
        status: created.status,
        expiresAt: created.expiresAt.toISOString(),
      }),
    });
    await recordAudit(transaction, {
      actorId: entry.actorId,
      organizationId: entry.domain.organizationId,
      action: "domain.verification.started",
      resourceType: "managed-domain",
      resourceId: entry.domain.id,
      requestId: entry.requestId,
      metadata: { method: created.method },
    });
    return created;
  });

  return {
    verification,
    instructions: createVerificationInstructions(
      verification.method,
      entry.domain.domain,
      verification.tokenHash,
      token,
    ),
  };
}

export async function registerDomainRoutes(server: FastifyInstance): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.post(
    "/domains",
    {
      preHandler: [requireSession, createRateLimit(10, 60_000)],
      schema: {
        tags: ["Domains"],
        summary: "Add a domain to an organization",
        body: createDomainSchema,
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.body.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;

      let domainName: string;
      try {
        domainName = normalizeManagedDomain(request.body.domain);
      } catch (error) {
        if (error instanceof Error) return sendDomainError(reply, request.id, error.message);
        throw error;
      }

      if (request.body.projectId) {
        const project = await server.prisma.project.findFirst({
          where: {
            id: request.body.projectId,
            organizationId: request.body.organizationId,
            archivedAt: null,
          },
          select: { id: true },
        });
        if (!project) {
          return sendApiError(reply, request.id, 404, "not_found", "Project not found");
        }
      }

      try {
        const domain = await server.prisma.$transaction(async (transaction) => {
          const created = await transaction.managedDomain.create({
            data: {
              domain: domainName,
              organizationId: request.body.organizationId,
              projectId: request.body.projectId ?? null,
              settings: { create: {} },
              monitoring: {
                create: {
                  status: "ENABLED",
                  intervalMs: server.appConfig.domainMonitorIntervalMs,
                  nextCheckAt: new Date(Date.now() + server.appConfig.domainMonitorIntervalMs),
                },
              },
            },
            select: { id: true, organizationId: true, domain: true, projectId: true },
          });
          await writeDomainEvent(transaction, {
            organizationId: created.organizationId,
            domainId: created.id,
            actorId: member.userId,
            requestId: request.id,
            operation: "domain.created",
            newValue: eventSnapshot({
              domain: created.domain,
              projectId: created.projectId,
            }),
          });
          await recordAudit(transaction, {
            actorId: member.userId,
            organizationId: created.organizationId,
            action: "domain.created",
            resourceType: "managed-domain",
            resourceId: created.id,
            requestId: request.id,
            metadata: { domain: created.domain },
          });
          return created;
        });
        return reply.code(201).send({
          domain: {
            ...domain,
            status: "PENDING_VERIFICATION",
            verificationStatus: null,
            dnsStatus: "NOT_CONFIGURED",
          },
          registrationStatus: "NOT_REGISTERED_BY_NOVAEDGE",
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
            "domain_exists",
            "This domain is already managed by an organization",
          );
        }
        throw error;
      }
    },
  );

  app.get(
    "/domains",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Domains"],
        summary: "List domains accessible to the current user",
        querystring: domainListQuerySchema,
      },
    },
    async (request, reply) => {
      const userId = request.auth?.kind === "session" ? request.auth.userId : null;
      if (!userId) {
        return sendApiError(reply, request.id, 401, "session_required", "A user session is required");
      }
      if (request.query.organizationId) {
        const member = await requireOrganizationMember(
          request,
          reply,
          request.query.organizationId,
        );
        if (!member) return;
      }
      const where: Prisma.ManagedDomainWhereInput = {
        ...(request.query.organizationId
          ? { organizationId: request.query.organizationId }
          : {}),
        ...(request.query.projectId ? { projectId: request.query.projectId } : {}),
        ...(request.query.search
          ? { domain: { contains: request.query.search, mode: "insensitive" } }
          : {}),
        organization: { members: { some: { userId } } },
      };
      if (request.query.cursor) {
        const cursor = await server.prisma.managedDomain.findFirst({
          where: { ...where, id: request.query.cursor },
          select: { id: true },
        });
        if (!cursor) {
          return sendApiError(reply, request.id, 400, "invalid_cursor", "The pagination cursor is not valid for this query");
        }
      }
      const filtered: StoredDomain[] = [];
      let scanCursor = request.query.cursor;
      let exhausted = false;
      const batchSize = request.query.status ? 100 : request.query.limit + 1;
      while (filtered.length <= request.query.limit && !exhausted) {
        const batch = await server.prisma.managedDomain.findMany({
          where,
          orderBy: [{ createdAt: "desc" }, { id: "desc" }],
          ...(scanCursor ? { cursor: { id: scanCursor }, skip: 1 } : {}),
          take: batchSize,
          select: domainSelect,
        });
        for (const domain of batch) {
          if (
            !request.query.status ||
            serializeDomain(domain).status === request.query.status
          ) {
            filtered.push(domain);
          }
          if (filtered.length > request.query.limit) break;
        }
        exhausted = batch.length < batchSize;
        if (batch.length > 0) scanCursor = batch.at(-1)?.id;
      }
      const hasMore = filtered.length > request.query.limit;
      const page = hasMore ? filtered.slice(0, request.query.limit) : filtered;
      return reply.send({
        domains: page.map(serializeDomain),
        pagination: {
          nextCursor: hasMore ? page.at(-1)?.id ?? null : null,
        },
      });
    },
  );

  app.get(
    "/domains/overview",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Domains"],
        summary: "Read database-backed domain portfolio totals",
        querystring: overviewQuerySchema,
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.query.organizationId,
      );
      if (!member) return;
      const domains = await server.prisma.managedDomain.findMany({
        where: { organizationId: request.query.organizationId },
        select: domainSelect,
      });
      const counts = {
        totalDomains: domains.length,
        verifiedDomains: 0,
        pendingDomains: 0,
        failedVerifications: 0,
        dnsConfiguredDomains: 0,
        dnsActiveDomains: 0,
      };
      for (const domain of domains) {
        const status = serializeDomain(domain).status;
        if (domain.dnsZoneId) counts.dnsConfiguredDomains += 1;
        if (status === "DNS_ACTIVE") counts.dnsActiveDomains += 1;
        if (status === "VERIFICATION_FAILED") counts.failedVerifications += 1;
        if (status === "PENDING_VERIFICATION") counts.pendingDomains += 1;
        if (
          status === "VERIFIED" ||
          status === "DNS_NOT_CONFIGURED" ||
          status === "DNS_PENDING_ACTIVATION" ||
          status === "DNS_ACTIVE" ||
          status === "DNS_ERROR" ||
          status === "PAUSED"
        ) {
          counts.verifiedDomains += 1;
        }
      }
      return reply.send({ overview: counts });
    },
  );

  app.get(
    "/domains/:id",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Domains"],
        summary: "Read a managed domain",
        params: domainParamsSchema,
      },
    },
    async (request, reply) => {
      const domain = await getDomain(server, request.params.id);
      if (!domain) return sendApiError(reply, request.id, 404, "not_found", "Domain not found");
      const member = await requireOrganizationMember(request, reply, domain.organizationId);
      if (!member) return;
      return reply.send({
        domain: serializeDomain(domain),
        registrationStatus: "NOT_REGISTERED_BY_NOVAEDGE",
        authoritativeDnsStatus: "NOT_PROVIDED_BY_NOVAEDGE",
      });
    },
  );

  app.patch(
    "/domains/:id",
    {
      preHandler: [requireSession, createRateLimit(30, 60_000)],
      schema: {
        tags: ["Domains"],
        summary: "Update domain settings and expected nameservers",
        params: domainParamsSchema,
        body: updateDomainSchema,
      },
    },
    async (request, reply) => {
      const existing = await getDomain(server, request.params.id);
      if (!existing) return sendApiError(reply, request.id, 404, "not_found", "Domain not found");
      const member = await requireOrganizationMember(
        request,
        reply,
        existing.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;

      if (request.body.projectId) {
        const project = await server.prisma.project.findFirst({
          where: {
            id: request.body.projectId,
            organizationId: existing.organizationId,
            archivedAt: null,
          },
          select: { id: true },
        });
        if (!project) {
          return sendApiError(reply, request.id, 404, "not_found", "Project not found");
        }
      }

      let expectedNameservers: string[] | undefined;
      if (request.body.expectedNameservers !== undefined) {
        try {
          expectedNameservers = [
            ...new Set(request.body.expectedNameservers.map(normalizeDomainNameserver)),
          ];
          if (expectedNameservers.length !== request.body.expectedNameservers.length) {
            return sendDomainError(reply, request.id, "Expected nameservers must be unique");
          }
        } catch (error) {
          if (error instanceof Error) return sendDomainError(reply, request.id, error.message);
          throw error;
        }
      }

      const settings = existing.settings;
      const nextProjectId =
        request.body.projectId === undefined ? existing.projectId : request.body.projectId;
      const updated = await server.prisma.$transaction(async (transaction) => {
        const changed = await transaction.managedDomain.update({
          where: { id: existing.id },
          data: {
            projectId: nextProjectId,
            ...(request.body.label !== undefined || request.body.notes !== undefined
              ? {
                  settings: {
                    upsert: {
                      create: {
                        label: request.body.label ?? null,
                        notes: request.body.notes ?? null,
                      },
                      update: {
                        ...(request.body.label !== undefined
                          ? { label: request.body.label }
                          : {}),
                        ...(request.body.notes !== undefined
                          ? { notes: request.body.notes }
                          : {}),
                      },
                    },
                  },
                }
              : {}),
          },
          select: { id: true, projectId: true },
        });
        if (expectedNameservers !== undefined) {
          await transaction.domainNameserver.deleteMany({
            where: { domainId: existing.id, kind: "EXPECTED" },
          });
          if (expectedNameservers.length > 0) {
            await transaction.domainNameserver.createMany({
              data: expectedNameservers.map((hostname) => ({
                domainId: existing.id,
                hostname,
                kind: "EXPECTED" as const,
              })),
            });
          }
        }
        const previousValue = eventSnapshot({
          projectId: existing.projectId,
          label: settings?.label ?? null,
          notes: settings?.notes ?? null,
          expectedNameservers: existing.nameservers
            .filter((nameserver) => nameserver.kind === "EXPECTED")
            .map((nameserver) => nameserver.hostname),
        });
        const newValue = eventSnapshot({
          projectId: changed.projectId,
          label: request.body.label ?? settings?.label ?? null,
          notes: request.body.notes ?? settings?.notes ?? null,
          expectedNameservers:
            expectedNameservers ??
            existing.nameservers
              .filter((nameserver) => nameserver.kind === "EXPECTED")
              .map((nameserver) => nameserver.hostname),
        });
        await writeDomainEvent(transaction, {
          organizationId: existing.organizationId,
          domainId: existing.id,
          actorId: member.userId,
          requestId: request.id,
          operation: "domain.updated",
          previousValue,
          newValue,
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: existing.organizationId,
          action: "domain.updated",
          resourceType: "managed-domain",
          resourceId: existing.id,
          requestId: request.id,
          metadata: { fields: Object.keys(request.body) },
        });
        return changed;
      });
      const domain = await getDomain(server, updated.id);
      if (!domain) throw new Error("Updated domain could not be reloaded");
      return reply.send({ domain: serializeDomain(domain) });
    },
  );

  app.delete(
    "/domains/:id",
    {
      preHandler: [requireSession, createRateLimit(10, 60_000)],
      schema: {
        tags: ["Domains"],
        summary: "Remove a domain from the organization",
        params: domainParamsSchema,
        response: { 204: z.null() },
      },
    },
    async (request, reply) => {
      const domain = await getDomain(server, request.params.id);
      if (!domain) return sendApiError(reply, request.id, 404, "not_found", "Domain not found");
      const member = await requireOrganizationMember(
        request,
        reply,
        domain.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      await server.prisma.$transaction(async (transaction) => {
        await writeDomainEvent(transaction, {
          organizationId: domain.organizationId,
          domainId: domain.id,
          actorId: member.userId,
          requestId: request.id,
          operation: "domain.removed",
          previousValue: eventSnapshot({ domain: domain.domain }),
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: domain.organizationId,
          action: "domain.removed",
          resourceType: "managed-domain",
          resourceId: domain.id,
          requestId: request.id,
          metadata: { domain: domain.domain },
        });
        await transaction.managedDomain.delete({ where: { id: domain.id } });
      });
      return reply.code(204).send(null);
    },
  );

  app.get(
    "/domains/:id/verification",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Domain Verification"],
        summary: "Read the latest domain verification attempt",
        params: domainParamsSchema,
      },
    },
    async (request, reply) => {
      const domain = await getDomain(server, request.params.id);
      if (!domain) return sendApiError(reply, request.id, 404, "not_found", "Domain not found");
      const member = await requireOrganizationMember(request, reply, domain.organizationId);
      if (!member) return;
      return reply.send({
        verification: serializeVerification(domain.domain, domain.verifications[0]),
      });
    },
  );

  app.post(
    "/domains/:id/verify",
    {
      preHandler: [requireSession, createRateLimit(5, 60_000)],
      schema: {
        tags: ["Domain Verification"],
        summary: "Start or check a domain ownership challenge",
        params: domainParamsSchema,
        body: verificationBodySchema,
      },
    },
    async (request, reply) => {
      const domain = await getDomain(server, request.params.id);
      if (!domain) return sendApiError(reply, request.id, 404, "not_found", "Domain not found");
      const member = await requireOrganizationMember(
        request,
        reply,
        domain.organizationId,
        projectWriteRoles,
      );
      if (!member) return;
      const previous = domain.verifications[0];
      if (previous?.status === "VERIFIED") {
        return reply.send({
          verification: serializeVerification(domain.domain, previous),
          verified: true,
        });
      }
      const expired =
        previous?.status === "PENDING" && previous.expiresAt.getTime() <= Date.now();
      if (
        !previous ||
        previous.method !== request.body.method ||
        previous.status === "EXPIRED" ||
        expired
      ) {
        if (expired && previous) {
          await server.prisma.domainVerification.updateMany({
            where: { id: previous.id, status: "PENDING" },
            data: { status: "EXPIRED" },
          });
        }
        const issued = await issueVerification(server, {
          domain,
          method: request.body.method,
          actorId: member.userId,
          requestId: request.id,
        });
        return reply.code(202).send({
          verification: serializeVerification(domain.domain, issued.verification),
          instructions: issued.instructions,
          message: "Publish this challenge, then submit the same method again to verify ownership.",
        });
      }
      if (previous.status !== "PENDING") {
        return sendApiError(
          reply,
          request.id,
          409,
          "verification_retry_required",
          "Start a new verification attempt to receive a fresh challenge",
        );
      }
      if (previous.attemptCount >= 10) {
        await server.prisma.domainVerification.update({
          where: { id: previous.id },
          data: { status: "FAILED" },
        });
        return sendApiError(
          reply,
          request.id,
          429,
          "verification_attempt_limit",
          "This challenge reached its verification attempt limit",
        );
      }
      const attemptAt = new Date();
      const incremented = await server.prisma.domainVerification.updateMany({
        where: {
          id: previous.id,
          status: "PENDING",
          expiresAt: { gt: attemptAt },
          attemptCount: { lt: 10 },
        },
        data: { attemptCount: { increment: 1 }, lastCheckedAt: attemptAt },
      });
      if (incremented.count !== 1) {
        return sendApiError(
          reply,
          request.id,
          409,
          "verification_changed",
          "The active verification challenge changed; reload its current status",
        );
      }

      let verified: boolean;
      try {
        verified =
          previous.method === "HTTP" || previous.method === "HTTPS"
            ? await verifyHttpChallenge(
                domain.domain,
                previous.tokenHash,
                server.appConfig.domainVerificationResolvers,
                server.appConfig.domainVerificationTimeoutMs,
                undefined,
                undefined,
                previous.method,
              )
            : await verifyDnsChallenge(
                previous.method,
                domain.domain,
                previous.tokenHash,
                server.appConfig.domainVerificationResolvers,
                server.appConfig.domainVerificationTimeoutMs,
                undefined,
                server.appConfig.domainVerificationDnsPort,
              );
      } catch (error) {
        server.log.warn({
          requestId: request.id,
          errorType: error instanceof Error ? error.name : "UnknownError",
        }, "Domain verification check could not complete");
        return sendApiError(
          reply,
          request.id,
          503,
          "verification_check_unavailable",
          "The verification check could not complete; try again later",
        );
      }

      const completedAt = new Date();
      const updated = await server.prisma.$transaction(async (transaction) => {
        const result = await transaction.domainVerification.updateMany({
          where: {
            id: previous.id,
            status: "PENDING",
            expiresAt: { gt: completedAt },
          },
          data: {
            status: verified ? "VERIFIED" : "FAILED",
            lastCheckedAt: completedAt,
            ...(verified ? { verifiedAt: completedAt } : {}),
          },
        });
        if (result.count !== 1) return false;
        await transaction.managedDomain.update({
          where: { id: domain.id },
          data: { lastCheckedAt: completedAt },
        });
        const status = verified ? "VERIFIED" : "FAILED";
        await writeDomainEvent(transaction, {
          organizationId: domain.organizationId,
          domainId: domain.id,
          actorId: member.userId,
          requestId: request.id,
          operation: verified ? "domain.verification.succeeded" : "domain.verification.failed",
          previousValue: eventSnapshot({ status: "PENDING", method: previous.method }),
          newValue: eventSnapshot({ status, method: previous.method }),
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: domain.organizationId,
          action: verified ? "domain.verification.succeeded" : "domain.verification.failed",
          resourceType: "managed-domain",
          resourceId: domain.id,
          requestId: request.id,
          metadata: { method: previous.method },
        });
        return true;
      });
      if (!updated) {
        return sendApiError(
          reply,
          request.id,
          409,
          "verification_changed",
          "The active verification challenge changed while it was being checked",
        );
      }
      const verification = await server.prisma.domainVerification.findUniqueOrThrow({
        where: { id: previous.id },
        select: {
          id: true,
          method: true,
          status: true,
          tokenHash: true,
          expiresAt: true,
          attemptCount: true,
          lastCheckedAt: true,
          verifiedAt: true,
          createdAt: true,
        },
      });
      return reply.send({
        verification: serializeVerification(domain.domain, verification),
        verified,
      });
    },
  );

  app.post(
    "/domains/:id/verification/retry",
    {
      preHandler: [requireSession, createRateLimit(5, 60_000)],
      schema: {
        tags: ["Domain Verification"],
        summary: "Issue a fresh domain ownership challenge",
        params: domainParamsSchema,
      },
    },
    async (request, reply) => {
      const domain = await getDomain(server, request.params.id);
      if (!domain) return sendApiError(reply, request.id, 404, "not_found", "Domain not found");
      const member = await requireOrganizationMember(
        request,
        reply,
        domain.organizationId,
        projectWriteRoles,
      );
      if (!member) return;
      const method = domain.verifications[0]?.method;
      if (!method) {
        return sendApiError(
          reply,
          request.id,
          409,
          "verification_not_started",
          "Choose a verification method before requesting a retry",
        );
      }
      if (currentVerificationStatus(domain.verifications[0]) === "VERIFIED") {
        return sendApiError(
          reply,
          request.id,
          409,
          "domain_already_verified",
          "The domain is already verified",
        );
      }
      const issued = await issueVerification(server, {
        domain,
        method,
        actorId: member.userId,
        requestId: request.id,
      });
      return reply.code(202).send({
        verification: serializeVerification(domain.domain, issued.verification),
        instructions: issued.instructions,
      });
    },
  );

  app.get(
    "/domains/:id/nameservers",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Domain Nameservers"],
        summary: "Read configured and observed nameservers",
        params: domainParamsSchema,
      },
    },
    async (request, reply) => {
      const domain = await getDomain(server, request.params.id);
      if (!domain) return sendApiError(reply, request.id, 404, "not_found", "Domain not found");
      const member = await requireOrganizationMember(request, reply, domain.organizationId);
      if (!member) return;
      return reply.send({
        nameservers: {
          expected: domain.nameservers.filter((item) => item.kind === "EXPECTED"),
          observed: domain.nameservers.filter((item) => item.kind === "OBSERVED"),
          lastCheckedAt: domain.lastCheckedAt,
        },
      });
    },
  );

  app.post(
    "/domains/:id/nameservers/check",
    {
      preHandler: [requireSession, createRateLimit(10, 60_000)],
      schema: {
        tags: ["Domain Nameservers"],
        summary: "Check public NS and SOA delegation",
        params: domainParamsSchema,
      },
    },
    async (request, reply) => {
      const domain = await getDomain(server, request.params.id);
      if (!domain) return sendApiError(reply, request.id, 404, "not_found", "Domain not found");
      const member = await requireOrganizationMember(request, reply, domain.organizationId);
      if (!member) return;

      const [nsResult, soaResult] = await Promise.all([
        lookupDns(
          domain.domain,
          "NS",
          server.appConfig.dnsResolvers,
          server.appConfig.domainVerificationTimeoutMs,
        ),
        lookupDns(
          domain.domain,
          "SOA",
          server.appConfig.dnsResolvers,
          server.appConfig.domainVerificationTimeoutMs,
        ),
      ]);
      const observedNameservers = nsResult.responseStatus === "NOERROR" &&
        Array.isArray(nsResult.records)
        ? [...new Set(nsResult.records.flatMap((item) => {
            if (typeof item !== "string") return [];
            try {
              return [normalizeDomainNameserver(item)];
            } catch {
              return [];
            }
          }))].sort()
        : [];
      const expectedNameservers = domain.nameservers
        .filter((item) => item.kind === "EXPECTED")
        .map((item) => item.hostname)
        .sort();
      const delegationStatus =
        expectedNameservers.length === 0
          ? "NOT_CONFIGURED"
          : nsResult.responseStatus !== "NOERROR"
            ? "UNAVAILABLE"
            : observedNameservers.length === 0
              ? "NOT_FOUND"
              : expectedNameservers.join(",") === observedNameservers.join(",")
                ? "MATCH"
                : "MISMATCH";
      const checkedAt = new Date();
      await server.prisma.$transaction(async (transaction) => {
        await transaction.domainNameserver.deleteMany({
          where: { domainId: domain.id, kind: "OBSERVED" },
        });
        if (observedNameservers.length > 0) {
          await transaction.domainNameserver.createMany({
            data: observedNameservers.map((hostname) => ({
              domainId: domain.id,
              hostname,
              kind: "OBSERVED" as const,
              lastCheckedAt: checkedAt,
            })),
          });
        }
        await transaction.managedDomain.update({
          where: { id: domain.id },
          data: { lastCheckedAt: checkedAt },
        });
        await writeDomainEvent(transaction, {
          organizationId: domain.organizationId,
          domainId: domain.id,
          actorId: member.userId,
          requestId: request.id,
          operation: "domain.nameservers.checked",
          previousValue: eventSnapshot({
            observed: domain.nameservers
              .filter((item) => item.kind === "OBSERVED")
              .map((item) => item.hostname),
          }),
          newValue: eventSnapshot({
            observed: observedNameservers,
            delegationStatus,
            nameserverResponse: nsResult.responseStatus,
            soaResponse: soaResult.responseStatus,
          }),
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: domain.organizationId,
          action: "domain.nameservers.checked",
          resourceType: "managed-domain",
          resourceId: domain.id,
          requestId: request.id,
          metadata: { delegationStatus },
        });
      });
      return reply.send({
        check: {
          domain: domain.domain,
          delegationStatus,
          expectedNameservers,
          observedNameservers,
          nameserverResponse: nsResult.responseStatus,
          soaResponse: soaResult.responseStatus,
          soa: soaResult.responseStatus === "NOERROR" ? soaResult.records : null,
          resolverUsed: nsResult.resolverUsed ?? soaResult.resolverUsed,
          durationMs: Math.max(nsResult.durationMs, soaResult.durationMs),
          checkedAt,
        },
      });
    },
  );

  app.get(
    "/domains/:id/dns",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Domain DNS Integration"],
        summary: "Read DNS-zone integration and records for a domain",
        params: domainParamsSchema,
      },
    },
    async (request, reply) => {
      const domain = await getDomain(server, request.params.id);
      if (!domain) return sendApiError(reply, request.id, 404, "not_found", "Domain not found");
      const member = await requireOrganizationMember(request, reply, domain.organizationId);
      if (!member) return;
      if (!domain.dnsZoneId) {
        return reply.send({
          dns: {
            configured: false,
            status: "NOT_CONFIGURED",
            zone: null,
            records: [],
            activationAvailable: false,
          },
        });
      }
      const zone = await server.prisma.dnsZone.findUnique({
        where: { id: domain.dnsZoneId },
        select: {
          id: true,
          domain: true,
          status: true,
          updatedAt: true,
          records: {
            orderBy: [{ name: "asc" }, { type: "asc" }],
            select: {
              id: true,
              name: true,
              type: true,
              content: true,
              ttl: true,
              priority: true,
              createdAt: true,
              updatedAt: true,
            },
          },
        },
      });
      if (!zone) {
        throw new Error("An associated DNS zone could not be found");
      }
      return reply.send({
        dns: {
          configured: true,
          status: zone.status,
          zone,
          activationAvailable: false,
        },
      });
    },
  );

  app.post(
    "/domains/:id/dns/associate",
    {
      preHandler: [requireSession, createRateLimit(10, 60_000)],
      schema: {
        tags: ["Domain DNS Integration"],
        summary: "Associate a verified domain with an existing DNS zone",
        params: domainParamsSchema,
        body: dnsAssociateSchema,
      },
    },
    async (request, reply) => {
      const domain = await getDomain(server, request.params.id);
      if (!domain) return sendApiError(reply, request.id, 404, "not_found", "Domain not found");
      const member = await requireOrganizationMember(
        request,
        reply,
        domain.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      if (request.body.zoneId) {
        const verificationStatus = currentVerificationStatus(domain.verifications[0]);
        if (verificationStatus !== "VERIFIED") {
          return sendApiError(
            reply,
            request.id,
            409,
            "domain_not_verified",
            "Verify domain ownership before associating a DNS zone",
          );
        }
        const zone = await server.prisma.dnsZone.findFirst({
          where: {
            id: request.body.zoneId,
            organizationId: domain.organizationId,
          },
          select: { id: true, domain: true, status: true },
        });
        if (!zone) {
          return sendApiError(reply, request.id, 404, "not_found", "DNS zone not found");
        }
        if (!domainBelongsToZone(domain.domain, zone.domain)) {
          return sendApiError(
            reply,
            request.id,
            400,
            "dns_zone_domain_mismatch",
            "The DNS zone must match the domain or be one of its parent zones",
          );
        }
      }
      const previousZoneId = domain.dnsZoneId;
      await server.prisma.$transaction(async (transaction) => {
        await transaction.managedDomain.update({
          where: { id: domain.id },
          data: { dnsZoneId: request.body.zoneId },
        });
        await writeDomainEvent(transaction, {
          organizationId: domain.organizationId,
          domainId: domain.id,
          actorId: member.userId,
          requestId: request.id,
          operation: request.body.zoneId
            ? "domain.dns.associated"
            : "domain.dns.disassociated",
          previousValue: eventSnapshot({ dnsZoneId: previousZoneId }),
          newValue: eventSnapshot({ dnsZoneId: request.body.zoneId }),
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: domain.organizationId,
          action: request.body.zoneId
            ? "domain.dns.associated"
            : "domain.dns.disassociated",
          resourceType: "managed-domain",
          resourceId: domain.id,
          requestId: request.id,
          metadata: { dnsZoneId: request.body.zoneId },
        });
      });
      const updated = await getDomain(server, domain.id);
      if (!updated) throw new Error("Associated domain could not be reloaded");
      return reply.send({ domain: serializeDomain(updated) });
    },
  );

  app.get(
    "/domains/:id/status",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Domains"],
        summary: "Read server-derived domain and DNS status",
        params: domainParamsSchema,
      },
    },
    async (request, reply) => {
      const domain = await getDomain(server, request.params.id);
      if (!domain) return sendApiError(reply, request.id, 404, "not_found", "Domain not found");
      const member = await requireOrganizationMember(request, reply, domain.organizationId);
      if (!member) return;
      const serialized = serializeDomain(domain);
      return reply.send({
        status: {
          domain: domain.domain,
          status: serialized.status,
          verificationStatus: serialized.verificationStatus,
          dnsStatus: serialized.dnsStatus,
          lastCheckedAt: domain.lastCheckedAt,
          checkedAt: new Date(),
          monitoring: domain.monitoring
            ? {
                status: domain.monitoring.status,
                intervalMs: domain.monitoring.intervalMs,
                nextCheckAt: domain.monitoring.nextCheckAt,
                lastCheckedAt: domain.monitoring.lastCheckedAt,
                consecutiveFailures: domain.monitoring.consecutiveFailures,
              }
            : "NOT_CONFIGURED",
        },
      });
    },
  );

  app.get(
    "/domains/:id/history",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Domain History"],
        summary: "List retained domain activity",
        params: domainParamsSchema,
        querystring: historyQuerySchema,
      },
    },
    async (request, reply) => {
      const userId = request.auth?.kind === "session" ? request.auth.userId : null;
      if (!userId) {
        return sendApiError(reply, request.id, 401, "session_required", "A user session is required");
      }
      const where: Prisma.DomainEventWhereInput = {
        domainIdSnapshot: request.params.id,
        organization: { members: { some: { userId } } },
      };
      if (request.query.cursor) {
        const cursor = await server.prisma.domainEvent.findFirst({
          where: { ...where, id: request.query.cursor },
          select: { id: true },
        });
        if (!cursor) {
          return sendApiError(reply, request.id, 400, "invalid_cursor", "The pagination cursor is not valid for this query");
        }
      }
      const events = await server.prisma.domainEvent.findMany({
        where,
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        ...(request.query.cursor
          ? { cursor: { id: request.query.cursor }, skip: 1 }
          : {}),
        take: request.query.limit + 1,
        select: {
          id: true,
          actorId: true,
          operation: true,
          previousValue: true,
          newValue: true,
          requestId: true,
          createdAt: true,
        },
      });
      if (events.length === 0) {
        return sendApiError(reply, request.id, 404, "not_found", "Domain history not found");
      }
      const hasMore = events.length > request.query.limit;
      const page = hasMore ? events.slice(0, request.query.limit) : events;
      return reply.send({
        history: page,
        pagination: {
          nextCursor: hasMore ? page.at(-1)?.id ?? null : null,
        },
      });
    },
  );
}
