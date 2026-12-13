import { createHash } from "node:crypto";
import type { FastifyInstance, FastifyReply } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { Prisma, DnsRecordType as PrismaDnsRecordType } from "./generated/prisma/client.js";
import { requireSession } from "./auth.js";
import {
  elevatedOrganizationRoles,
  projectWriteRoles,
  requireOrganizationMember,
} from "./authorization.js";
import { createRateLimit, recordAudit, sendApiError } from "./common.js";
import { diagnosticTypes, lookupDns } from "./dns-lookup.js";
import {
  dnsRecordConflict,
  dnsRecordIdentity,
  dnsRecordInputSchema,
  DnsValidationError,
  normalizeZoneDomain,
  validateDnsRecord,
  type DnsRecordInput,
  type ValidatedDnsRecord,
} from "./dns-validation.js";
import { parseBindZoneFile } from "./dns-zonefile.js";
import { enqueueDnssecSigning } from "./dnssec-signing-jobs.js";

async function withSignedZoneMutation<T>(
  server: FastifyInstance,
  domain: string,
  operation: (transaction: Prisma.TransactionClient) => Promise<T>,
): Promise<T> {
  const protectsSignedZone =
    server.authoritativeZoneManager.getZone(domain)?.dnssecEnabled === true;
  let blocked = false;
  try {
    return await server.prisma.$transaction(async (transaction) => {
      const result = await operation(transaction);
      if (protectsSignedZone) {
        server.authoritativeZoneManager.markZoneUnavailable(domain);
        blocked = true;
      }
      return result;
    });
  } catch (error) {
    if (blocked) {
      try {
        const reload = await server.authoritativeZoneManager.reloadAll();
        const failedZone = reload.failedZones.find(
          (failure) => failure.domain === domain,
        );
        if (failedZone) {
          server.log.error(
            { domain, reason: failedZone.reason },
            "Unable to restore signed DNS zone after transaction failure",
          );
        }
      } catch (reloadError) {
        server.log.error(
          {
            domain,
            errorType: reloadError instanceof Error
              ? reloadError.name
              : "UnknownError",
          },
          "Unable to restore signed DNS zone after transaction failure",
        );
      }
    }

    throw error;
  }
}

async function syncAuthoritativeZones(server: FastifyInstance): Promise<{
  loaded: number;
  failed: number;
}> {
  if (!server.appConfig.authoritativeDnsEnabled) {
    return { loaded: 0, failed: 0 };
  }
  const reload = await server.authoritativeZoneManager.reloadAll();
  for (const zone of server.authoritativeZoneManager.listZones()) {
    await server.prisma.authoritativeZoneState.upsert({
      where: { zoneId: zone.id },
      create: {
        zoneId: zone.id,
        role: "PRIMARY",
        loadStatus: "LOADED",
        version: zone.version,
        serial: BigInt(zone.serial),
        sourceHash: zone.sourceHash,
        loadedAt: new Date(),
        lastReloadAt: new Date(),
      },
      update: {
        role: "PRIMARY",
        loadStatus: "LOADED",
        version: zone.version,
        serial: BigInt(zone.serial),
        sourceHash: zone.sourceHash,
        loadedAt: new Date(),
        lastReloadAt: new Date(),
        lastError: null,
      },
    });
  }
  return { loaded: reload.loaded, failed: reload.failed };
}

const zoneStatuses = ["PENDING", "ACTIVE", "PAUSED", "ERROR"] as const;
const pageQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(100).default(20),
  cursor: z.uuid().optional(),
});
const zoneParamsSchema = z.object({ id: z.uuid() });
const recordParamsSchema = z.object({ id: z.uuid() });
const createZoneSchema = z.object({
  organizationId: z.uuid(),
  projectId: z.uuid().nullable().optional(),
  domain: z.string().trim().min(1).max(253),
});
const updateZoneSchema = z
  .object({
    projectId: z.uuid().nullable().optional(),
    defaultTtl: z.number().int().min(0).max(2_147_483_647).optional(),
  })
  .strict()
  .refine((value) => Object.keys(value).length > 0);
const zoneListQuerySchema = pageQuerySchema.extend({
  organizationId: z.uuid().optional(),
  projectId: z.uuid().optional(),
  status: z.enum(zoneStatuses).optional(),
  search: z.string().trim().min(1).max(253).optional(),
});
const recordListQuerySchema = pageQuerySchema.extend({
  type: z.enum(["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA", "PTR"]).optional(),
  search: z.string().trim().min(1).max(253).optional(),
});
const patchRecordSchema = z
  .object({
    name: dnsRecordInputSchema.shape.name.optional(),
    type: dnsRecordInputSchema.shape.type.optional(),
    content: dnsRecordInputSchema.shape.content.optional(),
    ttl: dnsRecordInputSchema.shape.ttl,
    priority: dnsRecordInputSchema.shape.priority,
    weight: dnsRecordInputSchema.shape.weight,
    port: dnsRecordInputSchema.shape.port,
    caaFlags: dnsRecordInputSchema.shape.caaFlags,
    caaTag: dnsRecordInputSchema.shape.caaTag,
  })
  .strict()
  .refine((value) => Object.keys(value).length > 0);
const importSchema = z.object({
  zoneFile: z.string().min(1).max(1_048_576),
  apply: z.boolean().default(false),
});
const diagnosticQuerySchema = z.object({
  domain: z.string().trim().min(1).max(253),
  type: z.enum(diagnosticTypes),
}).strict();
const overviewQuerySchema = z.object({ organizationId: z.uuid() });

const zoneListSelect = {
  id: true,
  organizationId: true,
  projectId: true,
  domain: true,
  status: true,
  defaultTtl: true,
  createdAt: true,
  updatedAt: true,
  _count: { select: { records: true } },
} satisfies Prisma.DnsZoneSelect;

const recordSelect = {
  id: true,
  zoneId: true,
  name: true,
  type: true,
  content: true,
  ttl: true,
  priority: true,
  weight: true,
  port: true,
  caaFlags: true,
  caaTag: true,
  createdAt: true,
  updatedAt: true,
} satisfies Prisma.DnsRecordSelect;

type StoredDnsRecord = Prisma.DnsRecordGetPayload<{ select: typeof recordSelect }>;

function serializeRecord(record: StoredDnsRecord) {
  return {
    ...record,
    priority: record.type === PrismaDnsRecordType.MX || record.type === PrismaDnsRecordType.SRV
      ? record.priority
      : null,
    weight: record.type === PrismaDnsRecordType.SRV ? record.weight : null,
    port: record.type === PrismaDnsRecordType.SRV ? record.port : null,
    caaFlags: record.type === PrismaDnsRecordType.CAA ? record.caaFlags : null,
    caaTag: record.type === PrismaDnsRecordType.CAA ? record.caaTag : null,
  };
}

function serializeSoa(soa: {
  readonly id: string;
  readonly mname: string;
  readonly rname: string;
  readonly serial: bigint;
  readonly refresh: bigint;
  readonly retry: bigint;
  readonly expire: bigint;
  readonly minimum: bigint;
  readonly ttl: number;
}) {
  return {
    ...soa,
    serial: soa.serial.toString(),
    refresh: soa.refresh.toString(),
    retry: soa.retry.toString(),
    expire: soa.expire.toString(),
    minimum: soa.minimum.toString(),
  };
}

function snapshotRecord(record: StoredDnsRecord): Prisma.InputJsonObject {
  return {
    id: record.id,
    name: record.name,
    type: record.type,
    content: record.content,
    ttl: record.ttl,
    priority: record.priority,
    weight: record.weight,
    port: record.port,
    caaFlags: record.caaFlags,
    caaTag: record.caaTag,
  };
}

function snapshotZone(zone: {
  readonly id: string;
  readonly domain: string;
  readonly organizationId: string;
  readonly projectId: string | null;
  readonly status: string;
  readonly defaultTtl: number;
}): Prisma.InputJsonObject {
  return {
    id: zone.id,
    domain: zone.domain,
    organizationId: zone.organizationId,
    projectId: zone.projectId,
    status: zone.status,
    defaultTtl: zone.defaultTtl,
  };
}

function snapshotSoa(soa: {
  readonly mname: string;
  readonly rname: string;
  readonly serial: bigint;
  readonly refresh: bigint;
  readonly retry: bigint;
  readonly expire: bigint;
  readonly minimum: bigint;
  readonly ttl: number;
}): Prisma.InputJsonObject {
  return {
    mname: soa.mname,
    rname: soa.rname,
    serial: soa.serial.toString(),
    refresh: soa.refresh.toString(),
    retry: soa.retry.toString(),
    expire: soa.expire.toString(),
    minimum: soa.minimum.toString(),
    ttl: soa.ttl,
  };
}

async function writeDnsChange(
  transaction: Prisma.TransactionClient,
  entry: {
    readonly organizationId: string;
    readonly zoneId: string;
    readonly zoneDomain: string;
    readonly actorId: string;
    readonly requestId: string;
    readonly operation: string;
    readonly recordId?: string;
    readonly previousValue?: Prisma.InputJsonObject;
    readonly newValue?: Prisma.InputJsonObject;
  },
): Promise<void> {
  await transaction.dnsChangeLog.create({
    data: {
      organizationId: entry.organizationId,
      zoneId: entry.zoneId,
      zoneIdSnapshot: entry.zoneId,
      zoneDomain: entry.zoneDomain,
      actorId: entry.actorId,
      requestId: entry.requestId,
      operation: entry.operation,
      ...(entry.recordId ? { recordId: entry.recordId } : {}),
      ...(entry.previousValue ? { previousValue: entry.previousValue } : {}),
      ...(entry.newValue ? { newValue: entry.newValue } : {}),
    },
  });
}

function sendDnsValidationError(
  reply: FastifyReply,
  requestId: string,
  error: DnsValidationError,
  statusCode = 400,
): FastifyReply {
  return reply.code(statusCode).send({
    error: {
      code: "dns_validation_failed",
      message: "DNS input validation failed",
      requestId,
      details: { issues: error.issues },
    },
  });
}

function sendDnsConflict(
  reply: FastifyReply,
  requestId: string,
  message: string,
  code = "dns_record_conflict",
): FastifyReply {
  return sendApiError(reply, requestId, 409, code, message);
}

async function lockRecordNames(
  transaction: Prisma.TransactionClient,
  zoneId: string,
  names: readonly string[],
): Promise<void> {
  for (const name of [...new Set(names)].sort()) {
    const key = `${zoneId}:${name}`;
    await transaction.$queryRaw`SELECT 1 FROM pg_advisory_xact_lock(hashtextextended(${key}, 0))`;
  }
}

function sameRecord(
  candidate: ValidatedDnsRecord,
  existing: {
    readonly name: string;
    readonly type: string;
    readonly content: string;
    readonly priority: number;
    readonly weight: number;
    readonly port: number;
    readonly caaFlags: number;
    readonly caaTag: string;
  },
): boolean {
  return dnsRecordIdentity(candidate) === dnsRecordIdentity({
    name: existing.name,
    type: existing.type as ValidatedDnsRecord["type"],
    content: existing.content,
    ttl: 0,
    priority: existing.priority,
    weight: existing.weight,
    port: existing.port,
    caaFlags: existing.caaFlags,
    caaTag: existing.caaTag,
  });
}

function recordConflict(
  records: readonly {
    readonly name: string;
    readonly type: string;
    readonly content: string;
    readonly priority: number;
    readonly weight: number;
    readonly port: number;
    readonly caaFlags: number;
    readonly caaTag: string;
  }[],
  candidates: readonly ValidatedDnsRecord[],
): string | null {
  const seen: ValidatedDnsRecord[] = [];
  for (const candidate of candidates) {
    if (records.some((record) => sameRecord(candidate, record))) {
      return `Duplicate ${candidate.type} record at ${candidate.name}`;
    }
    const conflict = dnsRecordConflict(candidate, [
      ...records.map((record) => ({
        name: record.name,
        type: record.type as ValidatedDnsRecord["type"],
      })),
      ...seen,
    ]);
    if (conflict) return `${candidate.name}: ${conflict}`;
    seen.push(candidate);
  }
  return null;
}

function exportTxt(value: string): string {
  const chunks: string[] = [];
  let chunk = "";
  let byteLength = 0;
  for (const character of value) {
    const characterBytes = Buffer.byteLength(character, "utf8");
    if (byteLength + characterBytes > 255) {
      chunks.push(chunk);
      chunk = "";
      byteLength = 0;
    }
    chunk += character;
    byteLength += characterBytes;
  }
  if (chunk || chunks.length === 0) chunks.push(chunk);
  return chunks
    .map((part) => `"${part.replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"`)
    .join(" ");
}

function exportZoneFile(zone: {
  readonly domain: string;
  readonly defaultTtl: number;
  readonly soa: {
    readonly mname: string;
    readonly rname: string;
    readonly serial: bigint;
    readonly refresh: bigint;
    readonly retry: bigint;
    readonly expire: bigint;
    readonly minimum: bigint;
    readonly ttl: number;
  } | null;
  readonly records: readonly StoredDnsRecord[];
}): string {
  if (!zone.soa) {
    throw new DnsValidationError([
      "A zone-file export requires an SOA record; import a complete BIND zone file first",
    ]);
  }

  const lines = [
    `$ORIGIN ${zone.domain}.`,
    `$TTL ${zone.defaultTtl}`,
    `@ ${zone.soa.ttl} IN SOA ${zone.soa.mname}. ${zone.soa.rname}. (`,
    `  ${zone.soa.serial} ; serial`,
    `  ${zone.soa.refresh} ; refresh`,
    `  ${zone.soa.retry} ; retry`,
    `  ${zone.soa.expire} ; expire`,
    `  ${zone.soa.minimum} ; minimum`,
    ")",
  ];

  for (const record of zone.records) {
    let data: string;
    switch (record.type) {
      case "A":
      case "AAAA":
        data = record.content;
        break;
      case "CNAME":
      case "NS":
      case "PTR":
        data = `${record.content}.`;
        break;
      case "MX":
        data = `${record.priority} ${record.content}.`;
        break;
      case "TXT":
        data = exportTxt(record.content);
        break;
      case "SRV":
        data = `${record.priority} ${record.weight} ${record.port} ${record.content}.`;
        break;
      case "CAA":
        data = `${record.caaFlags} ${record.caaTag} ${exportTxt(record.content)}`;
        break;
    }
    lines.push(`${record.name} ${record.ttl} IN ${record.type} ${data}`);
  }
  return `${lines.join("\n")}\n`;
}

export async function registerDnsRoutes(server: FastifyInstance): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.post(
    "/dns/zones",
    {
      preHandler: [requireSession, createRateLimit(10, 60_000)],
      schema: {
        tags: ["DNS Zones"],
        summary: "Create a pending DNS zone",
        body: createZoneSchema,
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

      let domain: string;
      try {
        domain = normalizeZoneDomain(request.body.domain);
      } catch (error) {
        if (error instanceof DnsValidationError) {
          return sendDnsValidationError(reply, request.id, error);
        }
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
        const zone = await server.prisma.$transaction(async (transaction) => {
          const created = await transaction.dnsZone.create({
            data: {
              domain,
              organizationId: request.body.organizationId,
              projectId: request.body.projectId ?? null,
            },
            select: zoneListSelect,
          });
          await writeDnsChange(transaction, {
            organizationId: created.organizationId,
            zoneId: created.id,
            zoneDomain: created.domain,
            actorId: member.userId,
            requestId: request.id,
            operation: "dns.zone.created",
            newValue: snapshotZone({
              ...created,
              status: created.status,
            }),
          });
          await recordAudit(transaction, {
            actorId: member.userId,
            organizationId: created.organizationId,
            action: "dns.zone.created",
            resourceType: "dns-zone",
            resourceId: created.id,
            requestId: request.id,
            metadata: { domain: created.domain },
          });
          return created;
        });
        await syncAuthoritativeZones(server);
        return reply.code(201).send({ zone });
      } catch (error) {
        if (
          error instanceof Prisma.PrismaClientKnownRequestError &&
          error.code === "P2002"
        ) {
          return sendApiError(reply, request.id, 409, "dns_zone_exists", "A DNS zone with this domain already exists");
        }
        throw error;
      }
    },
  );

  app.get(
    "/dns/zones",
    {
      preHandler: requireSession,
      schema: {
        tags: ["DNS Zones"],
        summary: "List DNS zones accessible to the current user",
        querystring: zoneListQuerySchema,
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
      const where: Prisma.DnsZoneWhereInput = {
        ...(request.query.organizationId
          ? { organizationId: request.query.organizationId }
          : {}),
        ...(request.query.projectId ? { projectId: request.query.projectId } : {}),
        ...(request.query.status ? { status: request.query.status } : {}),
        ...(request.query.search
          ? { domain: { contains: request.query.search, mode: "insensitive" as const } }
          : {}),
        organization: {
          members: { some: { userId } },
        },
      };
      if (request.query.cursor) {
        const cursor = await server.prisma.dnsZone.findFirst({
          where: { ...where, id: request.query.cursor },
          select: { id: true },
        });
        if (!cursor) {
          return sendApiError(reply, request.id, 400, "invalid_cursor", "The pagination cursor is not valid for this query");
        }
      }
      const zones = await server.prisma.dnsZone.findMany({
        where,
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        ...(request.query.cursor
          ? { cursor: { id: request.query.cursor }, skip: 1 }
          : {}),
        take: request.query.limit + 1,
        select: zoneListSelect,
      });
      const hasMore = zones.length > request.query.limit;
      const page = hasMore ? zones.slice(0, request.query.limit) : zones;
      return reply.send({
        zones: page,
        pagination: {
          nextCursor: hasMore ? page.at(-1)?.id ?? null : null,
        },
      });
    },
  );

  app.get(
    "/dns/overview",
    {
      preHandler: requireSession,
      schema: {
        tags: ["DNS Zones"],
        summary: "Read database-backed DNS zone and record totals",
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
      const [zoneGroups, totalRecords] = await Promise.all([
        server.prisma.dnsZone.groupBy({
          by: ["status"],
          where: { organizationId: request.query.organizationId },
          _count: { _all: true },
        }),
        server.prisma.dnsRecord.count({
          where: { zone: { organizationId: request.query.organizationId } },
        }),
      ]);
      const counts = new Map(
        zoneGroups.map((group) => [group.status, group._count._all]),
      );
      return reply.send({
        overview: {
          totalZones: zoneGroups.reduce((total, group) => total + group._count._all, 0),
          activeZones: counts.get("ACTIVE") ?? 0,
          pendingZones: counts.get("PENDING") ?? 0,
          pausedZones: counts.get("PAUSED") ?? 0,
          errorZones: counts.get("ERROR") ?? 0,
          totalRecords,
        },
      });
    },
  );

  app.get(
    "/dns/zones/:id",
    {
      preHandler: requireSession,
      schema: {
        tags: ["DNS Zones"],
        summary: "Read a DNS zone",
        params: zoneParamsSchema,
      },
    },
    async (request, reply) => {
      const zone = await server.prisma.dnsZone.findUnique({
        where: { id: request.params.id },
        select: {
          ...zoneListSelect,
          soa: {
            select: {
              id: true,
              mname: true,
              rname: true,
              serial: true,
              refresh: true,
              retry: true,
              expire: true,
              minimum: true,
              ttl: true,
            },
          },
          records: {
            where: { name: "@", type: "NS" },
            orderBy: { content: "asc" },
            select: { id: true, content: true, ttl: true },
          },
        },
      });
      if (!zone) {
        return sendApiError(reply, request.id, 404, "not_found", "DNS zone not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        zone.organizationId,
      );
      if (!member) return;
      const { soa, records, ...zoneData } = zone;
      return reply.send({
        zone: {
          ...zoneData,
          soa: soa ? serializeSoa(soa) : null,
          nameservers: records,
        },
      });
    },
  );

  app.patch(
    "/dns/zones/:id",
    {
      preHandler: [requireSession, createRateLimit(30, 60_000)],
      schema: {
        tags: ["DNS Zones"],
        summary: "Update DNS zone settings",
        params: zoneParamsSchema,
        body: updateZoneSchema,
      },
    },
    async (request, reply) => {
      const existing = await server.prisma.dnsZone.findUnique({
        where: { id: request.params.id },
        select: {
          id: true,
          organizationId: true,
          projectId: true,
          domain: true,
          status: true,
          defaultTtl: true,
        },
      });
      if (!existing) {
        return sendApiError(reply, request.id, 404, "not_found", "DNS zone not found");
      }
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

      const nextProjectId =
        request.body.projectId === undefined
          ? existing.projectId
          : request.body.projectId;
      const nextDefaultTtl = request.body.defaultTtl ?? existing.defaultTtl;
      const updateZone = async (transaction: Prisma.TransactionClient) => {
        const changed = await transaction.dnsZone.update({
          where: { id: existing.id },
          data: {
            projectId: nextProjectId,
            defaultTtl: nextDefaultTtl,
          },
          select: zoneListSelect,
        });
        await writeDnsChange(transaction, {
          organizationId: existing.organizationId,
          zoneId: existing.id,
          zoneDomain: existing.domain,
          actorId: member.userId,
          requestId: request.id,
          operation: "dns.zone.updated",
          previousValue: snapshotZone(existing),
          newValue: snapshotZone(changed),
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: existing.organizationId,
          action: "dns.zone.updated",
          resourceType: "dns-zone",
          resourceId: existing.id,
          requestId: request.id,
          metadata: { fields: Object.keys(request.body) },
        });
        if (nextDefaultTtl !== existing.defaultTtl) {
          await enqueueDnssecSigning(transaction, {
            zoneId: existing.id,
            actorId: member.userId,
            requestId: request.id,
          });
        }
        return changed;
      };
      const updated = nextDefaultTtl !== existing.defaultTtl
        ? await withSignedZoneMutation(server, existing.domain, updateZone)
        : await server.prisma.$transaction(updateZone);
      await syncAuthoritativeZones(server);
      return reply.send({ zone: updated });
    },
  );

  app.delete(
    "/dns/zones/:id",
    {
      preHandler: [requireSession, createRateLimit(10, 60_000)],
      schema: {
        tags: ["DNS Zones"],
        summary: "Delete a DNS zone and its records",
        params: zoneParamsSchema,
        response: { 204: z.null() },
      },
    },
    async (request, reply) => {
      const existing = await server.prisma.dnsZone.findUnique({
        where: { id: request.params.id },
        select: {
          id: true,
          organizationId: true,
          projectId: true,
          domain: true,
          status: true,
          defaultTtl: true,
        },
      });
      if (!existing) {
        return sendApiError(reply, request.id, 404, "not_found", "DNS zone not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        existing.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      await server.prisma.$transaction(async (transaction) => {
        await writeDnsChange(transaction, {
          organizationId: existing.organizationId,
          zoneId: existing.id,
          zoneDomain: existing.domain,
          actorId: member.userId,
          requestId: request.id,
          operation: "dns.zone.deleted",
          previousValue: snapshotZone(existing),
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: existing.organizationId,
          action: "dns.zone.deleted",
          resourceType: "dns-zone",
          resourceId: existing.id,
          requestId: request.id,
        });
        await transaction.dnsZone.delete({ where: { id: existing.id } });
      });
      await syncAuthoritativeZones(server);
      return reply.code(204).send(null);
    },
  );

  app.post(
    "/dns/zones/:id/records",
    {
      preHandler: [requireSession, createRateLimit(60, 60_000)],
      schema: {
        tags: ["DNS Records"],
        summary: "Create a DNS record",
        params: zoneParamsSchema,
        body: dnsRecordInputSchema,
      },
    },
    async (request, reply) => {
      const zone = await server.prisma.dnsZone.findUnique({
        where: { id: request.params.id },
        select: { id: true, organizationId: true, domain: true, defaultTtl: true },
      });
      if (!zone) {
        return sendApiError(reply, request.id, 404, "not_found", "DNS zone not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        zone.organizationId,
        projectWriteRoles,
      );
      if (!member) return;

      let candidate: ValidatedDnsRecord;
      try {
        candidate = validateDnsRecord(request.body, zone.domain, zone.defaultTtl);
      } catch (error) {
        if (error instanceof DnsValidationError) {
          return sendDnsValidationError(reply, request.id, error);
        }
        throw error;
      }

      try {
        const created = await withSignedZoneMutation(
          server,
          zone.domain,
          async (transaction) => {
            await lockRecordNames(transaction, zone.id, [candidate.name]);
            const existing = await transaction.dnsRecord.findMany({
              where: { zoneId: zone.id, name: candidate.name },
              select: { name: true, type: true, content: true, priority: true, weight: true, port: true, caaFlags: true, caaTag: true },
            });
            const conflict = recordConflict(existing, [candidate]);
            if (conflict) throw new DnsValidationError([conflict]);

            const record = await transaction.dnsRecord.create({
              data: { zoneId: zone.id, ...candidate },
              select: recordSelect,
            });
            await writeDnsChange(transaction, {
              organizationId: zone.organizationId,
              zoneId: zone.id,
              zoneDomain: zone.domain,
              actorId: member.userId,
              requestId: request.id,
              operation: "dns.record.created",
              recordId: record.id,
              newValue: snapshotRecord(record),
            });
            await recordAudit(transaction, {
              actorId: member.userId,
              organizationId: zone.organizationId,
              action: "dns.record.created",
              resourceType: "dns-record",
              resourceId: record.id,
              requestId: request.id,
              metadata: { zoneId: zone.id, name: record.name, type: record.type },
            });
            await enqueueDnssecSigning(transaction, {
              zoneId: zone.id,
              actorId: member.userId,
              requestId: request.id,
            });
            return record;
          },
        );
        await syncAuthoritativeZones(server);
        return reply.code(201).send({ record: serializeRecord(created) });
      } catch (error) {
        if (error instanceof DnsValidationError) {
          return sendDnsValidationError(reply, request.id, error, 409);
        }
        if (
          error instanceof Prisma.PrismaClientKnownRequestError &&
          error.code === "P2002"
        ) {
          return sendDnsConflict(reply, request.id, "An identical DNS record already exists");
        }
        throw error;
      }
    },
  );

  app.get(
    "/dns/zones/:id/records",
    {
      preHandler: requireSession,
      schema: {
        tags: ["DNS Records"],
        summary: "List DNS records in a zone",
        params: zoneParamsSchema,
        querystring: recordListQuerySchema,
      },
    },
    async (request, reply) => {
      const zone = await server.prisma.dnsZone.findUnique({
        where: { id: request.params.id },
        select: { id: true, organizationId: true },
      });
      if (!zone) {
        return sendApiError(reply, request.id, 404, "not_found", "DNS zone not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        zone.organizationId,
      );
      if (!member) return;
      const where: Prisma.DnsRecordWhereInput = {
        zoneId: zone.id,
        ...(request.query.type ? { type: request.query.type } : {}),
        ...(request.query.search
          ? {
              OR: [
                { name: { contains: request.query.search, mode: "insensitive" } },
                { content: { contains: request.query.search, mode: "insensitive" } },
              ],
            }
          : {}),
      };
      if (request.query.cursor) {
        const cursor = await server.prisma.dnsRecord.findFirst({
          where: { ...where, id: request.query.cursor },
          select: { id: true },
        });
        if (!cursor) {
          return sendApiError(reply, request.id, 400, "invalid_cursor", "The pagination cursor is not valid for this query");
        }
      }
      const records = await server.prisma.dnsRecord.findMany({
        where,
        orderBy: [{ name: "asc" }, { type: "asc" }, { id: "asc" }],
        ...(request.query.cursor
          ? { cursor: { id: request.query.cursor }, skip: 1 }
          : {}),
        take: request.query.limit + 1,
        select: recordSelect,
      });
      const hasMore = records.length > request.query.limit;
      const page = hasMore ? records.slice(0, request.query.limit) : records;
      return reply.send({
        records: page.map(serializeRecord),
        pagination: { nextCursor: hasMore ? page.at(-1)?.id ?? null : null },
      });
    },
  );

  app.get(
    "/dns/records/:id",
    {
      preHandler: requireSession,
      schema: {
        tags: ["DNS Records"],
        summary: "Read a DNS record",
        params: recordParamsSchema,
      },
    },
    async (request, reply) => {
      const record = await server.prisma.dnsRecord.findUnique({
        where: { id: request.params.id },
        select: { ...recordSelect, zone: { select: { organizationId: true } } },
      });
      if (!record) {
        return sendApiError(reply, request.id, 404, "not_found", "DNS record not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        record.zone.organizationId,
      );
      if (!member) return;
      const { zone: recordZone, ...recordData } = record;
      if (recordZone.organizationId !== member.organizationId) {
        return sendApiError(reply, request.id, 404, "not_found", "DNS record not found");
      }
      return reply.send({ record: serializeRecord(recordData) });
    },
  );

  app.patch(
    "/dns/records/:id",
    {
      preHandler: [requireSession, createRateLimit(60, 60_000)],
      schema: {
        tags: ["DNS Records"],
        summary: "Update a DNS record",
        params: recordParamsSchema,
        body: patchRecordSchema,
      },
    },
    async (request, reply) => {
      const existing = await server.prisma.dnsRecord.findUnique({
        where: { id: request.params.id },
        select: {
          ...recordSelect,
          zone: { select: { organizationId: true, domain: true, defaultTtl: true } },
        },
      });
      if (!existing) {
        return sendApiError(reply, request.id, 404, "not_found", "DNS record not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        existing.zone.organizationId,
        projectWriteRoles,
      );
      if (!member) return;

      const nextType = request.body.type ?? existing.type;
      const keepTypeFields = nextType === existing.type;
      const input: DnsRecordInput = {
        name: request.body.name ?? existing.name,
        type: nextType,
        content: request.body.content ?? existing.content,
        ttl: request.body.ttl ?? existing.ttl,
        ...(request.body.priority !== undefined
          ? { priority: request.body.priority }
          : keepTypeFields && ["MX", "SRV"].includes(nextType)
            ? { priority: existing.priority }
            : {}),
        ...(request.body.weight !== undefined
          ? { weight: request.body.weight }
          : keepTypeFields && nextType === "SRV"
            ? { weight: existing.weight }
            : {}),
        ...(request.body.port !== undefined
          ? { port: request.body.port }
          : keepTypeFields && nextType === "SRV"
            ? { port: existing.port }
            : {}),
        ...(request.body.caaFlags !== undefined
          ? { caaFlags: request.body.caaFlags }
          : keepTypeFields && nextType === "CAA"
            ? { caaFlags: existing.caaFlags }
            : {}),
        ...(request.body.caaTag !== undefined
          ? { caaTag: request.body.caaTag }
          : keepTypeFields && nextType === "CAA"
            ? { caaTag: existing.caaTag }
            : {}),
      };
      let candidate: ValidatedDnsRecord;
      try {
        candidate = validateDnsRecord(
          input,
          existing.zone.domain,
          existing.zone.defaultTtl,
        );
      } catch (error) {
        if (error instanceof DnsValidationError) {
          return sendDnsValidationError(reply, request.id, error);
        }
        throw error;
      }

      try {
        const updated = await withSignedZoneMutation(
          server,
          existing.zone.domain,
          async (transaction) => {
            await lockRecordNames(transaction, existing.zoneId, [
              existing.name,
              candidate.name,
            ]);
            const competing = await transaction.dnsRecord.findMany({
              where: {
                zoneId: existing.zoneId,
                name: { in: [...new Set([existing.name, candidate.name])] },
                id: { not: existing.id },
              },
              select: { name: true, type: true, content: true, priority: true, weight: true, port: true, caaFlags: true, caaTag: true },
            });
            const conflict = recordConflict(competing, [candidate]);
            if (conflict) throw new DnsValidationError([conflict]);

            const changed = await transaction.dnsRecord.update({
              where: { id: existing.id },
              data: candidate,
              select: recordSelect,
            });
            await writeDnsChange(transaction, {
              organizationId: existing.zone.organizationId,
              zoneId: existing.zoneId,
              zoneDomain: existing.zone.domain,
              actorId: member.userId,
              requestId: request.id,
              operation: "dns.record.updated",
              recordId: changed.id,
              previousValue: snapshotRecord(existing),
              newValue: snapshotRecord(changed),
            });
            await recordAudit(transaction, {
              actorId: member.userId,
              organizationId: existing.zone.organizationId,
              action: "dns.record.updated",
              resourceType: "dns-record",
              resourceId: changed.id,
              requestId: request.id,
              metadata: { zoneId: existing.zoneId, fields: Object.keys(request.body) },
            });
            await enqueueDnssecSigning(transaction, {
              zoneId: existing.zoneId,
              actorId: member.userId,
              requestId: request.id,
            });
            return changed;
          },
        );
        await syncAuthoritativeZones(server);
        return reply.send({ record: serializeRecord(updated) });
      } catch (error) {
        if (error instanceof DnsValidationError) {
          return sendDnsValidationError(reply, request.id, error, 409);
        }
        if (
          error instanceof Prisma.PrismaClientKnownRequestError &&
          error.code === "P2002"
        ) {
          return sendDnsConflict(reply, request.id, "An identical DNS record already exists");
        }
        throw error;
      }
    },
  );

  app.delete(
    "/dns/records/:id",
    {
      preHandler: [requireSession, createRateLimit(60, 60_000)],
      schema: {
        tags: ["DNS Records"],
        summary: "Delete a DNS record",
        params: recordParamsSchema,
        response: { 204: z.null() },
      },
    },
    async (request, reply) => {
      const existing = await server.prisma.dnsRecord.findUnique({
        where: { id: request.params.id },
        select: {
          ...recordSelect,
          zone: { select: { organizationId: true, domain: true } },
        },
      });
      if (!existing) {
        return sendApiError(reply, request.id, 404, "not_found", "DNS record not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        existing.zone.organizationId,
        projectWriteRoles,
      );
      if (!member) return;
      await withSignedZoneMutation(
        server,
        existing.zone.domain,
        async (transaction) => {
          await lockRecordNames(transaction, existing.zoneId, [existing.name]);
          await writeDnsChange(transaction, {
            organizationId: existing.zone.organizationId,
            zoneId: existing.zoneId,
            zoneDomain: existing.zone.domain,
            actorId: member.userId,
            requestId: request.id,
            operation: "dns.record.deleted",
            recordId: existing.id,
            previousValue: snapshotRecord(existing),
          });
          await recordAudit(transaction, {
            actorId: member.userId,
            organizationId: existing.zone.organizationId,
            action: "dns.record.deleted",
            resourceType: "dns-record",
            resourceId: existing.id,
            requestId: request.id,
            metadata: { zoneId: existing.zoneId, name: existing.name, type: existing.type },
          });
          await transaction.dnsRecord.delete({ where: { id: existing.id } });
          await enqueueDnssecSigning(transaction, {
            zoneId: existing.zoneId,
            actorId: member.userId,
            requestId: request.id,
          });
        },
      );
      await syncAuthoritativeZones(server);
      return reply.code(204).send(null);
    },
  );

  app.post(
    "/dns/zones/:id/import",
    {
      preHandler: [requireSession, createRateLimit(5, 60_000)],
      schema: {
        tags: ["DNS Import and Export"],
        summary: "Preview or transactionally import a BIND zone file",
        params: zoneParamsSchema,
        body: importSchema,
      },
    },
    async (request, reply) => {
      const zone = await server.prisma.dnsZone.findUnique({
        where: { id: request.params.id },
        select: { id: true, organizationId: true, domain: true, defaultTtl: true },
      });
      if (!zone) {
        return sendApiError(reply, request.id, 404, "not_found", "DNS zone not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        zone.organizationId,
        projectWriteRoles,
      );
      if (!member) return;

      let parsed;
      try {
        parsed = parseBindZoneFile(
          request.body.zoneFile,
          zone.domain,
          zone.defaultTtl,
        );
      } catch (error) {
        if (error instanceof DnsValidationError) {
          return sendDnsValidationError(reply, request.id, error);
        }
        throw error;
      }

      const sourceSha256 = createHash("sha256")
        .update(request.body.zoneFile)
        .digest("hex");
      const errors = [...parsed.errors];
      if (parsed.valid) {
        const existing = await server.prisma.dnsRecord.findMany({
          where: { zoneId: zone.id },
          select: { name: true, type: true, content: true, priority: true, weight: true, port: true, caaFlags: true, caaTag: true },
        });
        const conflict = recordConflict(existing, parsed.records);
        if (conflict) errors.push(conflict);
      }
      const valid = errors.length === 0;

      if (!valid) {
        const job = await server.prisma.$transaction(async (transaction) => {
          const created = await transaction.dnsImportJob.create({
            data: {
              organizationId: zone.organizationId,
              zoneId: zone.id,
              requestedById: member.userId,
              requestId: request.id,
              sourceSha256,
              status: "FAILED",
              recordsTotal: parsed.recordsTotal,
              importedRecords: 0,
              validationErrors: errors,
              completedAt: new Date(),
            },
            select: { id: true, status: true, recordsTotal: true, importedRecords: true },
          });
          await recordAudit(transaction, {
            actorId: member.userId,
            organizationId: zone.organizationId,
            action: "dns.import.failed",
            resourceType: "dns-zone",
            resourceId: zone.id,
            requestId: request.id,
            metadata: { sourceSha256, errorCount: errors.length },
          });
          return created;
        });
        return reply.code(request.body.apply ? 422 : 200).send({
          import: job,
          valid: false,
          applied: false,
          errors,
        });
      }

      if (!request.body.apply) {
        const job = await server.prisma.$transaction(async (transaction) => {
          const created = await transaction.dnsImportJob.create({
            data: {
              organizationId: zone.organizationId,
              zoneId: zone.id,
              requestedById: member.userId,
              requestId: request.id,
              sourceSha256,
              status: "PREVIEWED",
              recordsTotal: parsed.recordsTotal,
              importedRecords: 0,
            },
            select: { id: true, status: true, recordsTotal: true, importedRecords: true },
          });
          await recordAudit(transaction, {
            actorId: member.userId,
            organizationId: zone.organizationId,
            action: "dns.import.previewed",
            resourceType: "dns-zone",
            resourceId: zone.id,
            requestId: request.id,
            metadata: { sourceSha256, recordsTotal: parsed.recordsTotal },
          });
          return created;
        });
        return reply.send({
          import: job,
          valid: true,
          applied: false,
          records: parsed.records,
          soa: parsed.soa
            ? {
                mname: parsed.soa.mname,
                rname: parsed.soa.rname,
                serial: parsed.soa.serial.toString(),
                ttl: parsed.soa.ttl,
              }
            : null,
        });
      }

      try {
        const result = await withSignedZoneMutation(
          server,
          zone.domain,
          async (transaction) => {
            await lockRecordNames(
              transaction,
              zone.id,
              parsed.records.map((record) => record.name),
            );
            const currentRecords = await transaction.dnsRecord.findMany({
              where: { zoneId: zone.id },
              select: { name: true, type: true, content: true, priority: true, weight: true, port: true, caaFlags: true, caaTag: true },
            });
            const currentConflict = recordConflict(currentRecords, parsed.records);
            if (currentConflict) throw new DnsValidationError([currentConflict]);

            const importJob = await transaction.dnsImportJob.create({
              data: {
                organizationId: zone.organizationId,
                zoneId: zone.id,
                requestedById: member.userId,
                requestId: request.id,
                sourceSha256,
                status: "SUCCEEDED",
                recordsTotal: parsed.recordsTotal,
                importedRecords: parsed.records.length,
                completedAt: new Date(),
              },
              select: { id: true, status: true, recordsTotal: true, importedRecords: true },
            });

            const existingSoa = await transaction.dnsZoneSoa.findUnique({
              where: { zoneId: zone.id },
            });
            if (!parsed.soa) {
              throw new DnsValidationError(["A valid SOA record is required"]);
            }
            const soaData = {
              mname: parsed.soa.mname,
              rname: parsed.soa.rname,
              serial: parsed.soa.serial,
              refresh: parsed.soa.refresh,
              retry: parsed.soa.retry,
              expire: parsed.soa.expire,
              minimum: parsed.soa.minimum,
              ttl: parsed.soa.ttl,
            };
            const soa = existingSoa
              ? await transaction.dnsZoneSoa.update({
                  where: { zoneId: zone.id },
                  data: soaData,
                })
              : await transaction.dnsZoneSoa.create({
                  data: { zoneId: zone.id, ...soaData },
                });
            await writeDnsChange(transaction, {
              organizationId: zone.organizationId,
              zoneId: zone.id,
              zoneDomain: zone.domain,
              actorId: member.userId,
              requestId: request.id,
              operation: existingSoa ? "dns.zone.soa.updated" : "dns.zone.soa.created",
              ...(existingSoa
                ? { previousValue: snapshotSoa(existingSoa) }
                : {}),
              newValue: snapshotSoa(soa),
            });

            for (const candidate of parsed.records) {
              const record = await transaction.dnsRecord.create({
                data: { zoneId: zone.id, ...candidate },
                select: recordSelect,
              });
              await writeDnsChange(transaction, {
                organizationId: zone.organizationId,
                zoneId: zone.id,
                zoneDomain: zone.domain,
                actorId: member.userId,
                requestId: request.id,
                operation: "dns.record.imported",
                recordId: record.id,
                newValue: snapshotRecord(record),
              });
            }
            await writeDnsChange(transaction, {
              organizationId: zone.organizationId,
              zoneId: zone.id,
              zoneDomain: zone.domain,
              actorId: member.userId,
              requestId: request.id,
              operation: "dns.records.imported",
              newValue: {
                importJobId: importJob.id,
                sourceSha256,
                count: parsed.records.length,
              },
            });
            await recordAudit(transaction, {
              actorId: member.userId,
              organizationId: zone.organizationId,
              action: "dns.records.imported",
              resourceType: "dns-zone",
              resourceId: zone.id,
              requestId: request.id,
              metadata: { importJobId: importJob.id, count: parsed.records.length },
            });
            await enqueueDnssecSigning(transaction, {
              zoneId: zone.id,
              actorId: member.userId,
              requestId: request.id,
            });
            return importJob;
          },
        );
        await syncAuthoritativeZones(server);
        return reply.code(201).send({
          import: result,
          valid: true,
          applied: true,
          importedRecords: parsed.records.length,
        });
      } catch (error) {
        if (error instanceof DnsValidationError) {
          const job = await server.prisma.$transaction(async (transaction) => {
            const created = await transaction.dnsImportJob.create({
              data: {
                organizationId: zone.organizationId,
                zoneId: zone.id,
                requestedById: member.userId,
                requestId: request.id,
                sourceSha256,
                status: "FAILED",
                recordsTotal: parsed.recordsTotal,
                importedRecords: 0,
                validationErrors: [...error.issues],
                completedAt: new Date(),
              },
              select: { id: true, status: true, recordsTotal: true, importedRecords: true },
            });
            await recordAudit(transaction, {
              actorId: member.userId,
              organizationId: zone.organizationId,
              action: "dns.import.failed",
              resourceType: "dns-zone",
              resourceId: zone.id,
              requestId: request.id,
              metadata: { sourceSha256, errorCount: error.issues.length },
            });
            return created;
          });
          return reply.code(409).send({
            import: job,
            valid: false,
            applied: false,
            errors: error.issues,
          });
        }
        if (
          error instanceof Prisma.PrismaClientKnownRequestError &&
          error.code === "P2002"
        ) {
          return sendDnsConflict(reply, request.id, "The import contains a record that already exists");
        }
        throw error;
      }
    },
  );

  app.get(
    "/dns/zones/:id/export",
    {
      preHandler: [requireSession, createRateLimit(60, 60_000)],
      schema: {
        tags: ["DNS Import and Export"],
        summary: "Download a BIND zone file",
        params: zoneParamsSchema,
      },
    },
    async (request, reply) => {
      const zone = await server.prisma.dnsZone.findUnique({
        where: { id: request.params.id },
        select: {
          id: true,
          organizationId: true,
          domain: true,
          defaultTtl: true,
          soa: {
            select: {
              mname: true,
              rname: true,
              serial: true,
              refresh: true,
              retry: true,
              expire: true,
              minimum: true,
              ttl: true,
            },
          },
          records: { orderBy: [{ name: "asc" }, { type: "asc" }, { content: "asc" }], select: recordSelect },
        },
      });
      if (!zone) {
        return sendApiError(reply, request.id, 404, "not_found", "DNS zone not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        zone.organizationId,
      );
      if (!member) return;
      let output: string;
      try {
        output = exportZoneFile(zone);
      } catch (error) {
        if (error instanceof DnsValidationError) {
          return sendDnsValidationError(reply, request.id, error, 409);
        }
        throw error;
      }
      reply
        .type("text/plain; charset=utf-8")
        .header("content-disposition", `attachment; filename="${zone.domain}.zone"`);
      return reply.send(output);
    },
  );

  app.post(
    "/dns/zones/:id/activate",
    {
      preHandler: [requireSession, createRateLimit(10, 60_000)],
      schema: {
        tags: ["DNS Zones"],
        summary: "Request authoritative DNS activation",
        params: zoneParamsSchema,
      },
    },
    async (request, reply) => {
      const zone = await server.prisma.dnsZone.findUnique({
        where: { id: request.params.id },
        select: { id: true, organizationId: true },
      });
      if (!zone) {
        return sendApiError(reply, request.id, 404, "not_found", "DNS zone not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        zone.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      if (!server.appConfig.authoritativeDnsEnabled) {
        return sendApiError(
          reply,
          request.id,
          503,
          "dns_provider_unavailable",
          "Authoritative DNS is not configured; the zone status was not changed",
        );
      }
      const existing = await server.prisma.dnsZone.findUnique({
        where: { id: zone.id },
        select: {
          id: true,
          organizationId: true,
          projectId: true,
          domain: true,
          status: true,
          defaultTtl: true,
        },
      });
      if (!existing) {
        return sendApiError(reply, request.id, 404, "not_found", "DNS zone not found");
      }
      if (existing.status === "ACTIVE") {
        const sync = await syncAuthoritativeZones(server);
        if (!sync.loaded) {
          return sendApiError(
            reply,
            request.id,
            409,
            "zone_not_loaded",
            "The zone could not be loaded into the authoritative DNS server",
          );
        }
      }
      const changed = await server.prisma.$transaction(async (transaction) => {
        const active = await transaction.dnsZone.update({
          where: { id: existing.id },
          data: { status: "ACTIVE" },
          select: zoneListSelect,
        });
        await writeDnsChange(transaction, {
          organizationId: existing.organizationId,
          zoneId: existing.id,
          zoneDomain: existing.domain,
          actorId: member.userId,
          requestId: request.id,
          operation: "dns.zone.activated",
          previousValue: snapshotZone(existing),
          newValue: snapshotZone(active),
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: existing.organizationId,
          action: "dns.zone.activated",
          resourceType: "dns-zone",
          resourceId: existing.id,
          requestId: request.id,
        });
        return active;
      });
      const sync = await syncAuthoritativeZones(server);
      const loaded = server.authoritativeZoneManager.getZone(existing.domain);
      if (!loaded || sync.failed > 0) {
        await server.prisma.dnsZone.update({
          where: { id: existing.id },
          data: { status: "ERROR" },
        });
        return sendApiError(
          reply,
          request.id,
          409,
          "zone_activation_failed",
          "The zone was not safely activated by the authoritative DNS server",
        );
      }
      await server.prisma.authoritativeZoneState.upsert({
        where: { zoneId: existing.id },
        create: {
          zoneId: existing.id,
          role: "PRIMARY",
          loadStatus: "LOADED",
          version: loaded.version,
          serial: BigInt(loaded.serial),
          sourceHash: loaded.sourceHash,
          loadedAt: new Date(),
          lastReloadAt: new Date(),
        },
        update: {
          role: "PRIMARY",
          loadStatus: "LOADED",
          version: loaded.version,
          serial: BigInt(loaded.serial),
          sourceHash: loaded.sourceHash,
          loadedAt: new Date(),
          lastReloadAt: new Date(),
          lastError: null,
        },
      });
      return reply.send({ zone: changed, authoritativeDns: "local_listening" });
    },
  );

  app.post(
    "/dns/zones/:id/pause",
    {
      preHandler: [requireSession, createRateLimit(10, 60_000)],
      schema: {
        tags: ["DNS Zones"],
        summary: "Pause zone configuration in the control plane",
        params: zoneParamsSchema,
      },
    },
    async (request, reply) => {
      const existing = await server.prisma.dnsZone.findUnique({
        where: { id: request.params.id },
        select: {
          id: true,
          organizationId: true,
          projectId: true,
          domain: true,
          status: true,
          defaultTtl: true,
        },
      });
      if (!existing) {
        return sendApiError(reply, request.id, 404, "not_found", "DNS zone not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        existing.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      if (existing.status === "PAUSED") {
        return reply.send({ zone: existing, authoritativeDns: "not_configured" });
      }
      const zone = await server.prisma.$transaction(async (transaction) => {
        const changed = await transaction.dnsZone.update({
          where: { id: existing.id },
          data: { status: "PAUSED" },
          select: zoneListSelect,
        });
        await writeDnsChange(transaction, {
          organizationId: existing.organizationId,
          zoneId: existing.id,
          zoneDomain: existing.domain,
          actorId: member.userId,
          requestId: request.id,
          operation: "dns.zone.paused",
          previousValue: snapshotZone(existing),
          newValue: snapshotZone(changed),
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: existing.organizationId,
          action: "dns.zone.paused",
          resourceType: "dns-zone",
          resourceId: existing.id,
          requestId: request.id,
        });
        return changed;
      });
      await syncAuthoritativeZones(server);
      return reply.send({
        zone,
        authoritativeDns: server.appConfig.authoritativeDnsEnabled
          ? "local_paused"
          : "not_configured",
      });
    },
  );

  app.get(
    "/dns/zones/:id/history",
    {
      preHandler: requireSession,
      schema: {
        tags: ["DNS History"],
        summary: "Read DNS zone change history",
        params: zoneParamsSchema,
        querystring: pageQuerySchema,
      },
    },
    async (request, reply) => {
      const zone = await server.prisma.dnsZone.findUnique({
        where: { id: request.params.id },
        select: { organizationId: true },
      });
      const historicalZone = zone
        ? null
        : await server.prisma.dnsChangeLog.findFirst({
            where: { zoneIdSnapshot: request.params.id },
            select: { organizationId: true },
          });
      const organizationId = zone?.organizationId ?? historicalZone?.organizationId;
      if (!organizationId) {
        return sendApiError(reply, request.id, 404, "not_found", "DNS zone history not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        organizationId,
      );
      if (!member) return;
      const where = { zoneIdSnapshot: request.params.id };
      if (request.query.cursor) {
        const cursor = await server.prisma.dnsChangeLog.findFirst({
          where: { ...where, id: request.query.cursor },
          select: { id: true },
        });
        if (!cursor) {
          return sendApiError(reply, request.id, 400, "invalid_cursor", "The pagination cursor is not valid for this query");
        }
      }
      const history = await server.prisma.dnsChangeLog.findMany({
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
          zoneDomain: true,
          previousValue: true,
          newValue: true,
          createdAt: true,
        },
      });
      const hasMore = history.length > request.query.limit;
      const page = hasMore ? history.slice(0, request.query.limit) : history;
      return reply.send({
        history: page,
        pagination: { nextCursor: hasMore ? page.at(-1)?.id ?? null : null },
      });
    },
  );

  app.get(
    "/dns/diagnostics/lookup",
    {
      preHandler: [requireSession, createRateLimit(20, 60_000)],
      schema: {
        tags: ["DNS Diagnostics"],
        summary: "Query DNS records through configured recursive resolvers",
        querystring: diagnosticQuerySchema,
      },
    },
    async (request, reply) => {
      let domain: string;
      try {
        domain = normalizeZoneDomain(request.query.domain);
      } catch (error) {
        if (error instanceof DnsValidationError) {
          return sendDnsValidationError(reply, request.id, error);
        }
        throw error;
      }
      const result = await lookupDns(
        domain,
        request.query.type,
        server.appConfig.dnsResolvers,
        server.appConfig.dnsLookupTimeoutMs,
      );
      return reply.send({ lookup: result });
    },
  );
}
