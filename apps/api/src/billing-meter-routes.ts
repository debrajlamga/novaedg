import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { requireSession } from "./auth.js";
import {
  elevatedOrganizationRoles,
  requireOrganizationMember,
} from "./authorization.js";
import { createRateLimit, recordAudit } from "./common.js";
import {
  meterLagMinutes,
  syncBillingMetersForOrganization,
  syncStorageConsumptionMeter,
} from "./billing-meter-sync.js";
import { reconcileOrganizationUsage } from "./billing-reconciliation.js";
import { Prisma } from "./generated/prisma/client.js";

/**
 * Phase 6 Step 2 — billing-meter read/sync/reconciliation APIs.
 *
 * Reads are organization-member scoped; sync and reconciliation require
 * an elevated organization role and are audited. All values are actual
 * persisted measurements — no prices or charges are exposed or created.
 */

const orgParamsSchema = z.object({ organizationId: z.uuid() });
const rangeQuerySchema = z.object({
  from: z.iso.datetime({ offset: true }).optional(),
  to: z.iso.datetime({ offset: true }).optional(),
  days: z.coerce.number().int().min(1).max(90).default(30),
}).strict().superRefine((query, context) => {
  if ((query.from && !query.to) || (!query.from && query.to)) {
    context.addIssue({ code: "custom", message: "from and to must be provided together" });
    return;
  }
  if (query.from && query.to) {
    const from = Date.parse(query.from);
    const to = Date.parse(query.to);
    if (from >= to) context.addIssue({ code: "custom", message: "from must be earlier than to" });
    if (to > Date.now()) context.addIssue({ code: "custom", message: "to cannot be in the future" });
    if (to - from > 90 * 24 * 60 * 60 * 1_000) {
      context.addIssue({ code: "custom", message: "Ranges cannot exceed 90 days" });
    }
  }
});

function resolveRange(query: {
  from?: string | undefined;
  to?: string | undefined;
  days: number;
}): { from: Date; to: Date } {
  if (query.from && query.to) return { from: new Date(query.from), to: new Date(query.to) };
  const to = new Date();
  return { from: new Date(to.getTime() - query.days * 86_400_000), to };
}

const managedMeters = [
  "CDN_BANDWIDTH",
  "PROXY_TRAFFIC",
  "DNS_QUERIES",
  "API_USAGE",
  "STORAGE",
  "STORAGE_UPLOAD",
  "STORAGE_DOWNLOAD",
] as const;

export async function registerBillingMeterRoutes(
  server: FastifyInstance,
): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();
  const readPreHandler = [requireSession, createRateLimit(60, 60_000)];
  const writePreHandler = [requireSession, createRateLimit(10, 60_000)];

  app.get(
    "/organizations/:organizationId/billing/meters/summary",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Billing"],
        summary: "Organization billing-meter totals from persisted usage events",
        params: orgParamsSchema,
        querystring: rangeQuerySchema,
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      const member = await requireOrganizationMember(request, reply, organizationId);
      if (!member) return;
      const { from, to } = resolveRange(request.query);
      // Managed (Step 2) events supersede legacy Step 1 rollup events for
      // the same meter+period; count managed rows when present so totals
      // never double-count the migration overlap. Unmanaged historical
      // events are always counted.
      const rows = await server.prisma.$queryRaw<Array<{
        meter: string;
        events: string;
        quantity: string;
        unit: string;
      }>>(Prisma.sql`
        SELECT "meter"::text AS "meter",
          COUNT(*)::text AS "events",
          COALESCE(SUM("quantity"), 0)::text AS "quantity",
          MIN("unit") AS "unit"
        FROM "BillingUsageEvent" e
        WHERE e."organizationId" = ${organizationId}::uuid
          AND e."occurredAt" >= ${from} AND e."occurredAt" < ${to}
          AND NOT (
            e."sourceSystem" = 'analytics-rollup'
            AND EXISTS (
              SELECT 1 FROM "BillingUsageEvent" m
              WHERE m."organizationId" = e."organizationId"
                AND m."meter" = e."meter"
                AND m."occurredAt" = e."occurredAt"
                AND m."sourceSystem" = 'billing-meter-sync'
            )
          )
        GROUP BY "meter"
        ORDER BY "meter" ASC
      `);
      const lag = await meterLagMinutes(server.prisma, organizationId);
      return reply.send({
        range: { from: from.toISOString(), to: to.toISOString() },
        meters: rows.map((row) => ({
          meter: row.meter,
          events: row.events,
          quantity: row.quantity,
          unit: row.unit,
        })),
        meterLagMinutes: lag,
      });
    },
  );

  app.get(
    "/organizations/:organizationId/billing/meters/events",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Billing"],
        summary: "Bounded list of billing-meter events for the organization",
        params: orgParamsSchema,
        querystring: rangeQuerySchema.extend({
          meter: z.enum(managedMeters).optional(),
          limit: z.coerce.number().int().min(1).max(200).default(100),
        }).strict(),
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      const member = await requireOrganizationMember(request, reply, organizationId);
      if (!member) return;
      const { from, to } = resolveRange(request.query);
      const events = await server.prisma.billingUsageEvent.findMany({
        where: {
          organizationId,
          occurredAt: { gte: from, lt: to },
          ...(request.query.meter ? { meter: request.query.meter } : {}),
        },
        orderBy: [{ occurredAt: "desc" }, { eventKey: "asc" }],
        take: request.query.limit,
        select: {
          id: true,
          meter: true,
          eventKey: true,
          quantity: true,
          unit: true,
          occurredAt: true,
          sourceSystem: true,
          sourceReference: true,
        },
      });
      return reply.send({
        range: { from: from.toISOString(), to: to.toISOString() },
        events: events.map((event) => ({
          ...event,
          quantity: event.quantity.toString(),
          occurredAt: event.occurredAt.toISOString(),
        })),
      });
    },
  );

  app.post(
    "/organizations/:organizationId/billing/meters/sync",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Billing"],
        summary: "Recompute billing-meter events from source telemetry (idempotent)",
        params: orgParamsSchema,
        body: z.object({
          granularity: z.enum(["HOUR", "DAY"]).default("HOUR"),
        }).strict(),
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      const member = await requireOrganizationMember(
        request,
        reply,
        organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const result = await syncBillingMetersForOrganization(
        server.prisma,
        organizationId,
        { granularity: request.body.granularity, trigger: "api" },
      );
      const capturedAt = new Date();
      capturedAt.setUTCMinutes(0, 0, 0);
      const storage = await syncStorageConsumptionMeter(
        server.prisma,
        organizationId,
        capturedAt,
      );
      await recordAudit(server.prisma, {
        actorId: member.userId,
        organizationId,
        action: "billing_meter.sync.run",
        resourceType: "BillingMeterSyncRun",
        resourceId: result.runId,
        requestId: request.id,
        metadata: {
          granularity: request.body.granularity,
          periodsProcessed: result.periodsProcessed,
          eventsCreated: result.eventsCreated,
          eventsUpdated: result.eventsUpdated,
          eventsUnchanged: result.eventsUnchanged,
          storageConsumptionCreated: storage.created,
        },
      });
      return reply.send({ sync: result, storageConsumptionCreated: storage.created });
    },
  );

  app.post(
    "/organizations/:organizationId/billing/meters/reconcile",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Billing"],
        summary: "Reconcile billing-meter events and aggregates against source telemetry",
        params: orgParamsSchema,
        body: z.object({
          granularity: z.enum(["HOUR", "DAY"]).default("HOUR"),
          repair: z.boolean().default(true),
        }).strict(),
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      const member = await requireOrganizationMember(
        request,
        reply,
        organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const result = await reconcileOrganizationUsage(
        server.prisma,
        organizationId,
        {
          granularity: request.body.granularity,
          repair: request.body.repair,
          trigger: "api",
        },
      );
      await recordAudit(server.prisma, {
        actorId: member.userId,
        organizationId,
        action: "billing_meter.reconciliation.run",
        resourceType: "BillingReconciliationRun",
        resourceId: result.runId,
        requestId: request.id,
        metadata: {
          granularity: request.body.granularity,
          repair: request.body.repair,
          periodsChecked: result.periodsChecked,
          discrepancies: result.discrepancies,
          eventsRepaired: result.eventsRepaired,
          aggregatesChecked: result.aggregatesChecked,
          aggregatesRepaired: result.aggregatesRepaired,
        },
      });
      return reply.send({ reconciliation: result });
    },
  );

  app.get(
    "/organizations/:organizationId/billing/meters/runs",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Billing"],
        summary: "Recent meter-sync and reconciliation run history",
        params: orgParamsSchema,
        querystring: z.object({
          limit: z.coerce.number().int().min(1).max(50).default(20),
        }).strict(),
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      const member = await requireOrganizationMember(request, reply, organizationId);
      if (!member) return;
      const [syncRuns, reconciliationRuns] = await Promise.all([
        server.prisma.billingMeterSyncRun.findMany({
          where: { organizationId },
          orderBy: { startedAt: "desc" },
          take: request.query.limit,
        }),
        server.prisma.billingReconciliationRun.findMany({
          where: { organizationId },
          orderBy: { startedAt: "desc" },
          take: request.query.limit,
        }),
      ]);
      return reply.send({
        syncRuns: syncRuns.map((run) => ({
          ...run,
          startedAt: run.startedAt.toISOString(),
          completedAt: run.completedAt?.toISOString() ?? null,
        })),
        reconciliationRuns: reconciliationRuns.map((run) => ({
          ...run,
          startedAt: run.startedAt.toISOString(),
          completedAt: run.completedAt?.toISOString() ?? null,
        })),
      });
    },
  );
}
