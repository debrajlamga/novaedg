import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { requireSession } from "./auth.js";
import { planZoneTransfer } from "./authoritative-dns.js";
import { elevatedOrganizationRoles, requireOrganizationMember } from "./authorization.js";
import { sendApiError } from "./common.js";

const zoneParamsSchema = z.object({ id: z.uuid() });
const transferSchema = z.object({
  type: z.enum(["AXFR", "IXFR"]),
  primarySerial: z.number().int().min(0).max(0xffffffff),
  secondarySerial: z.number().int().min(0).max(0xffffffff),
  authorized: z.boolean().default(false),
}).strict();

export async function registerAuthoritativeDnsRoutes(
  server: FastifyInstance,
): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.get(
    "/authoritative/status",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Authoritative DNS"],
        summary: "Read local authoritative DNS status",
      },
    },
    async (_request) => {
      const status = server.authoritativeDnsServer.getStatus();
      return {
        authoritative: {
          ...status,
          zones: server.authoritativeZoneManager.listZones().map((zone) => ({
            id: zone.id,
            organizationId: zone.organizationId,
            domain: zone.domain,
            version: zone.version,
            serial: zone.serial,
            recordCount: zone.records.length,
            soa: zone.soa,
          })),
        },
      };
    },
  );

  app.post(
    "/authoritative/reload",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Authoritative DNS"],
        summary: "Reload all configured local authoritative zones",
      },
    },
    async (_request, reply) => {
      const result = await server.authoritativeZoneManager.reloadAll();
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
      return reply.send({
        reload: {
          loaded: result.loaded,
          failed: result.failed,
          zoneCount: server.authoritativeZoneManager.getZoneCount(),
        },
      });
    },
  );

  app.post(
    "/authoritative/zones/:id/reload",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Authoritative DNS"],
        summary: "Reload one DNS zone into the local authoritative core",
        params: zoneParamsSchema,
      },
    },
    async (request, reply) => {
      const zone = await server.prisma.dnsZone.findUnique({
        where: { id: request.params.id },
        select: { id: true, organizationId: true, domain: true },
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
      await server.authoritativeZoneManager.reloadAll();
      const loaded = server.authoritativeZoneManager.getZone(zone.domain);
      if (!loaded) {
        return sendApiError(
          reply,
          request.id,
          409,
          "zone_not_loaded",
          "The zone is not eligible for local authoritative loading",
        );
      }
      await server.prisma.authoritativeZoneState.upsert({
        where: { zoneId: zone.id },
        create: {
          zoneId: zone.id,
          role: "PRIMARY",
          loadStatus: "LOADED",
          version: loaded.version,
          serial: BigInt(loaded.serial),
          sourceHash: loaded.sourceHash,
          loadedAt: new Date(),
          lastReloadAt: new Date(),
        },
        update: {
          loadStatus: "LOADED",
          role: "PRIMARY",
          version: loaded.version,
          serial: BigInt(loaded.serial),
          sourceHash: loaded.sourceHash,
          loadedAt: new Date(),
          lastReloadAt: new Date(),
          lastError: null,
        },
      });
      return reply.send({ zone: loaded });
    },
  );

  app.post(
    "/authoritative/transfers/simulate",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Authoritative DNS"],
        summary: "Simulate an AXFR/IXFR transfer decision",
        body: transferSchema,
      },
    },
    async (request) => ({
      transfer: planZoneTransfer(
        request.body.type,
        request.body.primarySerial,
        request.body.secondarySerial,
        request.body.authorized,
      ),
      operational: false,
      mode: "SIMULATED",
    }),
  );
}
