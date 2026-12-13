import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { requireSession } from "./auth.js";
import {
  computeAuthoritativeSourceHash,
  type AuthoritativeRecord,
} from "./authoritative-dns.js";
import { elevatedOrganizationRoles, requireOrganizationMember } from "./authorization.js";
import { recordAudit, sendApiError } from "./common.js";
import {
  decryptPrivateKey,
  dnskeyDsDigest,
  dnssecSnapshotHash,
  generateDnssecKeyPair,
  signRrset,
  verifyRrsig,
  buildNsec,
  compareCanonicalDnsNames,
  type DnssecPublicKey,
  type DnssecRecordData,
  type DnssecRrsig,
} from "./dnssec.js";
import {
  enqueueDnssecSigning,
  isInternalDnssecSigningRequest,
} from "./dnssec-signing-jobs.js";

const zoneParamsSchema = z.object({ id: z.uuid() });

export async function registerDnssecRoutes(
  server: FastifyInstance,
): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.get(
    "/dns/zones/:id/dnssec",
    {
      preHandler: requireSession,
      schema: {
        tags: ["DNSSEC"],
        summary: "Read local DNSSEC status",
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
          soa: true,
          records: {
            select: {
              name: true,
              type: true,
              content: true,
              ttl: true,
              priority: true,
              weight: true,
              port: true,
              caaFlags: true,
              caaTag: true,
            },
          },
        },
      });
      if (!zone) {
        return sendApiError(reply, request.id, 404, "not_found", "DNS zone not found");
      }
      const member = await requireOrganizationMember(request, reply, zone.organizationId);
      if (!member) return;
      const [state, keys, signatureCount, nsecCount, signingJob] = await Promise.all([
        server.prisma.dnssecState.findUnique({ where: { zoneId: zone.id } }),
        server.prisma.dnssecKey.findMany({
          where: { zoneId: zone.id },
          orderBy: [{ role: "asc" }, { createdAt: "asc" }],
          select: {
            id: true,
            role: true,
            status: true,
            algorithm: true,
            flags: true,
            keyTag: true,
            publicKey: true,
            publicKeyHash: true,
            activatedAt: true,
            revokedAt: true,
            retiredAt: true,
            createdAt: true,
          },
        }),
        server.prisma.dnssecSignature.count({ where: { zoneId: zone.id } }),
        server.prisma.dnssecNsec.count({ where: { zoneId: zone.id } }),
        server.prisma.dnssecSigningJob.findUnique({
          where: { zoneId: zone.id },
          select: {
            status: true,
            attempts: true,
            availableAt: true,
            lastError: true,
            updatedAt: true,
          },
        }),
      ]);
      const currentRecords: AuthoritativeRecord[] = zone.records.map(
        (record) => ({
          name: record.name.trim().toLowerCase().replace(/\.$/, ""),
          type: record.type,
          content: record.content,
          ttl: record.ttl,
          priority: record.priority,
          weight: record.weight,
          port: record.port,
          caaFlags: record.caaFlags,
          caaTag: record.caaTag,
        }),
      );
      const currentSourceHash = computeAuthoritativeSourceHash(
        zone,
        currentRecords,
      );
      const activeKeys = keys.filter((key) =>
        key.status === "ACTIVE" || key.status === "ROLLOVER",
      );
      const expectedSnapshotHash = dnssecSnapshotHash(
        currentSourceHash,
        activeKeys.map((key) => key.keyTag),
      );
      const activeZone = server.authoritativeZoneManager.getZone(zone.domain);
      const signedSnapshotActive =
        activeZone?.dnssecEnabled === true &&
        activeZone.signedSourceHash === expectedSnapshotHash &&
        activeZone.sourceHash === currentSourceHash &&
        activeZone.serial === Number(state?.signedSerial);
      const signatureStatus = signingJob?.status === "RUNNING"
        ? "SIGNING"
        : signingJob?.status === "WAITING_ROLLOVER"
          ? "ROLLOVER_WAIT"
        : signingJob?.status === "RETRY_SCHEDULED"
          ? "SIGNING_RETRY"
          : signingJob?.status === "FAILED"
            ? "SIGNING_FAILED"
            : signingJob?.status === "PENDING"
              ? "SIGNING_REQUIRED"
        : state?.expiresAt &&
          state.expiresAt.getTime() <= Date.now()
        ? "EXPIRED"
        : state?.status === "INVALID" || state?.status === "ERROR"
          ? state.status
          : signedSnapshotActive
            ? "LOCAL_VALIDATED"
            : state?.status === "VALID" &&
                state.signedSourceHash !== expectedSnapshotHash
              ? "SIGNING_REQUIRED"
              : state?.status === "VALID"
                ? "LOCAL_SIGNED"
              : state?.status ?? "DISABLED";
      const ds = keys
        .filter((key) => key.role === "KSK" && key.status === "ACTIVE")
        .map((key) => {
          const publicKey = Buffer.from(key.publicKey, "base64");
          return {
            keyTag: key.keyTag,
            algorithm: key.algorithm,
            digestType: 2,
            digest: dnskeyDsDigest(zone.domain, {
              flags: key.flags,
              algorithm: key.algorithm,
              publicKey,
            }),
          };
        });
      const publicKeys = keys.map((key) => ({
        id: key.id,
        role: key.role,
        status: key.status,
        algorithm: key.algorithm,
        flags: key.flags,
        keyTag: key.keyTag,
        publicKey: key.publicKey,
        publicKeyHash: key.publicKeyHash,
        activatedAt: key.activatedAt,
        revokedAt: key.revokedAt,
        retiredAt: key.retiredAt,
        createdAt: key.createdAt,
      }));
      return reply.send({
        dnssec: {
          zoneId: zone.id,
          domain: zone.domain,
          publicOperational: false,
          status: state?.status ?? "DISABLED",
          signatureStatus,
          signedSnapshotActive,
          activeZoneVersion:
            signedSnapshotActive && activeZone ? activeZone.version : null,
          activeSerial:
            signedSnapshotActive && activeZone
              ? String(activeZone.serial)
              : null,
          signatureCount,
          nsecCount,
          independentValidationStatus: "NOT_TESTED",
          nsecMode: state?.nsecMode ?? "NSEC",
          signedSerial: state?.signedSerial?.toString() ?? "0",
          signedSourceHash: state?.signedSourceHash || null,
          inceptionAt: state?.inceptionAt ?? null,
          expiresAt: state?.expiresAt ?? null,
          lastSignedAt: state?.lastSignedAt ?? null,
          lastValidationAt: state?.lastValidationAt ?? null,
          lastError: state?.lastError ?? null,
          signingJob: signingJob
            ? {
                status: signingJob.status,
                attempts: signingJob.attempts,
                availableAt: signingJob.availableAt,
                lastError: signingJob.lastError,
                updatedAt: signingJob.updatedAt,
              }
            : null,
          keys: publicKeys,
          ds,
          parentDsRequired: true,
        },
      });
    },
  );

  app.post(
    "/dns/zones/:id/dnssec/enable",
    {
      preHandler: requireSession,
      schema: {
        tags: ["DNSSEC"],
        summary: "Enable local DNSSEC signing for a zone",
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
      if (!server.appConfig.dnssecMasterKey) {
        return sendApiError(
          reply,
          request.id,
          503,
          "dnssec_master_key_unconfigured",
          "A local DNSSEC master key is not configured",
        );
      }
      await server.prisma.$transaction(async (transaction) => {
        await transaction.dnssecState.upsert({
          where: { zoneId: zone.id },
          create: {
            zoneId: zone.id,
            status: "ENABLED",
            nsecMode: "NSEC",
          },
          update: {
            status: "ENABLED",
            nsecMode: "NSEC",
            lastError: null,
          },
        });
        await transaction.auditLog.create({
          data: {
            actorId: member.userId,
            organizationId: zone.organizationId,
            action: "dnssec.enabled",
            resourceType: "dns-zone",
            resourceId: zone.id,
            requestId: request.id,
            metadata: { publicOperational: false },
          },
        });
      });
      return reply.send({
        dnssec: {
          status: "ENABLED",
          publicOperational: false,
        },
      });
    },
  );

  app.post(
    "/dns/zones/:id/dnssec/disable",
    {
      preHandler: requireSession,
      schema: {
        tags: ["DNSSEC"],
        summary: "Disable DNSSEC safely",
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
      await server.prisma.$transaction(async (transaction) => {
        await transaction.dnssecState.upsert({
          where: { zoneId: zone.id },
          create: { zoneId: zone.id, status: "DISABLED" },
          update: { status: "DISABLED", lastError: null },
        });
        await transaction.dnssecSignature.deleteMany({ where: { zoneId: zone.id } });
        await transaction.dnssecNsec.deleteMany({ where: { zoneId: zone.id } });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: zone.organizationId,
          action: "dnssec.disabled",
          resourceType: "dns-zone",
          resourceId: zone.id,
          requestId: request.id,
          metadata: { publicOperational: false },
        });
      });
      return reply.send({
        dnssec: { status: "DISABLED", publicOperational: false },
      });
    },
  );

  app.post(
    "/dns/zones/:id/dnssec/keys",
    {
      preHandler: requireSession,
      schema: {
        tags: ["DNSSEC"],
        summary: "Generate KSK and ZSK key pairs",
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
      const masterKey = server.appConfig.dnssecMasterKey;
      if (!masterKey) {
        return sendApiError(
          reply,
          request.id,
          503,
          "dnssec_master_key_unconfigured",
          "A local DNSSEC master key is not configured",
        );
      }
      const existing = await server.prisma.dnssecKey.findMany({
        where: { zoneId: zone.id, role: { in: ["KSK", "ZSK"] }, status: "ACTIVE" },
      });
      if (existing.length === 2) {
        return sendApiError(
          reply,
          request.id,
          409,
          "dnssec_keys_exist",
          "Active KSK and ZSK keys already exist",
        );
      }
      let ksk: ReturnType<typeof generateDnssecKeyPair>;
      let zsk: ReturnType<typeof generateDnssecKeyPair>;
      let distinctKeyTags = false;
      for (let attempt = 0; attempt < 8; attempt += 1) {
        ksk = generateDnssecKeyPair("KSK", masterKey, zone.domain);
        zsk = generateDnssecKeyPair("ZSK", masterKey, zone.domain);
        if (ksk.public.keyTag !== zsk.public.keyTag) {
          distinctKeyTags = true;
          break;
        }
      }
      if (!distinctKeyTags || !ksk! || !zsk!) {
        throw new Error("Could not generate DNSSEC keys with distinct key tags");
      }
      const now = new Date();
      const created = await server.prisma.$transaction(async (transaction) => {
        const kskRow = await transaction.dnssecKey.create({
          data: {
            zoneId: zone.id,
            role: "KSK",
            status: "ACTIVE",
            algorithm: 13,
            flags: ksk.public.flags,
            keyTag: ksk.public.keyTag,
            publicKey: ksk.public.publicKeyBase64,
            publicKeyHash: ksk.public.publicKeyHash,
            privateKeyEncrypted: ksk.privateEncrypted.toString("base64"),
            privateKeyIv: ksk.privateIv.toString("hex"),
            privateKeyTag: ksk.privateTag.toString("hex"),
            activatedAt: now,
          },
        });
        const zskRow = await transaction.dnssecKey.create({
          data: {
            zoneId: zone.id,
            role: "ZSK",
            status: "ACTIVE",
            algorithm: 13,
            flags: zsk.public.flags,
            keyTag: zsk.public.keyTag,
            publicKey: zsk.public.publicKeyBase64,
            publicKeyHash: zsk.public.publicKeyHash,
            privateKeyEncrypted: zsk.privateEncrypted.toString("base64"),
            privateKeyIv: zsk.privateIv.toString("hex"),
            privateKeyTag: zsk.privateTag.toString("hex"),
            activatedAt: now,
          },
        });
        await transaction.dnssecState.upsert({
          where: { zoneId: zone.id },
          create: {
            zoneId: zone.id,
            status: "ENABLED",
            nsecMode: "NSEC",
            kskId: kskRow.id,
            zskId: zskRow.id,
          },
          update: {
            status: "ENABLED",
            kskId: kskRow.id,
            zskId: zskRow.id,
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: zone.organizationId,
          action: "dnssec.keys.generated",
          resourceType: "dns-zone",
          resourceId: zone.id,
          requestId: request.id,
          metadata: { algorithm: 13, publicOnly: true },
        });
        await enqueueDnssecSigning(transaction, {
          zoneId: zone.id,
          actorId: member.userId,
          requestId: request.id,
        });
        return { kskRow, zskRow };
      });
      return reply.code(201).send({
        keys: [
          {
            id: created.kskRow.id,
            role: "KSK",
            keyTag: ksk.public.keyTag,
            algorithm: 13,
            flags: ksk.public.flags,
            publicKey: ksk.public.publicKeyBase64,
            publicKeyHash: ksk.public.publicKeyHash,
            ds: ksk.public.ds,
          },
          {
            id: created.zskRow.id,
            role: "ZSK",
            keyTag: zsk.public.keyTag,
            algorithm: 13,
            flags: zsk.public.flags,
            publicKey: zsk.public.publicKeyBase64,
            publicKeyHash: zsk.public.publicKeyHash,
            ds: zsk.public.ds,
          },
        ],
        privateKeysReturned: false,
      });
    },
  );

  app.post(
    "/dns/zones/:id/dnssec/sign",
    {
      preHandler: async (request, reply) => {
        if (isInternalDnssecSigningRequest(request, request.params.id)) {
          const actorId = request.headers["x-novaedge-dnssec-actor"];
          if (typeof actorId === "string") {
            request.auth = {
              kind: "session",
              userId: actorId,
              familyId: "internal-dnssec-signing",
            };
            return;
          }
        }
        await requireSession(request, reply);
      },
      schema: {
        tags: ["DNSSEC"],
        summary: "Create a local signed snapshot",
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
          status: true,
          defaultTtl: true,
          soa: true,
          records: {
            select: {
              name: true,
              type: true,
              content: true,
              ttl: true,
              priority: true,
              weight: true,
              port: true,
              caaFlags: true,
              caaTag: true,
            },
          },
        },
      });
      if (!zone) {
        return sendApiError(reply, request.id, 404, "not_found", "DNS zone not found");
      }
      const internalSigning = isInternalDnssecSigningRequest(
        request,
        zone.id,
      );
      const member = internalSigning
        ? { userId: request.auth!.userId }
        : await requireOrganizationMember(
            request,
            reply,
            zone.organizationId,
            elevatedOrganizationRoles,
          );
      if (!member) return;
      const masterKey = server.appConfig.dnssecMasterKey;
      if (!masterKey) {
        return sendApiError(
          reply,
          request.id,
          503,
          "dnssec_master_key_unconfigured",
          "A local DNSSEC master key is not configured",
        );
      }
      const state = await server.prisma.dnssecState.findUnique({
        where: { zoneId: zone.id },
        include: { zsk: true, ksk: true },
      });
      if (!state || !state.zsk || !state.ksk) {
        return sendApiError(
          reply,
          request.id,
          409,
          "dnssec_keys_missing",
          "Generate active DNSSEC keys before signing",
        );
      }
      const zskRows = await server.prisma.dnssecKey.findMany({
        where: {
          zoneId: zone.id,
          role: "ZSK",
          status: { in: ["ACTIVE", "ROLLOVER"] },
        },
        orderBy: [{ status: "asc" }, { createdAt: "asc" }],
      });
      if (!zskRows.some((key) => key.id === state.zskId)) {
        return sendApiError(
          reply,
          request.id,
          409,
          "dnssec_active_zsk_missing",
          "The configured active ZSK is not available",
        );
      }
      if (!zone.soa) {
        return sendApiError(
          reply,
          request.id,
          409,
          "soa_record_missing",
          "A zone requires an SOA record before it can be signed",
        );
      }
      const authoritativeRecords: AuthoritativeRecord[] = zone.records.map(
        (record) => ({
          name: record.name.trim().toLowerCase().replace(/\.$/, ""),
          type: record.type,
          content: record.content,
          ttl: record.ttl,
          priority: record.priority,
          weight: record.weight,
          port: record.port,
          caaFlags: record.caaFlags,
          caaTag: record.caaTag,
        }),
      );
      const sourceHash = computeAuthoritativeSourceHash(
        zone,
        authoritativeRecords,
      );
      const signedSnapshotHash = dnssecSnapshotHash(
        sourceHash,
        [state.ksk.keyTag, ...zskRows.map((key) => key.keyTag)],
      );
      const signedSerial = server.authoritativeZoneManager.serialForSource(
        zone.domain,
        Number(state.signedSerial) || Number(zone.soa.serial),
        signedSnapshotHash,
      );
      const zskSigners = zskRows.map((key) => {
        const privateDer = decryptPrivateKey(
          Buffer.from(key.privateKeyEncrypted, "base64"),
          Buffer.from(key.privateKeyIv, "hex"),
          Buffer.from(key.privateKeyTag, "hex"),
          masterKey,
        );
        const publicKey = Buffer.from(key.publicKey, "base64");
        return {
          privatePem: privateDer.toString("utf8"),
          publicKey: {
            keyTag: key.keyTag,
            algorithm: key.algorithm,
            flags: key.flags,
            protocol: 3 as const,
            publicKey,
            publicKeyBase64: key.publicKey,
            publicKeyHash: key.publicKeyHash,
            ds: {
              keyTag: key.keyTag,
              algorithm: key.algorithm,
              digestType: 2,
              digest: dnskeyDsDigest(zone.domain, {
                flags: key.flags,
                algorithm: key.algorithm,
                publicKey,
              }),
            },
          } satisfies DnssecPublicKey,
        };
      });
      const kskDer = decryptPrivateKey(
        Buffer.from(state.ksk.privateKeyEncrypted, "base64"),
        Buffer.from(state.ksk.privateKeyIv, "hex"),
        Buffer.from(state.ksk.privateKeyTag, "hex"),
        masterKey,
      );
      const kskPem = kskDer.toString("utf8");
      const kskPublic: DnssecPublicKey = {
        keyTag: state.ksk.keyTag,
        algorithm: 13,
        flags: state.ksk.flags,
        protocol: 3,
        publicKey: Buffer.from(state.ksk.publicKey, "base64"),
        publicKeyBase64: state.ksk.publicKey,
        publicKeyHash: state.ksk.publicKeyHash,
        ds: {
          keyTag: state.ksk.keyTag,
          algorithm: 13,
          digestType: 2,
          digest: dnskeyDsDigest(zone.domain, {
            flags: state.ksk.flags,
            algorithm: 13,
            publicKey: Buffer.from(state.ksk.publicKey, "base64"),
          }),
        },
      };
      const inception = new Date(Date.now() - 60_000);
      const expiration = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
      const previousSignedState = {
        status: state.status,
        signedSerial: state.signedSerial,
        signedSourceHash: state.signedSourceHash,
        inceptionAt: state.inceptionAt,
        expiresAt: state.expiresAt,
        lastSignedAt: state.lastSignedAt,
        lastValidationAt: state.lastValidationAt,
        lastError: state.lastError,
      };
      const signatures: DnssecRrsig[] = [];
      const rrsets = new Map<string, DnssecRecordData[]>();
      for (const record of authoritativeRecords) {
        const ownerName = record.name === "@"
          ? zone.domain
          : `${record.name}.${zone.domain}`;
        const key = `${ownerName}|${record.type}`;
        const records = rrsets.get(key) ?? [];
        records.push({
          type: record.type,
          content: record.content,
          priority: record.priority,
          weight: record.weight,
          port: record.port,
          caaFlags: record.caaFlags,
          caaTag: record.caaTag,
          ttl: record.ttl,
        });
        rrsets.set(key, records);
      }
      if (zone.soa) {
        rrsets.set(`${zone.domain}|SOA`, [{
          type: "SOA",
          content: "",
          priority: 0,
          weight: 0,
          port: 0,
          caaFlags: 0,
          caaTag: "",
          ttl: zone.soa.ttl,
          mname: zone.soa.mname,
          rname: zone.soa.rname,
          serial: signedSerial,
          refresh: Number(zone.soa.refresh),
          retry: Number(zone.soa.retry),
          expire: Number(zone.soa.expire),
          minimum: Number(zone.soa.minimum),
        }]);
      }
      for (const [key, records] of rrsets) {
        const [ownerName, typeCovered] = key.split("|");
        if (!ownerName || !typeCovered) continue;
        const ttl = records[0]?.ttl ?? zone.defaultTtl;
        if (records.some((record) => (record.ttl ?? ttl) !== ttl)) {
          throw new Error(`DNSSEC RRset TTL mismatch for ${ownerName} ${typeCovered}`);
        }
        for (const signer of zskSigners) {
          signatures.push(signRrset(
            ownerName,
            typeCovered,
            ttl,
            records,
            signer.privatePem,
            signer.publicKey,
            zone.domain,
            inception,
            expiration,
          ));
        }
      }
      const dnskeyRrset: DnssecRecordData[] = [{
        type: "DNSKEY",
        content: state.ksk.publicKey,
        priority: 0,
        weight: 0,
        port: 0,
        caaFlags: 257,
        caaTag: "",
      }];
      for (const key of zskRows) {
        dnskeyRrset.push({
          type: "DNSKEY",
          content: key.publicKey,
          priority: 0,
          weight: 0,
          port: 0,
          caaFlags: key.flags,
          caaTag: "",
        });
      }
      signatures.push(signRrset(
        zone.domain,
        "DNSKEY",
        zone.defaultTtl,
        dnskeyRrset,
        kskPem,
        kskPublic,
        zone.domain,
        inception,
        expiration,
      ));
      const ownerTypes = new Map<string, Set<string>>();
      const addOwnerType = (name: string, type: string): void => {
        const types = ownerTypes.get(name) ?? new Set<string>();
        types.add(type);
        ownerTypes.set(name, types);
      };
      ownerTypes.set(zone.domain, ownerTypes.get(zone.domain) ?? new Set());
      for (const [key] of rrsets) {
        const separator = key.lastIndexOf("|");
        const owner = key.slice(0, separator);
        const type = key.slice(separator + 1);
        addOwnerType(owner, type);
      }
      addOwnerType(zone.domain, "DNSKEY");
      for (const owner of [...ownerTypes.keys()]) {
        let parent = owner;
        while (parent !== zone.domain && parent.endsWith(`.${zone.domain}`)) {
          parent = parent.slice(parent.indexOf(".") + 1);
          if (parent.endsWith(`.${zone.domain}`)) {
            ownerTypes.set(parent, ownerTypes.get(parent) ?? new Set());
          }
        }
      }
      const nsecOwners = [...ownerTypes.keys()].sort(compareCanonicalDnsNames);
      const nsecs = nsecOwners.map((ownerName, index) =>
        buildNsec(
          ownerName,
          nsecOwners[(index + 1) % nsecOwners.length]!,
          [...(ownerTypes.get(ownerName) ?? new Set()), "NSEC", "RRSIG"],
        ),
      );
      for (const nsec of nsecs) {
        for (const signer of zskSigners) {
          signatures.push(signRrset(
            nsec.ownerName,
            "NSEC",
            zone.defaultTtl,
            [{
              type: "NSEC",
              content: "",
              priority: 0,
              weight: 0,
              port: 0,
              caaFlags: 0,
              caaTag: "",
              nextDomain: nsec.nextDomain,
              rrtypes: nsec.rrtypes,
            }],
            signer.privatePem,
            signer.publicKey,
            zone.domain,
            inception,
            expiration,
          ));
        }
      }
      const signedRrsets = new Map(rrsets);
      signedRrsets.set(`${zone.domain}|DNSKEY`, dnskeyRrset);
      for (const nsec of nsecs) {
        signedRrsets.set(`${nsec.ownerName}|NSEC`, [{
          type: "NSEC",
          content: "",
          priority: 0,
          weight: 0,
          port: 0,
          caaFlags: 0,
          caaTag: "",
          nextDomain: nsec.nextDomain,
          rrtypes: nsec.rrtypes,
        }]);
      }
      for (const signature of signatures) {
        const rrset = signedRrsets.get(
          `${signature.ownerName}|${signature.typeCovered}`,
        );
        const signingKey = [kskPublic, ...zskSigners.map((signer) => signer.publicKey)].find(
          (key) => key.keyTag === signature.keyTag,
        );
        if (
          !rrset ||
          !signingKey ||
          !verifyRrsig(signature, rrset, signingKey)
        ) {
          request.log.error(
            {
              zoneId: zone.id,
              ownerName: signature.ownerName,
              typeCovered: signature.typeCovered,
              keyTag: signature.keyTag,
              rrsetFound: rrset !== undefined,
              signingKeyFound: signingKey !== undefined,
            },
            "Generated DNSSEC signature failed validation",
          );
          return sendApiError(
            reply,
            request.id,
            500,
            "dnssec_signing_validation_failed",
            "The generated signed snapshot did not pass cryptographic verification",
          );
        }
      }

      await server.prisma.$transaction(async (transaction) => {
        await transaction.dnssecSignature.deleteMany({
          where: { zoneId: zone.id, sourceHash: signedSnapshotHash },
        });
        await transaction.dnssecNsec.deleteMany({
          where: { zoneId: zone.id, sourceHash: signedSnapshotHash },
        });
        for (const signature of signatures) {
          await transaction.dnssecSignature.create({
            data: {
              zoneId: zone.id,
              ownerName: signature.ownerName,
              typeCovered: signature.typeCovered,
              keyTag: signature.keyTag,
              algorithm: signature.algorithm,
              labels: signature.labels,
              originalTtl: signature.originalTtl,
              inceptionEpoch: signature.inceptionEpoch,
              expirationEpoch: signature.expirationEpoch,
              signature: signature.signature.toString("base64"),
              signersName: signature.signersName,
              sourceHash: signedSnapshotHash,
            },
          });
        }
        for (const nsec of nsecs) {
          await transaction.dnssecNsec.create({
            data: {
              zoneId: zone.id,
              ownerName: nsec.ownerName,
              nextDomain: nsec.nextDomain,
              rrtypes: [...nsec.rrtypes],
              sourceHash: signedSnapshotHash,
            },
          });
        }
        await transaction.dnssecState.update({
          where: { zoneId: zone.id },
          data: {
            status: "VALID",
            signedSerial: BigInt(signedSerial),
            signedSourceHash: signedSnapshotHash,
            inceptionAt: inception,
            expiresAt: expiration,
            lastSignedAt: new Date(),
            lastValidationAt: new Date(),
            lastError: null,
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: zone.organizationId,
          action: "dnssec.signed",
          resourceType: "dns-zone",
          resourceId: zone.id,
          requestId: request.id,
          metadata: {
            publicOperational: false,
            signatures: signatures.length,
            nsecCount: nsecs.length,
          },
        });
      });
      const reloadResult = await server.authoritativeZoneManager.reloadAll();
      const activeSnapshot = server.authoritativeZoneManager.getZone(zone.domain);
      const active =
        activeSnapshot?.dnssecEnabled === true &&
        activeSnapshot.signedSourceHash === signedSnapshotHash &&
        activeSnapshot.serial === signedSerial;
      const zoneIsLoadable = ["ACTIVE", "PAUSED", "ERROR"].includes(zone.status);
      if (zoneIsLoadable && !active) {
        const activationError = reloadResult.failedZones.find(
          (failure) => failure.domain === zone.domain,
        )?.reason ?? "Signed snapshot could not be activated";
        await server.prisma.dnssecState.update({
          where: { zoneId: zone.id },
          data: {
            ...previousSignedState,
            lastError: activationError.slice(0, 500),
          },
        });
        return sendApiError(
          reply,
          request.id,
          500,
          "dnssec_snapshot_activation_failed",
          activationError,
        );
      }
      if (active) {
        await server.prisma.$transaction([
          server.prisma.dnssecSignature.deleteMany({
            where: {
              zoneId: zone.id,
              sourceHash: { not: signedSnapshotHash },
            },
          }),
          server.prisma.dnssecNsec.deleteMany({
            where: {
              zoneId: zone.id,
              sourceHash: { not: signedSnapshotHash },
            },
          }),
        ]);
      }
      return reply.send({
        signing: {
          status: "VALID",
          activation: active ? "LOCAL_VALIDATED" : "NOT_LOADED",
          active,
          signatures: signatures.length,
          nsecRecords: nsecs.length,
          expiresAt: expiration,
          publicOperational: false,
        },
      });
    },
  );

  app.post(
    "/dns/zones/:id/dnssec/rollover",
    {
      preHandler: requireSession,
      schema: {
        tags: ["DNSSEC"],
        summary: "Initiate a safe local ZSK rollover",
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
      const masterKey = server.appConfig.dnssecMasterKey;
      if (!masterKey) {
        return sendApiError(
          reply,
          request.id,
          503,
          "dnssec_master_key_unconfigured",
          "A local DNSSEC master key is not configured",
        );
      }
      const state = await server.prisma.dnssecState.findUnique({
        where: { zoneId: zone.id },
      });
      if (!state) {
        return sendApiError(
          reply,
          request.id,
          409,
          "dnssec_not_enabled",
          "DNSSEC is not enabled for this zone",
        );
      }
      const activeZsks = await server.prisma.dnssecKey.findMany({
        where: { zoneId: zone.id, role: "ZSK", status: { in: ["ACTIVE", "ROLLOVER"] } },
        select: { keyTag: true },
      });
      let zsk: ReturnType<typeof generateDnssecKeyPair>;
      let distinctKeyTag = false;
      for (let attempt = 0; attempt < 8; attempt += 1) {
        zsk = generateDnssecKeyPair("ZSK", masterKey, zone.domain);
        if (!activeZsks.some((key) => key.keyTag === zsk.public.keyTag)) {
          distinctKeyTag = true;
          break;
        }
      }
      if (!distinctKeyTag || !zsk!) {
        throw new Error("Could not generate a DNSSEC ZSK with a distinct key tag");
      }
      const now = new Date();
      const result = await server.prisma.$transaction(async (transaction) => {
        await transaction.dnssecKey.updateMany({
          where: { zoneId: zone.id, role: "ZSK", status: "ACTIVE" },
          data: { status: "ROLLOVER", updatedAt: now },
        });
        const replacement = await transaction.dnssecKey.create({
          data: {
            zoneId: zone.id,
            role: "ZSK",
            status: "ACTIVE",
            algorithm: 13,
            flags: zsk.public.flags,
            keyTag: zsk.public.keyTag,
            publicKey: zsk.public.publicKeyBase64,
            publicKeyHash: zsk.public.publicKeyHash,
            privateKeyEncrypted: zsk.privateEncrypted.toString("base64"),
            privateKeyIv: zsk.privateIv.toString("hex"),
            privateKeyTag: zsk.privateTag.toString("hex"),
            activatedAt: now,
          },
        });
        await transaction.dnssecState.update({
          where: { zoneId: zone.id },
          data: {
            zskId: replacement.id,
            status: "ENABLED",
            lastError: null,
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: zone.organizationId,
          action: "dnssec.zsk.rollover",
          resourceType: "dns-zone",
          resourceId: zone.id,
          requestId: request.id,
          metadata: { publicOnly: true, publicOperational: false },
        });
        await enqueueDnssecSigning(transaction, {
          zoneId: zone.id,
          actorId: member.userId,
          requestId: request.id,
        });
        return replacement;
      });
      return reply.send({
        rollover: {
          status: "ROLLOVER",
          replacementKeyTag: zsk.public.keyTag,
          replacementPublicKeyHash: zsk.public.publicKeyHash,
          replacementKeyId: result.id,
          signingScheduled: true,
          privateKeysReturned: false,
          publicOperational: false,
        },
      });
    },
  );

  app.get(
    "/dns/zones/:id/dnssec/validate",
    {
      preHandler: requireSession,
      schema: {
        tags: ["DNSSEC"],
        summary: "Validate local DNSSEC state",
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
      const member = await requireOrganizationMember(request, reply, zone.organizationId);
      if (!member) return;
      const state = await server.prisma.dnssecState.findUnique({
        where: { zoneId: zone.id },
      });
      let validationStatus = state?.status ?? "DISABLED";
      let validSignatureCount = 0;
      let invalidSignatureCount = 0;
      let expiredSignatureCount = 0;
      if (state && state.status !== "DISABLED") {
        const [keys, signatures, records, soa, nsecs] = await Promise.all([
          server.prisma.dnssecKey.findMany({
            where: { zoneId: zone.id, status: { in: ["ACTIVE", "ROLLOVER"] } },
            select: {
              role: true,
              keyTag: true,
              algorithm: true,
              flags: true,
              publicKey: true,
              publicKeyHash: true,
            },
          }),
          server.prisma.dnssecSignature.findMany({
            where: { zoneId: zone.id, sourceHash: state.signedSourceHash },
          }),
          server.prisma.dnsRecord.findMany({
            where: { zoneId: zone.id },
            select: {
              name: true,
              type: true,
              content: true,
              ttl: true,
              priority: true,
              weight: true,
              port: true,
              caaFlags: true,
              caaTag: true,
            },
          }),
          server.prisma.dnsZoneSoa.findUnique({
            where: { zoneId: zone.id },
          }),
          server.prisma.dnssecNsec.findMany({
            where: { zoneId: zone.id, sourceHash: state.signedSourceHash },
          }),
        ]);
        for (const signature of signatures) {
          if (signature.expirationEpoch * 1000 < Date.now()) {
            expiredSignatureCount += 1;
            invalidSignatureCount += 1;
            continue;
          }
          const key = keys.find((candidate) =>
            candidate.keyTag === signature.keyTag,
          );
          if (!key) {
            invalidSignatureCount += 1;
            continue;
          }
          const publicKey: DnssecPublicKey = {
            keyTag: key.keyTag,
            algorithm: key.algorithm,
            flags: key.flags,
            protocol: 3,
            publicKey: Buffer.from(key.publicKey, "base64"),
            publicKeyBase64: key.publicKey,
            publicKeyHash: key.publicKeyHash,
            ds: {
              keyTag: key.keyTag,
              algorithm: key.algorithm,
              digestType: 2,
              digest: "",
            },
          };
          let rrset: DnssecRecordData[] = [];
          if (signature.typeCovered === "DNSKEY") {
            rrset = keys.map((candidate) => ({
              type: "DNSKEY",
              content: candidate.publicKey,
              priority: 0,
              weight: 0,
              port: 0,
              caaFlags: candidate.flags,
              caaTag: "",
            }));
          } else if (signature.typeCovered === "SOA" && soa) {
            rrset = [{
              type: "SOA",
              content: "",
              priority: 0,
              weight: 0,
              port: 0,
              caaFlags: 0,
              caaTag: "",
              mname: soa.mname,
              rname: soa.rname,
              serial: Number(state.signedSerial),
              refresh: Number(soa.refresh),
              retry: Number(soa.retry),
              expire: Number(soa.expire),
              minimum: Number(soa.minimum),
            }];
          } else if (signature.typeCovered === "NSEC") {
            const nsec = nsecs.find((candidate) =>
              candidate.ownerName === signature.ownerName,
            );
            if (nsec) {
              rrset = [{
                type: "NSEC",
                content: "",
                priority: 0,
                weight: 0,
                port: 0,
                caaFlags: 0,
                caaTag: "",
                nextDomain: nsec.nextDomain,
                rrtypes: nsec.rrtypes,
              }];
            }
          } else {
            rrset = records
              .filter((record) => {
                const owner = record.name === "@"
                  ? zone.domain
                  : `${record.name}.${zone.domain}`;
                return (
                  owner === signature.ownerName &&
                  record.type === signature.typeCovered
                );
              })
              .map((record) => ({
                type: record.type,
                content: record.content,
                priority: record.priority,
                weight: record.weight,
                port: record.port,
                caaFlags: record.caaFlags,
                caaTag: record.caaTag,
              }));
          }
          if (rrset.length === 0) {
            invalidSignatureCount += 1;
            continue;
          }
          const rrsig = {
            ownerName: signature.ownerName,
            typeCovered: signature.typeCovered,
            keyTag: signature.keyTag,
            algorithm: signature.algorithm,
            labels: signature.labels,
            originalTtl: signature.originalTtl,
            inceptionEpoch: signature.inceptionEpoch,
            expirationEpoch: signature.expirationEpoch,
            signersName: signature.signersName,
            signature: Buffer.from(signature.signature, "base64"),
          };
          const valid = verifyRrsig(rrsig, rrset, publicKey);
          if (valid) validSignatureCount += 1;
          else invalidSignatureCount += 1;
        }
        if (invalidSignatureCount > 0) validationStatus = "INVALID";
        else if (signatures.length > 0) validationStatus = "VALID";
        await server.prisma.dnssecState.update({
          where: { zoneId: zone.id },
          data: {
            status: validationStatus,
            lastValidationAt: new Date(),
            lastError:
              invalidSignatureCount > 0
                ? "One or more signatures failed validation"
                : null,
          },
        });
      }
      return reply.send({
        validation: {
          status: validationStatus,
          signed: validationStatus === "VALID",
          validSignatureCount,
          invalidSignatureCount,
          expiredSignatureCount,
          publicOperational: false,
          checkedAt: new Date(),
        },
      });
    },
  );
}
