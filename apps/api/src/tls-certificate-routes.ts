import { randomUUID } from "node:crypto";
import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import * as acme from "acme-client";
import { requireSession } from "./auth.js";
import {
  elevatedOrganizationRoles,
  projectWriteRoles,
  requireOrganizationMember,
} from "./authorization.js";
import { createRateLimit, recordAudit, sendApiError } from "./common.js";
import {
  enqueuePersistentJob,
  QueueCapacityError,
  QueueIdempotencyConflictError,
} from "./job-queue.js";
import {
  decryptTlsSecretWithProvider,
  encryptTlsSecretWithProvider,
} from "./tls-crypto.js";
import {
  assertSupportedAcmeDirectoryUrl,
  configuredAcmeDirectoryUrl,
  installAcmeTransportGuard,
} from "./acme-client.js";

const orgQuerySchema = z.object({
  organizationId: z.uuid(),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  cursor: z.uuid().optional(),
}).strict();
const operationsQuerySchema = z.object({
  organizationId: z.uuid(),
}).strict();

const certificateParamsSchema = z.object({ id: z.uuid() });
const idempotencyKeySchema = z.string().trim().min(8).max(128)
  .regex(/^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/);
const renewalConfigurationSchema = z.object({
  renewalDaysBefore: z.number().int().min(7).max(60),
  expectedUpdatedAt: z.iso.datetime().optional(),
}).strict();
const accountBodySchema = z.object({
  organizationId: z.uuid(),
  email: z.string().trim().email().max(320),
}).strict();

const certificateCreateSchema = z.object({
  organizationId: z.uuid(),
  projectId: z.uuid().nullable().optional(),
  proxyApplicationId: z.uuid().nullable().optional(),
  hostnames: z.array(z.string().trim().min(1).max(253).transform((value) => value.toLowerCase())).min(1).max(100)
    .refine((values) => new Set(values).size === values.length),
  challengeType: z.enum(["HTTP_01", "DNS_01"]).default("HTTP_01"),
  renewalDaysBefore: z.number().int().min(7).max(60).default(30),
}).strict();

function normalizeHostname(value: string): string {
  const hostname = value.toLowerCase().replace(/\.$/, "");
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(hostname)) {
    throw new Error("Hostname is invalid");
  }
  return hostname;
}

export async function registerTlsCertificateRoutes(
  server: FastifyInstance,
): Promise<void> {
  installAcmeTransportGuard(configuredAcmeDirectoryUrl(server.appConfig));
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.get(
    "/api/v1/tls/operations",
    {
      preHandler: [requireSession, createRateLimit(30, 60_000)],
      schema: {
        tags: ["TLS"],
        summary: "Read safe TLS operational diagnostics",
        querystring: operationsQuerySchema,
      },
    },
    async (request, reply) => {
      const { organizationId } = request.query;
      const member = await requireOrganizationMember(
        request,
        reply,
        organizationId,
      );
      if (!member) return;

      const [rotation, worker, accountStates, certificateStates, failures] =
        await Promise.all([
          server.prisma.tlsKeyRotation.findFirst({
            orderBy: { startedAt: "desc" },
            select: {
              status: true,
              targetKeyVersion: true,
              processedAccounts: true,
              processedCertificates: true,
              processedChallenges: true,
              lastEntity: true,
              lastSourceKeyVersion: true,
              lastErrorCode: true,
              startedAt: true,
              completedAt: true,
            },
          }),
          server.prisma.tlsCertificateWorkerStatus.findUnique({
            where: { id: "tls-certificate-worker" },
            select: {
              lastStartedAt: true,
              lastCompletedAt: true,
              lastErrorCode: true,
              updatedAt: true,
            },
          }),
          server.prisma.acmeAccount.groupBy({
            by: ["status"],
            where: { organizationId },
            _count: { _all: true },
          }),
          server.prisma.tlsCertificate.groupBy({
            by: ["status", "activationStatus"],
            where: { organizationId, deletedAt: null },
            _count: { _all: true },
          }),
          server.prisma.tlsCertificate.findMany({
            where: {
              organizationId,
              deletedAt: null,
              OR: [
                { activationStatus: "FAILED" },
                { failureCode: { not: null } },
              ],
            },
            select: {
              id: true,
              primaryHostname: true,
              status: true,
              activationStatus: true,
              failureCode: true,
              failureMessageRedacted: true,
              updatedAt: true,
            },
            orderBy: { updatedAt: "desc" },
            take: 20,
          }),
        ]);
      const directoryUrl = configuredAcmeDirectoryUrl(server.appConfig);
      const encryption = server.appConfig.tlsEncryptionKeyProvider;
      const workerFresh = worker?.lastCompletedAt !== null &&
        worker?.lastCompletedAt !== undefined &&
        Date.now() - worker.lastCompletedAt.getTime() <= 2 * 60 * 1_000;

      return reply.send({
        encryption: {
          configured: encryption !== null,
          provider: encryption ? "environment_keyring" : "not_configured",
          activeKeyVersion: encryption?.activeKeyVersion ?? null,
          availableKeyVersions: encryption?.keyVersions ?? [],
          kmsOrHsmConfigured: false,
        },
        keyRotation: rotation
          ? {
            ...rotation,
            status: !encryption
              ? "ENCRYPTION_UNCONFIGURED"
              : rotation.targetKeyVersion === encryption.activeKeyVersion
                ? rotation.status
                : "TARGET_VERSION_MISMATCH",
          }
          : null,
        acme: {
          directoryUrl,
          trustPolicy: "SYSTEM_CA_TLS12_HOSTNAME_AND_PUBLIC_DNS_VALIDATION",
          connectionStatus: "NOT_VERIFIED",
          accounts: accountStates.map((entry) => ({
            status: entry.status,
            count: entry._count._all,
          })),
        },
        renewalWorker: {
          status: !server.appConfig.workerEnabled
            ? "DISABLED"
            : !encryption
            ? "ENCRYPTION_UNCONFIGURED"
            : !worker
              ? "NOT_OBSERVED"
              : worker.lastErrorCode
                ? "DEGRADED"
                : workerFresh
                  ? "HEALTHY"
                  : "STALE",
          lastStartedAt: worker?.lastStartedAt ?? null,
          lastCompletedAt: worker?.lastCompletedAt ?? null,
          lastErrorCode: worker?.lastErrorCode ?? null,
          updatedAt: worker?.updatedAt ?? null,
        },
        certificateStates: certificateStates.map((entry) => ({
          status: entry.status,
          activationStatus: entry.activationStatus,
          count: entry._count._all,
        })),
        activationFailures: failures.map((entry) => ({
          certificateId: entry.id,
          hostname: entry.primaryHostname,
          status: entry.status,
          activationStatus: entry.activationStatus,
          errorCode: entry.failureCode,
          message: entry.failureMessageRedacted,
          updatedAt: entry.updatedAt,
        })),
      });
    },
  );

  app.get(
    "/.well-known/acme-challenge/:token",
    { preHandler: [createRateLimit(30, 60_000)] },
    async (request, reply) => {
      const token = (request.params as { token: string }).token;
      if (!/^[A-Za-z0-9_-]{20,256}$/.test(token)) {
        return reply.code(404).send();
      }
      const challenge = await server.prisma.tlsCertificateChallenge.findFirst({
        where: {
          status: "PENDING",
          expiresAt: { gt: new Date() },
          httpPath: `/.well-known/acme-challenge/${token}`,
          httpContentCiphertext: { not: null },
          httpContentIv: { not: null },
          httpContentTag: { not: null },
        },
        select: {
          httpContentCiphertext: true,
          httpContentIv: true,
          httpContentTag: true,
          keyVersion: true,
        },
      });
      if (!challenge ||
        !challenge.httpContentCiphertext ||
        !challenge.httpContentIv ||
        !challenge.httpContentTag ||
        !server.appConfig.tlsEncryptionKeyProvider) {
        return reply.code(404).send();
      }
      try {
        const content = decryptHttpChallenge(
          Buffer.from(challenge.httpContentCiphertext),
          Buffer.from(challenge.httpContentIv),
          Buffer.from(challenge.httpContentTag),
          challenge.keyVersion,
          server.appConfig.tlsEncryptionKeyProvider,
        );
        reply.header("content-type", "text/plain; charset=utf-8");
        reply.header("cache-control", "no-store");
        return reply.send(content);
      } catch (error) {
        server.log.warn({
          errorType: error instanceof Error ? error.name : "UnknownError",
        }, "TLS HTTP-01 challenge could not be decrypted");
        return reply.code(404).send();
      }
    },
  );

  app.post(
    "/api/v1/tls/acme/accounts",
    {
      preHandler: [requireSession, createRateLimit(10, 60_000)],
      schema: { tags: ["TLS"], summary: "Register an organization ACME account" },
    },
    async (request, reply) => {
      const parsedBody = accountBodySchema.safeParse(request.body);
      if (!parsedBody.success) {
        return sendApiError(reply, request.id, 400, "invalid_request",
          "Request validation failed");
      }
      const body = parsedBody.data;
      const member = await requireOrganizationMember(
        request,
        reply,
        body.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      let directoryUrl: string;
      try {
        directoryUrl = configuredAcmeDirectoryUrl(server.appConfig);
      } catch {
        return sendApiError(reply, request.id, 503, "acme_directory_unavailable",
          "A supported ACME provider directory is not configured");
      }
      const keyProvider = server.appConfig.tlsEncryptionKeyProvider;
      if (!keyProvider) {
        return sendApiError(reply, request.id, 503, "certificate_key_unconfigured",
          "Certificate private-key encryption is not configured");
      }
      const accountKey = await acme.crypto.createPrivateKey();
      const encrypted = (() => {
        try {
          return encryptTlsSecretWithProvider(accountKey, keyProvider);
        } finally {
          accountKey.fill(0);
        }
      })();
      const existing = await server.prisma.acmeAccount.findUnique({
        where: {
          organizationId_directoryUrl_email: {
            organizationId: body.organizationId,
            directoryUrl,
            email: body.email,
          },
        },
      });
      if (existing) {
        return sendApiError(reply, request.id, 409, "acme_account_exists",
          "An ACME account already exists for this directory and email");
      }
      const account = await server.prisma.acmeAccount.create({
        data: {
          organizationId: body.organizationId,
          createdById: member.userId,
          directoryUrl,
          email: body.email,
          tosAccepted: true,
          accountKeyEncrypted: new Uint8Array(encrypted.ciphertext),
          accountKeyIv: new Uint8Array(encrypted.iv),
          accountKeyTag: new Uint8Array(encrypted.tag),
          keyVersion: encrypted.keyVersion,
          status: "PENDING",
        },
      });
      await recordAudit(server.prisma, {
        actorId: member.userId,
        organizationId: body.organizationId,
        action: "tls.acme_account_created",
        resourceType: "acme_account",
        resourceId: account.id,
        requestId: request.id,
        metadata: { directoryUrl, email: body.email },
      });
      return reply.code(201).send({
        account: {
          id: account.id,
          directoryUrl: account.directoryUrl,
          email: account.email,
          status: account.status,
          accountUrl: account.accountUrl,
          createdAt: account.createdAt,
        },
      });
    },
  );

  app.post(
    "/api/v1/tls/certificates",
    {
      preHandler: [requireSession, createRateLimit(10, 60_000)],
      schema: { tags: ["TLS"], summary: "Create a certificate issuance request" },
    },
    async (request, reply) => {
      const parsedBody = certificateCreateSchema.safeParse(request.body);
      if (!parsedBody.success) {
        return sendApiError(reply, request.id, 400, "invalid_request",
          "Request validation failed");
      }
      const body = parsedBody.data;
      const member = await requireOrganizationMember(
        request,
        reply,
        body.organizationId,
        projectWriteRoles,
      );
      if (!member) return;
      let hostnames: string[];
      try {
        hostnames = body.hostnames.map(normalizeHostname);
      } catch (error) {
        return sendApiError(reply, request.id, 400, "invalid_hostname",
          error instanceof Error ? error.message : "Hostname is invalid");
      }
      const project = body.projectId
        ? await server.prisma.project.findFirst({
          where: { id: body.projectId, organizationId: body.organizationId, archivedAt: null },
        })
        : null;
      if (body.projectId && !project) {
        return sendApiError(reply, request.id, 404, "not_found", "Project not found");
      }
      if (body.proxyApplicationId) {
        const application = await server.prisma.proxyApplication.findFirst({
          where: { id: body.proxyApplicationId, organizationId: body.organizationId, archivedAt: null },
          select: { id: true },
        });
        if (!application) {
          return sendApiError(reply, request.id, 404, "not_found", "Proxy application not found");
        }
      }
      for (const hostname of hostnames) {
        const hostnameRow = await server.prisma.proxyHostname.findFirst({
          where: {
            organizationId: body.organizationId,
            hostname,
            removedAt: null,
            enabled: true,
            verificationStatus: "VERIFIED",
            ...(body.proxyApplicationId
              ? { proxyApplicationId: body.proxyApplicationId }
              : {}),
          },
          select: { id: true },
        });
        if (!hostnameRow) {
          return sendApiError(reply, request.id, 400, "hostname_not_owned",
            "Hostname must be enabled and verified in the organization");
        }
      }
      const certificate = await server.prisma.$transaction(async (transaction) => {
        const created = await transaction.tlsCertificate.create({
          data: {
            organizationId: body.organizationId,
            projectId: body.projectId ?? null,
            proxyApplicationId: body.proxyApplicationId ?? null,
            createdById: member.userId,
            primaryHostname: hostnames[0]!,
            status: "PENDING",
            challengeType: body.challengeType,
            renewalDaysBefore: body.renewalDaysBefore,
            hostnames: {
              create: hostnames.map((hostname) => ({
                hostname,
                verificationStatus: "VERIFIED",
              })),
            },
            renewalJobs: {
              create: {
                createdById: member.userId,
                status: "PENDING",
              },
            },
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: body.organizationId,
          action: "tls.certificate_requested",
          resourceType: "tls_certificate",
          resourceId: created.id,
          requestId: request.id,
          metadata: { hostnames, challengeType: body.challengeType },
        });
        return created;
      });
      return reply.code(202).send({
        certificate: {
          id: certificate.id,
          primaryHostname: certificate.primaryHostname,
          status: certificate.status,
          challengeType: certificate.challengeType,
          activationStatus: certificate.activationStatus,
          keyVersion: certificate.keyVersion,
          renewalDaysBefore: certificate.renewalDaysBefore,
          hostnames,
        },
      });
    },
  );

  app.get(
    "/api/v1/tls/certificates",
    {
      preHandler: [requireSession, createRateLimit(30, 60_000)],
      schema: { tags: ["TLS"], summary: "List organization certificates", querystring: orgQuerySchema },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.query.organizationId,
      );
      if (!member) return;
      const certificates = await server.prisma.tlsCertificate.findMany({
        where: {
          organizationId: request.query.organizationId,
          deletedAt: null,
          ...(request.query.cursor ? { id: { lt: request.query.cursor } } : {}),
        },
        orderBy: { id: "desc" },
        take: request.query.limit + 1,
        select: {
          id: true,
          primaryHostname: true,
          status: true,
          challengeType: true,
          keyVersion: true,
          notBefore: true,
          notAfter: true,
          fingerprintSha256: true,
          renewAt: true,
          activationStatus: true,
          failureCode: true,
          failureMessageRedacted: true,
          createdAt: true,
          hostnames: { select: { hostname: true, verificationStatus: true } },
        },
      });
      const hasMore = certificates.length > request.query.limit;
      const items = certificates.slice(0, request.query.limit);
      return reply.send({
        items,
        nextCursor: hasMore ? items.at(-1)?.id ?? null : null,
        hasMore,
      });
    },
  );

  app.get(
    "/api/v1/tls/acme/accounts",
    {
      preHandler: [requireSession, createRateLimit(30, 60_000)],
      schema: { tags: ["TLS"], summary: "List organization ACME accounts", querystring: orgQuerySchema },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.query.organizationId,
      );
      if (!member) return;
      const accounts = await server.prisma.acmeAccount.findMany({
        where: {
          organizationId: request.query.organizationId,
          ...(request.query.cursor ? { id: { lt: request.query.cursor } } : {}),
        },
        orderBy: { id: "desc" },
        take: request.query.limit + 1,
        select: {
          id: true,
          directoryUrl: true,
          email: true,
          status: true,
          keyVersion: true,
          accountUrl: true,
          createdAt: true,
          updatedAt: true,
          _count: { select: { certificates: true } },
        },
      });
      const hasMore = accounts.length > request.query.limit;
      const items = accounts.slice(0, request.query.limit);
      return reply.send({
        items,
        nextCursor: hasMore ? items.at(-1)?.id ?? null : null,
        hasMore,
      });
    },
  );

  app.get(
    "/api/v1/tls/acme/accounts/:id",
    {
      preHandler: [requireSession, createRateLimit(30, 60_000)],
      schema: { tags: ["TLS"], summary: "Get ACME account status", params: certificateParamsSchema },
    },
    async (request, reply) => {
      const account = await server.prisma.acmeAccount.findUnique({
        where: { id: request.params.id },
        select: {
          id: true,
          organizationId: true,
          directoryUrl: true,
          email: true,
          status: true,
          keyVersion: true,
          accountUrl: true,
          createdAt: true,
          updatedAt: true,
        },
      });
      if (!account) {
        return sendApiError(reply, request.id, 404, "not_found", "ACME account not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        account.organizationId,
      );
      if (!member) return;
      return reply.send({ account });
    },
  );

  app.get(
    "/api/v1/tls/certificates/:id",
    {
      preHandler: [requireSession, createRateLimit(30, 60_000)],
      schema: { tags: ["TLS"], summary: "Get certificate lifecycle and deployment status", params: certificateParamsSchema },
    },
    async (request, reply) => {
      const certificate = await server.prisma.tlsCertificate.findUnique({
        where: { id: request.params.id },
        select: {
          id: true,
          organizationId: true,
          projectId: true,
          proxyApplicationId: true,
          replacementOfId: true,
          acmeAccountId: true,
          primaryHostname: true,
          status: true,
          challengeType: true,
          keyVersion: true,
          notBefore: true,
          notAfter: true,
          serialNumber: true,
          fingerprintSha256: true,
          renewalDaysBefore: true,
          renewAt: true,
          activeConfigurationVersion: true,
          activeRuntimeHash: true,
          activationStatus: true,
          revokedAt: true,
          deletedAt: true,
          failureCode: true,
          failureMessageRedacted: true,
          createdAt: true,
          updatedAt: true,
          hostnames: {
            select: { hostname: true, verificationStatus: true },
            orderBy: { hostname: "asc" },
          },
          challenges: {
            select: {
              id: true,
              hostname: true,
              challengeType: true,
              status: true,
              validatedAt: true,
              expiresAt: true,
              errorCode: true,
            },
            orderBy: { createdAt: "desc" },
            take: 100,
          },
          orders: {
            select: { id: true, status: true, expiresAt: true, createdAt: true },
            orderBy: { createdAt: "desc" },
            take: 20,
          },
          renewalJobs: {
            select: {
              id: true,
              status: true,
              retryCount: true,
              attemptCount: true,
              nextAttemptAt: true,
              lastErrorCode: true,
              lastErrorRedacted: true,
              createdAt: true,
              updatedAt: true,
            },
            orderBy: { createdAt: "desc" },
            take: 20,
          },
        },
      });
      if (!certificate || certificate.deletedAt) {
        return sendApiError(reply, request.id, 404, "not_found", "Certificate not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        certificate.organizationId,
      );
      if (!member) return;
      const account = certificate.acmeAccountId
        ? await server.prisma.acmeAccount.findFirst({
          where: {
            id: certificate.acmeAccountId,
            organizationId: certificate.organizationId,
          },
          select: { id: true, email: true, status: true, directoryUrl: true },
        })
        : null;
      return reply.send({ certificate: { ...certificate, acmeAccount: account } });
    },
  );

  app.get(
    "/api/v1/tls/certificates/:id/history",
    {
      preHandler: [requireSession, createRateLimit(30, 60_000)],
      schema: { tags: ["TLS"], summary: "List certificate lifecycle history", params: certificateParamsSchema },
    },
    async (request, reply) => {
      const certificate = await server.prisma.tlsCertificate.findUnique({
        where: { id: request.params.id },
        select: { id: true, organizationId: true, deletedAt: true },
      });
      if (!certificate || certificate.deletedAt) {
        return sendApiError(reply, request.id, 404, "not_found", "Certificate not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        certificate.organizationId,
      );
      if (!member) return;
      const items = await server.prisma.tlsCertificateHistory.findMany({
        where: {
          organizationId: certificate.organizationId,
          certificateId: certificate.id,
        },
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        take: 100,
        select: {
          id: true,
          action: true,
          status: true,
          fingerprintSha256: true,
          errorCode: true,
          metadata: true,
          createdAt: true,
        },
      });
      return reply.send({ items });
    },
  );

  app.patch(
    "/api/v1/tls/certificates/:id/renewal",
    {
      preHandler: [requireSession, createRateLimit(10, 60_000)],
      schema: { tags: ["TLS"], summary: "Update certificate renewal configuration", params: certificateParamsSchema },
    },
    async (request, reply) => {
      const parsedBody = renewalConfigurationSchema.safeParse(request.body);
      if (!parsedBody.success) {
        return sendApiError(reply, request.id, 400, "invalid_request",
          "Request validation failed");
      }
      const body = parsedBody.data;
      const certificate = await server.prisma.tlsCertificate.findUnique({
        where: { id: request.params.id },
        select: { id: true, organizationId: true, notAfter: true, deletedAt: true, status: true, updatedAt: true },
      });
      if (!certificate || certificate.deletedAt) {
        return sendApiError(reply, request.id, 404, "not_found", "Certificate not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        certificate.organizationId,
        projectWriteRoles,
      );
      if (!member) return;
      if (certificate.status === "REVOKED" || certificate.status === "EXPIRED") {
        return sendApiError(reply, request.id, 409, "certificate_not_renewable",
          "Revoked or expired certificates cannot be configured for renewal");
      }
      if (
        body.expectedUpdatedAt !== undefined &&
        new Date(body.expectedUpdatedAt).getTime() !== certificate.updatedAt.getTime()
      ) {
        return sendApiError(reply, request.id, 409, "stale_certificate_version",
          "Certificate was changed by another request; reload and retry");
      }
      const renewAt = certificate.notAfter
        ? new Date(certificate.notAfter.getTime() -
          body.renewalDaysBefore * 24 * 60 * 60 * 1_000)
        : null;
      const updated = await server.prisma.$transaction(async (transaction) => {
        const result = await transaction.tlsCertificate.update({
          where: { id: certificate.id },
          data: { renewalDaysBefore: body.renewalDaysBefore, renewAt },
          select: { renewalDaysBefore: true, renewAt: true, updatedAt: true },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: certificate.organizationId,
          action: "tls.renewal_configuration_updated",
          resourceType: "tls_certificate",
          resourceId: certificate.id,
          requestId: request.id,
          metadata: { renewalDaysBefore: body.renewalDaysBefore },
        });
        return result;
      });
      return reply.send({ renewal: updated });
    },
  );

  app.post(
    "/api/v1/tls/certificates/:id/replace",
    {
      preHandler: [requireSession, createRateLimit(5, 60_000)],
      schema: { tags: ["TLS"], summary: "Request a replacement certificate", params: certificateParamsSchema },
    },
    async (request, reply) => {
      const certificate = await server.prisma.tlsCertificate.findUnique({
        where: { id: request.params.id },
        select: {
          id: true,
          organizationId: true,
          projectId: true,
          proxyApplicationId: true,
          acmeAccountId: true,
          primaryHostname: true,
          status: true,
          challengeType: true,
          renewalDaysBefore: true,
          deletedAt: true,
          hostnames: { select: { hostname: true, verificationStatus: true } },
        },
      });
      if (!certificate || certificate.deletedAt) {
        return sendApiError(reply, request.id, 404, "not_found", "Certificate not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        certificate.organizationId,
        projectWriteRoles,
      );
      if (!member) return;
      if (certificate.status === "REVOKED" || certificate.status === "EXPIRED" ||
        certificate.hostnames.length === 0 ||
        certificate.hostnames.some((entry) => entry.verificationStatus !== "VERIFIED")) {
        return sendApiError(reply, request.id, 409, "certificate_not_replaceable",
          "Certificate cannot be replaced until its verified hostname configuration is available");
      }
      const replacement = await server.prisma.$transaction(async (transaction) => {
        const result = await transaction.tlsCertificate.create({
          data: {
            organizationId: certificate.organizationId,
            projectId: certificate.projectId,
            proxyApplicationId: certificate.proxyApplicationId,
            replacementOfId: certificate.id,
            acmeAccountId: certificate.acmeAccountId,
            createdById: member.userId,
            primaryHostname: certificate.primaryHostname,
            status: "PENDING",
            challengeType: certificate.challengeType,
            renewalDaysBefore: certificate.renewalDaysBefore,
            hostnames: {
              create: certificate.hostnames.map((entry) => ({
                hostname: entry.hostname,
                verificationStatus: entry.verificationStatus,
              })),
            },
            renewalJobs: {
              create: {
                createdById: member.userId,
                status: "PENDING",
              },
            },
          },
          select: {
            id: true,
            primaryHostname: true,
            status: true,
            challengeType: true,
            activationStatus: true,
            createdAt: true,
          },
        });
        await transaction.tlsCertificateHistory.create({
          data: {
            organizationId: certificate.organizationId,
            certificateId: result.id,
            createdById: member.userId,
            action: "replacement_requested",
            status: result.status,
            requestId: request.id,
            metadata: { replacesCertificateId: certificate.id },
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: certificate.organizationId,
          action: "tls.certificate_replacement_requested",
          resourceType: "tls_certificate",
          resourceId: result.id,
          requestId: request.id,
          metadata: { replacesCertificateId: certificate.id },
        });
        return result;
      });
      return reply.code(202).send({ certificate: replacement });
    },
  );

  app.post(
    "/api/v1/tls/certificates/:id/revoke",
    {
      preHandler: [requireSession, createRateLimit(5, 60_000)],
      schema: { tags: ["TLS"], summary: "Revoke a certificate", params: certificateParamsSchema },
    },
    async (request, reply) => {
      const certificate = await server.prisma.tlsCertificate.findUnique({
        where: { id: request.params.id },
        select: {
          id: true,
          organizationId: true,
          status: true,
          deletedAt: true,
          revokedAt: true,
          acmeAccountId: true,
          keyVersion: true,
          certificatePemCiphertext: true,
          certificatePemIv: true,
          certificatePemTag: true,
          acmeAccount: {
            select: {
              id: true,
              directoryUrl: true,
              accountUrl: true,
              accountKeyEncrypted: true,
              accountKeyIv: true,
              accountKeyTag: true,
              keyVersion: true,
              status: true,
            },
          },
        },
      });
      if (!certificate || certificate.deletedAt) {
        return sendApiError(reply, request.id, 404, "not_found", "Certificate not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        certificate.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      if (certificate.status === "REVOKED") {
        return reply.send({ status: "REVOKED", revokedAt: certificate.revokedAt });
      }
      if (!certificate.certificatePemCiphertext || !certificate.certificatePemIv ||
        !certificate.certificatePemTag || !certificate.acmeAccount ||
        certificate.acmeAccount.status !== "REGISTERED" ||
        !server.appConfig.tlsEncryptionKeyProvider) {
        return sendApiError(reply, request.id, 409, "certificate_revocation_unavailable",
          "Certificate Authority revocation is not available for this certificate");
      }
      try {
        const directoryUrl = certificate.acmeAccount.directoryUrl;
        assertSupportedAcmeDirectoryUrl(directoryUrl);
        if (directoryUrl !== configuredAcmeDirectoryUrl(server.appConfig)) {
          return sendApiError(reply, request.id, 503, "acme_directory_unavailable",
            "The certificate was issued by a different configured ACME provider");
        }
        let accountKey: Buffer | null = null;
        let certificatePem: Buffer | null = null;
        try {
          const accountKeyBytes = decryptTlsSecretWithProvider({
            ciphertext: Buffer.from(certificate.acmeAccount.accountKeyEncrypted),
            iv: Buffer.from(certificate.acmeAccount.accountKeyIv),
            tag: Buffer.from(certificate.acmeAccount.accountKeyTag),
          }, certificate.acmeAccount.keyVersion, server.appConfig.tlsEncryptionKeyProvider);
          accountKey = accountKeyBytes;
          const certificatePemBytes = decryptTlsSecretWithProvider({
            ciphertext: Buffer.from(certificate.certificatePemCiphertext),
            iv: Buffer.from(certificate.certificatePemIv),
            tag: Buffer.from(certificate.certificatePemTag),
          }, certificate.keyVersion, server.appConfig.tlsEncryptionKeyProvider);
          certificatePem = certificatePemBytes;
          const client = new acme.Client({
            directoryUrl,
            accountKey: accountKeyBytes,
            ...(certificate.acmeAccount.accountUrl
              ? { accountUrl: certificate.acmeAccount.accountUrl }
              : {}),
          });
          await client.revokeCertificate(certificatePemBytes);
        } finally {
          accountKey?.fill(0);
          certificatePem?.fill(0);
        }
      } catch (error) {
        server.log.warn({
          certificateId: certificate.id,
          errorType: error instanceof Error ? error.name : "UnknownError",
        }, "ACME certificate revocation failed");
        return sendApiError(reply, request.id, 502, "certificate_authority_rejected",
          "The Certificate Authority did not confirm revocation");
      }
      const revokedAt = new Date();
      await server.prisma.$transaction(async (transaction) => {
        await transaction.tlsCertificate.update({
          where: { id: certificate.id },
          data: {
            status: "REVOKED",
            revokedAt,
            activationStatus: "PENDING",
          },
        });
        await transaction.tlsCertificateHistory.create({
          data: {
            organizationId: certificate.organizationId,
            certificateId: certificate.id,
            createdById: member.userId,
            action: "certificate_revoked",
            status: "REVOKED",
            requestId: request.id,
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: certificate.organizationId,
          action: "tls.certificate_revoked",
          resourceType: "tls_certificate",
          resourceId: certificate.id,
          requestId: request.id,
        });
      });
      return reply.send({ status: "REVOKED", revokedAt });
    },
  );

  app.delete(
    "/api/v1/tls/certificates/:id",
    {
      preHandler: [requireSession, createRateLimit(10, 60_000)],
      schema: { tags: ["TLS"], summary: "Delete a certificate", params: certificateParamsSchema },
    },
    async (request, reply) => {
      const certificate = await server.prisma.tlsCertificate.findUnique({
        where: { id: request.params.id },
        select: { id: true, organizationId: true },
      });
      if (!certificate) {
        return sendApiError(reply, request.id, 404, "not_found", "Certificate not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        certificate.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      await server.prisma.$transaction(async (transaction) => {
        await transaction.tlsCertificate.update({
          where: { id: certificate.id },
          data: {
            status: "DELETED",
            deletedAt: new Date(),
            certificatePemCiphertext: null,
            certificatePemIv: null,
            certificatePemTag: null,
            privateKeyCiphertext: null,
            privateKeyIv: null,
            privateKeyTag: null,
            certificateChainPem: null,
          },
        });
        await recordAudit(transaction, {
          actorId: member.userId,
          organizationId: certificate.organizationId,
          action: "tls.certificate_deleted",
          resourceType: "tls_certificate",
          resourceId: certificate.id,
          requestId: request.id,
        });
      });
      return reply.code(204).send();
    },
  );

  app.post(
    "/api/v1/tls/certificates/:id/renew",
    {
      preHandler: [requireSession, createRateLimit(10, 60_000)],
      schema: { tags: ["TLS"], summary: "Queue certificate renewal", params: certificateParamsSchema },
    },
    async (request, reply) => {
      const certificate = await server.prisma.tlsCertificate.findUnique({
        where: { id: request.params.id },
        select: { id: true, organizationId: true, deletedAt: true, status: true },
      });
      if (!certificate || certificate.deletedAt) {
        return sendApiError(reply, request.id, 404, "not_found", "Certificate not found");
      }
      const member = await requireOrganizationMember(
        request,
        reply,
        certificate.organizationId,
        projectWriteRoles,
      );
      if (!member) return;
      const requestKey = request.headers["idempotency-key"];
      let idempotencyKey: string = randomUUID();
      if (requestKey !== undefined) {
        const parsedKey = idempotencyKeySchema.safeParse(requestKey);
        if (!parsedKey.success) {
          return sendApiError(reply, request.id, 400, "invalid_idempotency_key", "Idempotency-Key must be 8-128 safe characters");
        }
        idempotencyKey = parsedKey.data;
      }
      try {
        const queued = await enqueuePersistentJob(server.prisma, {
          organizationId: certificate.organizationId,
          createdById: member.userId,
          jobType: "TLS_RENEWAL_DISPATCH",
          payload: { certificateId: certificate.id },
          idempotencyKey,
        });
        await server.prisma.$transaction((transaction) =>
          recordAudit(transaction, {
            actorId: member.userId,
            organizationId: certificate.organizationId,
            action: "tls.renewal.requested",
            resourceType: "tls_certificate",
            resourceId: certificate.id,
            requestId: request.id,
            metadata: { queueJobId: queued.job.id },
          }),
        );
        return reply.code(202).send({
          status: queued.job.status,
          jobId: queued.job.id,
        });
      } catch (error) {
        if (error instanceof QueueCapacityError) {
          return sendApiError(reply, request.id, 429, "queue_capacity_exceeded", "This organization's pending job capacity has been reached");
        }
        if (error instanceof QueueIdempotencyConflictError) {
          return sendApiError(reply, request.id, 409, "idempotency_conflict", "This idempotency key was already used for a different payload");
        }
        throw error;
      }
    },
  );
}

function decryptHttpChallenge(
  ciphertext: Buffer,
  iv: Buffer,
  tag: Buffer,
  keyVersion: number,
  keyProvider: NonNullable<FastifyInstance["appConfig"]["tlsEncryptionKeyProvider"]>,
): string {
  return decryptTlsSecretWithProvider(
    { ciphertext, iv, tag },
    keyVersion,
    keyProvider,
  ).toString("utf8");
}
