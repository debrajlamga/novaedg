import { Readable } from "node:stream";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
import { hasApiKeyScope, requireAuthentication } from "./auth.js";
import {
  elevatedOrganizationRoles,
  projectWriteRoles,
  requireOrganizationMember,
} from "./authorization.js";
import { createRateLimit, recordAudit, sendApiError } from "./common.js";
import {
  CustomerStorageError,
  CustomerStorageService,
  canonicalizeObjectKey,
} from "./customer-storage.js";
import type { OrganizationRole } from "./generated/prisma/client.js";

/**
 * Customer storage HTTP API (Phase 5).
 *
 * Authorization model:
 * - Session users: organization membership required; reads for any member,
 *   writes for OWNER/ADMIN/DEVELOPER, bucket deletion and signed-URL
 *   revocation for OWNER/ADMIN.
 * - API keys: bound to one organization; `storage:read` for reads,
 *   `storage:write` for writes. API keys cannot delete buckets.
 *
 * Object bodies are streamed raw; the global JSON parser is bypassed for
 * upload routes via a dedicated content-type parser.
 */

const uuidSchema = z.uuid();
const bucketParamsSchema = z.object({ organizationId: uuidSchema, bucketId: uuidSchema });
const objectParamsSchema = z.object({
  organizationId: uuidSchema,
  bucketId: uuidSchema,
  "*": z.string().min(1).max(1024),
});
const multipartParamsSchema = z.object({
  organizationId: uuidSchema,
  bucketId: uuidSchema,
  uploadId: z.uuid(),
});
const signedUrlParamsSchema = z.object({
  organizationId: uuidSchema,
  bucketId: uuidSchema,
  signedUrlId: uuidSchema,
});

const metadataRecordSchema = z
  .record(z.string().trim().min(1).max(64), z.string().max(1024))
  .refine((value) => Object.keys(value).length <= 32, "Too many metadata entries");

const corsRuleSchema = z.object({
  allowedOrigins: z.array(z.string().trim().min(1).max(253)).min(1).max(10),
  allowedMethods: z.array(z.enum(["GET", "PUT", "POST", "DELETE", "HEAD"])).min(1).max(5),
  allowedHeaders: z.array(z.string().trim().min(1).max(128)).max(20).default([]),
  exposeHeaders: z.array(z.string().trim().min(1).max(128)).max(20).default([]),
  maxAgeSeconds: z.number().int().min(0).max(86_400).default(3600),
}).strict();

const lifecycleRuleSchema = z.object({
  id: z.string().trim().min(1).max(64),
  prefix: z.string().max(1024).default(""),
  expirationDays: z.number().int().min(1).max(3650),
}).strict();

const bucketCreateSchema = z.object({
  name: z.string().trim().min(3).max(63),
  visibility: z.enum(["PRIVATE", "PUBLIC_READ"]).default("PRIVATE"),
  quotaBytes: z.coerce.number().int().min(0).max(1_099_511_627_776).optional(),
  versioningEnabled: z.boolean().default(false),
}).strict();

const bucketUpdateSchema = z.object({
  visibility: z.enum(["PRIVATE", "PUBLIC_READ"]).optional(),
  quotaBytes: z.coerce.number().int().min(0).max(1_099_511_627_776).optional(),
  versioningEnabled: z.boolean().optional(),
  cors: z.array(corsRuleSchema).max(10).optional(),
  lifecycle: z.array(lifecycleRuleSchema).max(10).optional(),
  expectedUpdatedAt: z.iso.datetime().optional(),
}).strict().refine(
  (value) => Object.keys(value).some((key) => key !== "expectedUpdatedAt"),
  "At least one field must be provided",
);

const objectMetadataUpdateSchema = z.object({
  contentType: z.string().trim().min(1).max(255).optional(),
  metadata: metadataRecordSchema.optional(),
}).strict().refine(
  (value) => value.contentType !== undefined || value.metadata !== undefined,
  "At least one field must be provided",
);

const multipartInitiateSchema = z.object({
  key: z.string().min(1).max(1024),
  contentType: z.string().trim().min(1).max(255).optional(),
  metadata: metadataRecordSchema.optional(),
}).strict();

const multipartCompleteSchema = z.object({
  parts: z.array(z.object({
    partNumber: z.number().int().min(1).max(10_000),
    etag: z.string().trim().min(1).max(128),
  }).strict()).min(1).max(10_000),
}).strict();

const signedUrlCreateSchema = z.object({
  key: z.string().min(1).max(1024),
  operation: z.enum(["GET", "PUT"]),
  ttlSeconds: z.number().int().min(1).max(604_800),
}).strict();

const rollbackSchema = z.object({
  key: z.string().min(1).max(1024),
  generation: z.number().int().min(1),
}).strict();

const listObjectsQuerySchema = z.object({
  prefix: z.string().max(1024).optional(),
}).strict();

const signedDownloadQuerySchema = z.object({
  token: z.string().min(16).max(256),
}).strict();

function sendStorageError(
  reply: FastifyReply,
  requestId: string,
  error: unknown,
): FastifyReply {
  if (error instanceof CustomerStorageError) {
    return sendApiError(reply, requestId, error.statusCode, error.code.toLowerCase(), error.message);
  }
  return sendApiError(reply, requestId, 503, "storage_unavailable", "Storage is temporarily unavailable");
}

async function authorizeStorage(
  request: FastifyRequest,
  reply: FastifyReply,
  organizationId: string,
  access: "read" | "write" | "admin",
): Promise<boolean> {
  const auth = request.auth;
  if (!auth) {
    sendApiError(reply, request.id, 401, "unauthorized", "Authentication required");
    return false;
  }
  if (auth.kind === "api-key") {
    if (auth.organizationId !== organizationId) {
      sendApiError(reply, request.id, 404, "not_found", "Organization not found");
      return false;
    }
    if (access === "admin") {
      sendApiError(reply, request.id, 403, "forbidden", "API keys cannot perform this operation");
      return false;
    }
    const scope = access === "read" ? "storage:read" : "storage:write";
    if (!hasApiKeyScope(request, scope) && !hasApiKeyScope(request, "storage:write")) {
      sendApiError(reply, request.id, 403, "forbidden", "API key lacks the required scope");
      return false;
    }
    return true;
  }
  const roles: readonly OrganizationRole[] =
    access === "read"
      ? []
      : access === "write"
        ? projectWriteRoles
        : elevatedOrganizationRoles;
  const member = await requireOrganizationMember(
    request,
    reply,
    organizationId,
    roles.length > 0 ? roles : undefined,
  );
  return member !== null;
}

function actorId(request: FastifyRequest): string | null {
  return request.auth?.userId ?? null;
}

export async function registerCustomerStorageRoutes(
  server: FastifyInstance,
  service: CustomerStorageService,
): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  // Raw-body parser for object/part uploads. Registered on this plugin
  // scope only; JSON routes keep the global parser.
  app.addContentTypeParser(
    ["application/octet-stream", "text/plain"],
    { bodyLimit: 67_108_864 },
    (_request: FastifyRequest, payload: Readable, done: (error: Error | null, body?: unknown) => void) =>
      done(null, payload),
  );
  app.addContentTypeParser(
    "*",
    { bodyLimit: 67_108_864 },
    (_request: FastifyRequest, payload: Readable, done: (error: Error | null, body?: unknown) => void) =>
      done(null, payload),
  );

  const readPreHandler = [requireAuthentication, createRateLimit(300, 60_000)];
  const writePreHandler = [requireAuthentication, createRateLimit(120, 60_000)];

  // --------------------------------------------------------------- buckets

  app.post(
    "/organizations/:organizationId/storage/buckets",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Storage"],
        summary: "Create a bucket",
        params: z.object({ organizationId: uuidSchema }),
        body: bucketCreateSchema,
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "write"))) return;
      try {
        const bucket = await service.createBucket({
          organizationId,
          name: request.body.name,
          visibility: request.body.visibility,
          quotaBytes:
            request.body.quotaBytes !== undefined ? BigInt(request.body.quotaBytes) : undefined,
          versioningEnabled: request.body.versioningEnabled,
          createdById: actorId(request),
        });
        await recordAudit(server.prisma, {
          actorId: actorId(request),
          organizationId,
          action: "storage.bucket.create",
          resourceType: "StorageBucket",
          resourceId: bucket.id,
          requestId: request.id,
          metadata: { name: bucket.name },
        });
        return reply.code(201).send({ bucket });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.get(
    "/organizations/:organizationId/storage/buckets",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Storage"],
        summary: "List buckets",
        params: z.object({ organizationId: uuidSchema }),
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "read"))) return;
      try {
        const buckets = await service.listBuckets(organizationId);
        return reply.send({ buckets });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.get(
    "/organizations/:organizationId/storage/buckets/:bucketId",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Storage"],
        summary: "Get a bucket",
        params: bucketParamsSchema,
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "read"))) return;
      try {
        const bucket = await service.getBucket(organizationId, bucketId);
        return reply.send({ bucket });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.patch(
    "/organizations/:organizationId/storage/buckets/:bucketId",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Storage"],
        summary: "Update bucket configuration",
        params: bucketParamsSchema,
        body: bucketUpdateSchema,
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "write"))) return;
      try {
        const bucket = await service.updateBucket(organizationId, bucketId, {
          visibility: request.body.visibility,
          quotaBytes:
            request.body.quotaBytes !== undefined ? BigInt(request.body.quotaBytes) : undefined,
          versioningEnabled: request.body.versioningEnabled,
          cors: request.body.cors as never,
          lifecycle: request.body.lifecycle as never,
          expectedUpdatedAt: request.body.expectedUpdatedAt,
        });
        await recordAudit(server.prisma, {
          actorId: actorId(request),
          organizationId,
          action: "storage.bucket.update",
          resourceType: "StorageBucket",
          resourceId: bucket.id,
          requestId: request.id,
        });
        return reply.send({ bucket });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.delete(
    "/organizations/:organizationId/storage/buckets/:bucketId",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Storage"],
        summary: "Delete a bucket and its objects",
        params: bucketParamsSchema,
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "admin"))) return;
      try {
        await service.deleteBucket(organizationId, bucketId);
        await recordAudit(server.prisma, {
          actorId: actorId(request),
          organizationId,
          action: "storage.bucket.delete",
          resourceType: "StorageBucket",
          resourceId: bucketId,
          requestId: request.id,
        });
        return reply.code(204).send();
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  // --------------------------------------------------------------- objects

  app.put(
    "/organizations/:organizationId/storage/buckets/:bucketId/objects/*",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Storage"],
        summary: "Upload an object (raw body)",
        params: objectParamsSchema,
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "write"))) return;
      const key = (request.params as { "*": string })["*"] ?? "";
      const contentTypeHeader = request.headers["content-type"];
      const metadataHeader = request.headers["x-novaedge-metadata"];
      let metadata: Record<string, string> = {};
      if (typeof metadataHeader === "string" && metadataHeader.length > 0) {
        try {
          const parsed = JSON.parse(metadataHeader) as unknown;
          const validated = metadataRecordSchema.safeParse(parsed);
          if (!validated.success) {
            return sendApiError(reply, request.id, 400, "invalid_metadata", "Object metadata header is invalid");
          }
          metadata = validated.data;
        } catch {
          return sendApiError(reply, request.id, 400, "invalid_metadata", "Object metadata header is invalid");
        }
      }
      try {
        const object = await service.putObject({
          organizationId,
          bucketId,
          key,
          body: request.body as Readable,
          contentType:
            typeof contentTypeHeader === "string" ? contentTypeHeader : undefined,
          metadata,
          createdById: actorId(request),
          requestId: request.id,
        });
        await recordAudit(server.prisma, {
          actorId: actorId(request),
          organizationId,
          action: "storage.object.put",
          resourceType: "StorageObject",
          resourceId: object.id,
          requestId: request.id,
          metadata: { key: object.key, sizeBytes: object.sizeBytes },
        });
        return reply.code(201).send({ object });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.get(
    "/organizations/:organizationId/storage/buckets/:bucketId/objects",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Storage"],
        summary: "List objects",
        params: bucketParamsSchema,
        querystring: listObjectsQuerySchema,
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "read"))) return;
      try {
        const objects = await service.listObjects(
          organizationId,
          bucketId,
          request.query.prefix,
        );
        return reply.send({ objects });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.get(
    "/organizations/:organizationId/storage/buckets/:bucketId/objects/*",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Storage"],
        summary: "Download an object",
        params: objectParamsSchema,
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "read"))) return;
      const key = (request.params as { "*": string })["*"] ?? "";
      try {
        const { view, body } = await service.getObject(organizationId, bucketId, key);
        reply
          .header("content-type", view.contentType)
          .header("content-length", view.sizeBytes)
          .header("etag", view.etag)
          .header("x-novaedge-sha256", view.sha256);
        return reply.send(body);
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.get(
    "/organizations/:organizationId/storage/buckets/:bucketId/object-metadata",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Storage"],
        summary: "Get object metadata (integrity-verified)",
        params: bucketParamsSchema,
        querystring: z.object({ key: z.string().min(1).max(1024) }).strict(),
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "read"))) return;
      try {
        const view = await service.headObject(organizationId, bucketId, request.query.key);
        return reply.send({ object: view });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.patch(
    "/organizations/:organizationId/storage/buckets/:bucketId/objects/*",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Storage"],
        summary: "Update object metadata",
        params: objectParamsSchema,
        body: objectMetadataUpdateSchema,
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "write"))) return;
      const key = (request.params as { "*": string })["*"] ?? "";
      try {
        const object = await service.updateObjectMetadata({
          organizationId,
          bucketId,
          key,
          contentType: request.body.contentType,
          metadata: request.body.metadata,
          createdById: actorId(request),
          requestId: request.id,
        });
        await recordAudit(server.prisma, {
          actorId: actorId(request),
          organizationId,
          action: "storage.object.metadata.update",
          resourceType: "StorageObject",
          resourceId: object.id,
          requestId: request.id,
          metadata: { key: object.key },
        });
        return reply.send({ object });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.delete(
    "/organizations/:organizationId/storage/buckets/:bucketId/objects/*",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Storage"],
        summary: "Delete an object",
        params: objectParamsSchema,
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "write"))) return;
      const key = (request.params as { "*": string })["*"] ?? "";
      try {
        await service.deleteObject(organizationId, bucketId, key);
        await recordAudit(server.prisma, {
          actorId: actorId(request),
          organizationId,
          action: "storage.object.delete",
          resourceType: "StorageObject",
          resourceId: null,
          requestId: request.id,
          metadata: { key },
        });
        return reply.code(204).send();
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.get(
    "/organizations/:organizationId/storage/buckets/:bucketId/object-versions",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Storage"],
        summary: "List object versions",
        params: bucketParamsSchema,
        querystring: z.object({ key: z.string().min(1).max(1024) }).strict(),
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "read"))) return;
      try {
        const versions = await service.listObjectVersions(
          organizationId,
          bucketId,
          request.query.key,
        );
        return reply.send({ versions });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.post(
    "/organizations/:organizationId/storage/buckets/:bucketId/object-rollback",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Storage"],
        summary: "Roll back to a previous object generation",
        params: bucketParamsSchema,
        body: rollbackSchema,
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "write"))) return;
      try {
        const object = await service.rollbackObject(
          organizationId,
          bucketId,
          request.body.key,
          request.body.generation,
        );
        await recordAudit(server.prisma, {
          actorId: actorId(request),
          organizationId,
          action: "storage.object.rollback",
          resourceType: "StorageObject",
          resourceId: object.id,
          requestId: request.id,
          metadata: { key: object.key, generation: object.generation },
        });
        return reply.send({ object });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  // ------------------------------------------------------------- multipart

  app.post(
    "/organizations/:organizationId/storage/buckets/:bucketId/multipart",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Storage"],
        summary: "Initiate a multipart upload",
        params: bucketParamsSchema,
        body: multipartInitiateSchema,
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "write"))) return;
      try {
        const result = await service.initiateMultipart({
          organizationId,
          bucketId,
          key: request.body.key,
          contentType: request.body.contentType,
          metadata: request.body.metadata,
          createdById: actorId(request),
        });
        return reply.code(201).send({ uploadId: result.uploadId, key: result.key });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.get(
    "/organizations/:organizationId/storage/buckets/:bucketId/multipart",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Storage"],
        summary: "List in-progress multipart uploads (recovery)",
        params: bucketParamsSchema,
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "read"))) return;
      try {
        const uploads = await service.listMultipartUploads(organizationId, bucketId);
        return reply.send({ uploads });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.put(
    "/organizations/:organizationId/storage/buckets/:bucketId/multipart/:uploadId/parts/:partNumber",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Storage"],
        summary: "Upload a multipart part (raw body)",
        params: z.object({
          organizationId: uuidSchema,
          bucketId: uuidSchema,
          uploadId: uuidSchema,
          partNumber: z.coerce.number().int().min(1).max(10_000),
        }),
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId, uploadId, partNumber } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "write"))) return;
      try {
        const part = await service.uploadPart({
          organizationId,
          bucketId,
          uploadId,
          partNumber,
          body: request.body as Readable,
        });
        return reply.code(201).send({ part });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.get(
    "/organizations/:organizationId/storage/buckets/:bucketId/multipart/:uploadId/parts",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Storage"],
        summary: "List uploaded parts (recovery)",
        params: multipartParamsSchema,
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId, uploadId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "read"))) return;
      try {
        const parts = await service.listParts(organizationId, bucketId, uploadId);
        return reply.send({ parts });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.post(
    "/organizations/:organizationId/storage/buckets/:bucketId/multipart/:uploadId/complete",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Storage"],
        summary: "Complete a multipart upload",
        params: multipartParamsSchema,
        body: multipartCompleteSchema,
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId, uploadId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "write"))) return;
      try {
        const object = await service.completeMultipart({
          organizationId,
          bucketId,
          uploadId,
          parts: request.body.parts,
          createdById: actorId(request),
          requestId: request.id,
        });
        await recordAudit(server.prisma, {
          actorId: actorId(request),
          organizationId,
          action: "storage.multipart.complete",
          resourceType: "StorageObject",
          resourceId: object.id,
          requestId: request.id,
          metadata: { key: object.key },
        });
        return reply.code(201).send({ object });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.delete(
    "/organizations/:organizationId/storage/buckets/:bucketId/multipart/:uploadId",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Storage"],
        summary: "Abort a multipart upload",
        params: multipartParamsSchema,
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId, uploadId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "write"))) return;
      try {
        await service.abortMultipart(organizationId, bucketId, uploadId);
        return reply.code(204).send();
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  // ------------------------------------------------------------ signed URLs

  app.post(
    "/organizations/:organizationId/storage/buckets/:bucketId/signed-urls",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Storage"],
        summary: "Create a signed URL (token shown once)",
        params: bucketParamsSchema,
        body: signedUrlCreateSchema,
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "write"))) return;
      try {
        const signed = await service.createSignedUrl({
          organizationId,
          bucketId,
          key: request.body.key,
          operation: request.body.operation,
          ttlSeconds: request.body.ttlSeconds,
          createdById: actorId(request),
        });
        await recordAudit(server.prisma, {
          actorId: actorId(request),
          organizationId,
          action: "storage.signed_url.create",
          resourceType: "StorageSignedUrl",
          resourceId: null,
          requestId: request.id,
          metadata: { key: request.body.key, operation: request.body.operation },
        });
        return reply.code(201).send({
          token: signed.token,
          expiresAt: signed.expiresAt,
          operation: request.body.operation,
          key: canonicalizeObjectKey(request.body.key),
        });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.get(
    "/organizations/:organizationId/storage/buckets/:bucketId/signed-urls",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Storage"],
        summary: "List signed URLs (tokens never returned)",
        params: bucketParamsSchema,
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "read"))) return;
      try {
        const signedUrls = await service.listSignedUrls(organizationId, bucketId);
        return reply.send({ signedUrls });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.delete(
    "/organizations/:organizationId/storage/buckets/:bucketId/signed-urls/:signedUrlId",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Storage"],
        summary: "Revoke a signed URL",
        params: signedUrlParamsSchema,
      },
    },
    async (request, reply) => {
      const { organizationId, bucketId, signedUrlId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "admin"))) return;
      try {
        await service.revokeSignedUrl(organizationId, bucketId, signedUrlId);
        await recordAudit(server.prisma, {
          actorId: actorId(request),
          organizationId,
          action: "storage.signed_url.revoke",
          resourceType: "StorageSignedUrl",
          resourceId: signedUrlId,
          requestId: request.id,
        });
        return reply.code(204).send();
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  // Public signed-URL endpoints: token-gated, no session required.
  app.get(
    "/storage/signed-download/*",
    {
      preHandler: [createRateLimit(120, 60_000)],
      schema: {
        tags: ["Storage"],
        summary: "Download via signed URL token",
        querystring: signedDownloadQuerySchema,
      },
    },
    async (request, reply) => {
      try {
        const target = await service.resolveSignedUrl(request.query.token, "GET");
        const key = (request.params as { "*": string })["*"] ?? "";
        if (key !== target.key) {
          return sendApiError(reply, request.id, 401, "signed_url_invalid", "Signed URL is invalid");
        }
        const { view, body } = await service.getObject(
          target.organizationId,
          target.bucketId,
          target.key,
        );
        reply
          .header("content-type", view.contentType)
          .header("content-length", view.sizeBytes)
          .header("etag", view.etag);
        return reply.send(body);
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.put(
    "/storage/signed-upload/*",
    {
      preHandler: [createRateLimit(60, 60_000)],
      schema: {
        tags: ["Storage"],
        summary: "Upload via signed URL token",
        querystring: signedDownloadQuerySchema,
      },
    },
    async (request, reply) => {
      try {
        const target = await service.resolveSignedUrl(request.query.token, "PUT");
        const key = (request.params as { "*": string })["*"] ?? "";
        if (key !== target.key) {
          return sendApiError(reply, request.id, 401, "signed_url_invalid", "Signed URL is invalid");
        }
        const contentTypeHeader = request.headers["content-type"];
        const object = await service.putObject({
          organizationId: target.organizationId,
          bucketId: target.bucketId,
          key: target.key,
          body: request.body as Readable,
          contentType:
            typeof contentTypeHeader === "string" ? contentTypeHeader : undefined,
          createdById: null,
          requestId: request.id,
        });
        return reply.code(201).send({ object });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  // ------------------------------------------------------------------ usage

  app.get(
    "/organizations/:organizationId/storage/usage",
    {
      preHandler: readPreHandler,
      schema: {
        tags: ["Storage"],
        summary: "Storage usage and quotas",
        params: z.object({ organizationId: uuidSchema }),
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "read"))) return;
      try {
        const usage = await service.getUsage(organizationId);
        return reply.send({ usage });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );

  app.post(
    "/organizations/:organizationId/storage/usage/reconcile",
    {
      preHandler: writePreHandler,
      schema: {
        tags: ["Storage"],
        summary: "Reconcile usage counters from persisted objects",
        params: z.object({ organizationId: uuidSchema }),
      },
    },
    async (request, reply) => {
      const { organizationId } = request.params;
      if (!(await authorizeStorage(request, reply, organizationId, "write"))) return;
      try {
        const usage = await service.reconcileUsageForOrganization(organizationId);
        return reply.send({ usage });
      } catch (error) {
        return sendStorageError(reply, request.id, error);
      }
    },
  );
}
