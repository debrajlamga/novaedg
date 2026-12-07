import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { z } from "zod";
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
  queueJobTypes,
} from "./job-queue.js";

const organizationParamsSchema = z.object({ organizationId: z.uuid() });
const jobParamsSchema = organizationParamsSchema.extend({ jobId: z.uuid() });
const createJobSchema = z.object({
  jobType: z.enum(queueJobTypes),
  payload: z.unknown(),
  idempotencyKey: z.string().trim().min(8).max(128),
  priority: z.number().int().min(-10).max(10).default(0),
}).strict();
const listJobsQuerySchema = z.object({
  status: z.enum([
    "QUEUED",
    "RUNNING",
    "RETRY_SCHEDULED",
    "SUCCEEDED",
    "FAILED",
    "DEAD_LETTER",
    "CANCELLED",
  ]).optional(),
  jobType: z.enum(queueJobTypes).optional(),
  limit: z.coerce.number().int().min(1).max(100).default(50),
  cursor: z.uuid().optional(),
});

export async function registerJobQueueRoutes(
  server: FastifyInstance,
): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.get(
    "/organizations/:organizationId/jobs/overview",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Background jobs"],
        summary: "Read persistent job queue overview",
        params: organizationParamsSchema,
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
      );
      if (!member) return;
      const [grouped, workers] = await Promise.all([
        server.prisma.persistentJob.groupBy({
          by: ["status"],
          where: { organizationId: request.params.organizationId },
          _count: { _all: true },
        }),
        server.prisma.queueWorkerHeartbeat.findMany({
          orderBy: [{ lastHeartbeatAt: "desc" }, { id: "asc" }],
          take: 100,
          select: {
            id: true,
            status: true,
            concurrency: true,
            activeJobs: true,
            startedAt: true,
            lastHeartbeatAt: true,
          },
        }),
      ]);
      const counts = {
        QUEUED: 0,
        RUNNING: 0,
        RETRY_SCHEDULED: 0,
        SUCCEEDED: 0,
        FAILED: 0,
        DEAD_LETTER: 0,
        CANCELLED: 0,
      };
      for (const { status, _count } of grouped) {
        counts[status] = _count._all;
      }
      const healthyWorkers = workers.map((worker) => ({
        ...worker,
        health:
          worker.status !== "STOPPED" &&
          Date.now() - worker.lastHeartbeatAt.getTime() <= 90_000
            ? "HEALTHY"
            : "STALE",
      }));
      return reply.send({
        counts,
        workers: healthyWorkers,
        updatedAt: new Date(),
      });
    },
  );

  app.get(
    "/organizations/:organizationId/jobs",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Background jobs"],
        summary: "List organization background jobs",
        params: organizationParamsSchema,
        querystring: listJobsQuerySchema,
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
      );
      if (!member) return;
      const { limit, cursor, status, jobType } = request.query;
      const items = await server.prisma.persistentJob.findMany({
        where: {
          organizationId: request.params.organizationId,
          ...(status ? { status } : {}),
          ...(jobType ? { jobType } : {}),
        },
        orderBy: [{ createdAt: "desc" }, { id: "desc" }],
        ...(cursor ? { cursor: { id: cursor }, skip: 1 } : {}),
        take: limit + 1,
        select: {
          id: true,
          jobType: true,
          schemaVersion: true,
          payload: true,
          priority: true,
          status: true,
          availableAt: true,
          attemptCount: true,
          maxAttempts: true,
          reprocessCount: true,
          startedAt: true,
          completedAt: true,
          lastErrorCode: true,
          createdAt: true,
          updatedAt: true,
        },
      });
      const hasMore = items.length > limit;
      const jobs = hasMore ? items.slice(0, limit) : items;
      return reply.send({
        jobs,
        nextCursor: hasMore ? jobs.at(-1)?.id ?? null : null,
      });
    },
  );

  app.post(
    "/organizations/:organizationId/jobs",
    {
      preHandler: [requireSession, createRateLimit(30, 60_000)],
      schema: {
        tags: ["Background jobs"],
        summary: "Enqueue a background job",
        params: organizationParamsSchema,
        body: createJobSchema,
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        projectWriteRoles,
      );
      if (!member) return;
      const { jobType, payload } = request.body;
      const parsedPayload = jobType === "DOMAIN_MONITOR"
        ? z.object({ monitoringJobId: z.uuid() }).strict().safeParse(payload)
        : jobType === "DOMAIN_VERIFICATION"
          ? z.object({ verificationId: z.uuid() }).strict().safeParse(payload)
          : z.object({ certificateId: z.uuid() }).strict().safeParse(payload);
      if (!parsedPayload.success) {
        return sendApiError(reply, request.id, 400, "invalid_job_payload", "Job payload is invalid");
      }

      const payloadId = Object.values(parsedPayload.data)[0]!;
      const eligible = jobType === "DOMAIN_MONITOR"
        ? await server.prisma.domainMonitoringJob.findFirst({
          where: {
            id: payloadId,
            status: "ENABLED",
            domain: { organizationId: request.params.organizationId },
          },
          select: { id: true },
        })
        : jobType === "DOMAIN_VERIFICATION"
          ? await server.prisma.domainVerification.findFirst({
            where: {
              id: payloadId,
              status: { in: ["PENDING", "RETRY_SCHEDULED"] },
              domain: { organizationId: request.params.organizationId },
            },
            select: { id: true },
          })
          : await server.prisma.tlsCertificate.findFirst({
            where: {
              id: payloadId,
              organizationId: request.params.organizationId,
              deletedAt: null,
              status: { notIn: ["REVOKED", "DELETED"] },
            },
            select: { id: true },
          });
      if (!eligible) {
        return sendApiError(
          reply,
          request.id,
          404,
          "job_target_not_found",
          "The requested job target was not found or is not eligible",
        );
      }
      try {
        const result = await enqueuePersistentJob(server.prisma, {
          organizationId: request.params.organizationId,
          createdById: member.userId,
          jobType,
          payload: parsedPayload.data,
          idempotencyKey: request.body.idempotencyKey,
          priority: request.body.priority,
        });
        if (result.created) {
          await server.prisma.$transaction((transaction) =>
            recordAudit(transaction, {
              actorId: member.userId,
              organizationId: request.params.organizationId,
              action: "background_job.enqueued",
              resourceType: "persistent_job",
              resourceId: result.job.id,
              requestId: request.id,
              metadata: { jobType },
            }),
          );
        }
        return reply.code(result.created ? 202 : 200).send({
          job: {
            id: result.job.id,
            jobType: result.job.jobType,
            status: result.job.status,
            availableAt: result.job.availableAt,
            createdAt: result.job.createdAt,
          },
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

  app.get(
    "/organizations/:organizationId/jobs/:jobId",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Background jobs"],
        summary: "Read background job details and attempts",
        params: jobParamsSchema,
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
      );
      if (!member) return;
      const job = await server.prisma.persistentJob.findFirst({
        where: {
          id: request.params.jobId,
          organizationId: request.params.organizationId,
        },
        select: {
          id: true,
          jobType: true,
          schemaVersion: true,
          payload: true,
          priority: true,
          status: true,
          availableAt: true,
          attemptCount: true,
          maxAttempts: true,
          reprocessCount: true,
          startedAt: true,
          completedAt: true,
          cancelRequestedAt: true,
          result: true,
          lastErrorCode: true,
          createdAt: true,
          updatedAt: true,
          attempts: {
            orderBy: [{ startedAt: "desc" }, { id: "desc" }],
            take: 100,
            select: {
              id: true,
              attemptNumber: true,
              workerId: true,
              status: true,
              startedAt: true,
              completedAt: true,
              durationMs: true,
              errorCode: true,
              errorClass: true,
              result: true,
            },
          },
        },
      });
      if (!job) {
        return sendApiError(reply, request.id, 404, "not_found", "Background job not found");
      }
      return reply.send({ job });
    },
  );

  app.post(
    "/organizations/:organizationId/jobs/:jobId/reprocess",
    {
      preHandler: [requireSession, createRateLimit(10, 60_000)],
      schema: {
        tags: ["Background jobs"],
        summary: "Reprocess an eligible failed background job",
        params: jobParamsSchema,
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        elevatedOrganizationRoles,
      );
      if (!member) return;
      const job = await server.prisma.persistentJob.findFirst({
        where: {
          id: request.params.jobId,
          organizationId: request.params.organizationId,
        },
        select: { id: true, status: true, maxAttempts: true, attemptCount: true },
      });
      if (
        !job ||
        !["FAILED", "DEAD_LETTER"].includes(job.status) ||
        job.attemptCount >= 20
      ) {
        return sendApiError(
          reply,
          request.id,
          job ? 409 : 404,
          job ? "job_not_reprocessable" : "not_found",
          job ? "This job is not eligible for controlled reprocessing" : "Background job not found",
        );
      }
      const updated = await server.prisma.persistentJob.updateMany({
        where: {
          id: job.id,
          organizationId: request.params.organizationId,
          status: job.status,
          attemptCount: job.attemptCount,
        },
        data: {
          status: "QUEUED",
          availableAt: new Date(),
          maxAttempts: Math.min(20, Math.max(job.maxAttempts, job.attemptCount + 3)),
          reprocessCount: { increment: 1 },
          completedAt: null,
          lastErrorCode: null,
        },
      });
      if (updated.count !== 1) {
        return sendApiError(reply, request.id, 409, "job_changed", "Background job state changed; reload and try again");
      }
      await server.prisma.$transaction((transaction) =>
        recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.organizationId,
          action: "background_job.reprocessed",
          resourceType: "persistent_job",
          resourceId: job.id,
          requestId: request.id,
          metadata: { attemptCount: job.attemptCount },
        }),
      );
      return reply.code(202).send({ status: "QUEUED" });
    },
  );

  app.post(
    "/organizations/:organizationId/jobs/:jobId/cancel",
    {
      preHandler: [requireSession, createRateLimit(20, 60_000)],
      schema: {
        tags: ["Background jobs"],
        summary: "Cancel a queued background job",
        params: jobParamsSchema,
      },
    },
    async (request, reply) => {
      const member = await requireOrganizationMember(
        request,
        reply,
        request.params.organizationId,
        projectWriteRoles,
      );
      if (!member) return;
      const updated = await server.prisma.persistentJob.updateMany({
        where: {
          id: request.params.jobId,
          organizationId: request.params.organizationId,
          status: { in: ["QUEUED", "RETRY_SCHEDULED"] },
        },
        data: {
          status: "CANCELLED",
          completedAt: new Date(),
          leaseOwner: null,
          leaseToken: null,
          leaseUntil: null,
        },
      });
      if (updated.count !== 1) {
        return sendApiError(reply, request.id, 409, "job_not_cancellable", "Only queued jobs can be cancelled");
      }
      await server.prisma.$transaction((transaction) =>
        recordAudit(transaction, {
          actorId: member.userId,
          organizationId: request.params.organizationId,
          action: "background_job.cancelled",
          resourceType: "persistent_job",
          resourceId: request.params.jobId,
          requestId: request.id,
        }),
      );
      return reply.code(204).send();
    },
  );
}
