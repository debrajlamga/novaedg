import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import {
  accessSync,
  constants,
  readFileSync,
} from "node:fs";
import {
  mkdir,
  open,
  readFile,
  readdir,
  rm,
} from "node:fs/promises";
import { isIP } from "node:net";
import { createServer as createHttpServer, request as httpRequest } from "node:http";
import type {
  IncomingHttpHeaders,
  IncomingMessage,
  Server,
  ServerResponse,
} from "node:http";
import { createServer as createHttpsServer, request as httpsRequest } from "node:https";
import { join } from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { z } from "zod";
import type { Prisma, PrismaClient } from "./generated/prisma/client.js";
import { createPrismaClient } from "./database.js";
import {
  claimNextPersistentJob,
  completePersistentJob,
  enqueuePersistentJob,
  failPersistentJob,
  parseQueueJobPayload,
  QueueExecutionError,
  recoverExpiredPersistentJobs,
  renewPersistentJobLease,
} from "./job-queue.js";
import {
  requireQueueWorkerAuthenticated,
  type QueueWorkerCredentials,
} from "./queue-worker-auth.js";
import { log } from "./logger.js";
import {
  NativeObjectStore,
  ObjectStoreError,
  type ObjectMetadata,
} from "./native-object-store.js";

const uuidPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const sha256Pattern = /^[a-f0-9]{64}$/u;
const maximumClockSkewMs = 60_000;
const maximumNonceCount = 100_000;
const metadataHeaderLimit = 16 * 1024;
const jsonBodyLimit = 16 * 1024;
const replicationJobSchema = z.object({
  version: z.literal(1),
  requestId: z.string().regex(uuidPattern),
  sourceNodeId: z.string().regex(uuidPattern),
  targetNodeId: z.string().regex(uuidPattern),
  organizationId: z.string().regex(uuidPattern),
  applicationId: z.string().regex(uuidPattern),
  objectId: z.string().regex(sha256Pattern),
  operation: z.enum(["PUT", "DELETE"]),
  generation: z.number().int().safe().min(0),
  fencingToken: z.number().int().safe().min(0),
  bodySha256: z.string().regex(sha256Pattern),
  bodyLength: z.number().int().safe().min(0),
  status: z.enum(["PENDING", "IN_PROGRESS", "ACKNOWLEDGED", "FAILED"]),
  attempts: z.number().int().safe().min(0),
  nextAttemptAt: z.number().int().safe().nonnegative(),
  lastErrorCode: z.string().max(80).nullable(),
  updatedAt: z.number().int().safe().positive(),
  acknowledgedAt: z.number().int().safe().positive().optional(),
  configurationVersion: z.number().int().positive().optional(),
  eligiblePeerNodeIds: z.array(z.string().regex(uuidPattern)).max(32).optional(),
}).strict();
const registrationSchema = z.object({
  nodeId: z.string().regex(uuidPattern),
  regionId: z.string().max(128).nullable(),
  protocolVersion: z.literal(1),
}).strict();
const replicationRequestSchema = z.object({
  targetNodeId: z.string().regex(uuidPattern),
  objectId: z.string().regex(sha256Pattern),
  operation: z.enum(["PUT", "DELETE"]).default("PUT"),
}).strict();
const ackSchema = z.object({
  requestId: z.string().regex(uuidPattern),
  sourceNodeId: z.string().regex(uuidPattern),
  targetNodeId: z.string().regex(uuidPattern),
  organizationId: z.string().regex(uuidPattern),
  applicationId: z.string().regex(uuidPattern),
  objectId: z.string().regex(sha256Pattern),
  generation: z.number().int().safe().min(0),
  fencingToken: z.number().int().safe().min(0),
  bodySha256: z.string().regex(sha256Pattern),
  bodyLength: z.number().int().safe().min(0),
  acknowledgedAt: z.number().int().safe().positive(),
}).strict();
const storageConfigSchema = z.object({
  version: z.number().int().positive().max(2_147_483_647),
  configurationHash: z.string().regex(sha256Pattern),
  replicationFactor: z.number().int().min(1).max(11),
  minimumReplicas: z.number().int().min(1).max(11),
  nodeMembership: z.array(z.string().regex(uuidPattern)).min(1).max(32),
}).strict();
type StorageConfiguration = z.infer<typeof storageConfigSchema>;

/**
 * Per-object tombstone tracking record (source node only). Pins the eligible
 * peer set and configuration version at DELETE time so garbage collection
 * never has to reconstruct eligibility from later configuration.
 */
const tombstoneTrackingSchema = z.object({
  version: z.literal(1),
  organizationId: z.string().regex(uuidPattern),
  applicationId: z.string().regex(uuidPattern),
  objectId: z.string().regex(sha256Pattern),
  generation: z.number().int().safe().min(0),
  fencingToken: z.number().int().safe().min(0),
  deletedAt: z.number().int().safe().positive(),
  eligiblePeerNodeIds: z.array(z.string().regex(uuidPattern)).max(32),
  configurationVersion: z.number().int().positive(),
  createdAt: z.number().int().safe().positive(),
}).strict();
type TombstoneTracking = z.infer<typeof tombstoneTrackingSchema>;

const tombstoneGcIntentSchema = z.object({
  version: z.literal(1),
  organizationId: z.string().regex(uuidPattern),
  applicationId: z.string().regex(uuidPattern),
  objectId: z.string().regex(sha256Pattern),
  generation: z.number().int().safe().min(0),
  fencingToken: z.number().int().safe().min(0),
  createdAt: z.number().int().safe().positive(),
}).strict();

/**
 * Persisted configuration-rollout transaction journal. Written before any
 * peer fan-out so a coordinator crash mid-rollout is auditable and can be
 * deterministically resumed or rolled back on restart.
 */
const configurationTransactionSchema = z.object({
  version: z.literal(1),
  phase: z.enum(["ATTEMPTING", "ROLLING_BACK"]),
  organizationId: z.string().regex(uuidPattern),
  applicationId: z.string().regex(uuidPattern),
  attempted: storageConfigSchema,
  previous: storageConfigSchema,
  rollback: storageConfigSchema.nullable(),
  createdAt: z.number().int().safe().positive(),
  updatedAt: z.number().int().safe().positive(),
}).strict();
type ConfigurationTransaction = z.infer<typeof configurationTransactionSchema>;

class PeerConfigurationRejectedError extends Error {
  constructor(
    readonly statusCode: number,
    readonly peerError: string,
  ) {
    super(
      `peer_configuration_rejected_${statusCode}${peerError ? `:${peerError}` : ""}`,
    );
    this.name = "PeerConfigurationRejectedError";
  }
}

function storageConfigurationCanonical(
  config: Omit<StorageConfiguration, "configurationHash">,
): string {
  return JSON.stringify({
    version: config.version,
    replicationFactor: config.replicationFactor,
    minimumReplicas: config.minimumReplicas,
    nodeMembership: [...config.nodeMembership].sort(),
  });
}

function withStorageConfigurationHash(
  config: Omit<StorageConfiguration, "configurationHash">,
): StorageConfiguration {
  return {
    ...config,
    nodeMembership: [...config.nodeMembership].sort(),
    configurationHash: createHash("sha256")
      .update(storageConfigurationCanonical(config))
      .digest("hex"),
  };
}

export interface StorageNodePeer {
  readonly nodeId: string;
  readonly endpoint: string;
  readonly credential: string;
  readonly organizationIds: readonly string[];
}

export interface NativeStorageNodeOptions {
  readonly nodeId: string;
  readonly regionId?: string;
  readonly host: string;
  readonly port: number;
  readonly directory: string;
  readonly maximumBytes: number;
  readonly maximumObjectBytes: number;
  readonly maximumReplicas: number;
  readonly minimumReplicaCount: number;
  readonly maximumRetries: number;
  readonly requestTimeoutMs: number;
  readonly peers: readonly StorageNodePeer[];
  readonly clientCredential: string;
  readonly clientOrganizationIds: readonly string[];
  readonly tls?: {
    readonly key: Buffer;
    readonly certificate: Buffer;
  };
  readonly databaseUrl?: string;
  readonly queueWorkerCredentials?: QueueWorkerCredentials;
  readonly queueLeaseDurationMs?: number;
  readonly allowHttpLoopbackForTests?: boolean;
  /** Grace after the last DELETE acknowledgement before tombstone GC. */
  readonly tombstoneGcGraceMs?: number;
  /** GC sweep interval; 0 disables the periodic collector. */
  readonly tombstoneGcIntervalMs?: number;
  readonly tombstoneGcBatchSize?: number;
  /** Retention for completed replication job records before pruning. */
  readonly jobRetentionMs?: number;
}

interface NodeIdentity {
  readonly nodeId: string;
  readonly regionId: string | null;
  readonly createdAt: number;
}

interface AuthenticatedRequest {
  readonly nodeId: string;
  readonly role: "peer" | "client";
  readonly credential: string;
  readonly organizationId: string;
  readonly applicationId: string;
  readonly metadataEncoded: string;
  readonly bodySha256: string;
  readonly contentLength: number;
  readonly replicationRequestId: string | null;
}

interface ReplicationAck {
  readonly requestId: string;
  readonly sourceNodeId: string;
  readonly targetNodeId: string;
  readonly organizationId: string;
  readonly applicationId: string;
  readonly objectId: string;
  readonly generation: number;
  readonly fencingToken: number;
  readonly bodySha256: string;
  readonly bodyLength: number;
  readonly acknowledgedAt: number;
}

function isLoopback(host: string): boolean {
  const normalized = host.replace(/^\[|\]$/gu, "").toLowerCase();
  return normalized === "localhost" ||
    normalized === "localhost.localdomain" ||
    (isIP(normalized) !== 0 &&
      (normalized === "127.0.0.1" || normalized === "::1"));
}

function isTestHttpNetworkHost(hostname: string, allowHttpLoopback: boolean): boolean {
  if (!allowHttpLoopback) return false;
  const normalized = hostname.toLowerCase();
  if (normalized === "0.0.0.0" || normalized === "::") return true;
  if (isIP(normalized) !== 0) {
    return (
      normalized.startsWith("10.") ||
      normalized.startsWith("127.") ||
      normalized.startsWith("172.16.") ||
      normalized.startsWith("172.17.") ||
      normalized.startsWith("172.18.") ||
      normalized.startsWith("172.19.") ||
      normalized.startsWith("172.20.") ||
      normalized.startsWith("172.21.") ||
      normalized.startsWith("172.22.") ||
      normalized.startsWith("172.23.") ||
      normalized.startsWith("172.24.") ||
      normalized.startsWith("172.25.") ||
      normalized.startsWith("172.26.") ||
      normalized.startsWith("172.27.") ||
      normalized.startsWith("172.28.") ||
      normalized.startsWith("172.29.") ||
      normalized.startsWith("172.30.") ||
      normalized.startsWith("172.31.") ||
      normalized.startsWith("192.168.")
    );
  }
  return /^[A-Za-z0-9][A-Za-z0-9.-]{0,251}$/u.test(normalized);
}

function validateEndpoint(
  endpoint: string,
  allowHttpLoopback: boolean,
): URL {
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    throw new Error("Storage-node peer endpoint is invalid");
  }
  if (
    (url.protocol !== "https:" &&
      !(allowHttpLoopback &&
        url.protocol === "http:" &&
        isTestHttpNetworkHost(url.hostname, allowHttpLoopback))) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    url.pathname !== "/"
  ) {
    throw new Error("Storage-node peers require verified HTTPS");
  }
  return url;
}

function digest(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function safeEqualHex(left: string, right: string): boolean {
  if (!sha256Pattern.test(left) || !sha256Pattern.test(right)) return false;
  return timingSafeEqual(Buffer.from(left, "hex"), Buffer.from(right, "hex"));
}

function canonicalRequest(input: {
  readonly method: string;
  readonly path: string;
  readonly sourceNodeId: string;
  readonly targetNodeId: string;
  readonly timestamp: string;
  readonly nonce: string;
  readonly organizationId: string;
  readonly applicationId: string;
  readonly contentLength: string;
  readonly bodySha256: string;
  readonly metadataEncoded: string;
  readonly replicationRequestId: string;
}): string {
  return [
    input.method.toUpperCase(),
    input.path,
    input.sourceNodeId,
    input.targetNodeId,
    input.timestamp,
    input.nonce,
    input.organizationId,
    input.applicationId,
    input.contentLength,
    input.bodySha256,
    input.metadataEncoded,
    input.replicationRequestId,
  ].join("\n");
}

export function createStorageNodeAuthHeaders(input: {
  readonly method: string;
  readonly path: string;
  readonly sourceNodeId: string;
  readonly targetNodeId: string;
  readonly credential: string;
  readonly organizationId: string;
  readonly applicationId: string;
  readonly contentLength?: number;
  readonly bodySha256?: string;
  readonly metadataEncoded?: string;
  readonly replicationRequestId?: string;
}): Record<string, string> {
  const timestamp = String(Date.now());
  const nonce = randomUUID();
  const contentLength = String(input.contentLength ?? 0);
  const bodySha256 = input.bodySha256 ?? digest(Buffer.alloc(0));
  const metadataEncoded = input.metadataEncoded ?? "";
  const replicationRequestId = input.replicationRequestId ?? "";
  const signature = createHmac("sha256", input.credential)
    .update(canonicalRequest({
      method: input.method,
      path: input.path,
      sourceNodeId: input.sourceNodeId,
      targetNodeId: input.targetNodeId,
      timestamp,
      nonce,
      organizationId: input.organizationId,
      applicationId: input.applicationId,
      contentLength,
      bodySha256,
      metadataEncoded,
      replicationRequestId,
    }))
    .digest("hex");
  return {
    "x-storage-node-id": input.sourceNodeId,
    "x-storage-target-node-id": input.targetNodeId,
    "x-storage-timestamp": timestamp,
    "x-storage-nonce": nonce,
    "x-storage-organization-id": input.organizationId,
    "x-storage-application-id": input.applicationId,
    "x-storage-content-length": contentLength,
    "x-storage-body-sha256": bodySha256,
    "x-storage-metadata": metadataEncoded,
    "x-storage-replication-request-id": replicationRequestId,
    "x-storage-signature": signature,
  };
}

function encodeMetadata(metadata: ObjectMetadata): string {
  return Buffer.from(JSON.stringify(metadata)).toString("base64url");
}

function decodeMetadata(encoded: string): ObjectMetadata {
  if (!encoded || encoded.length > metadataHeaderLimit) {
    throw new ObjectStoreError("Object metadata header is invalid", "INVALID_METADATA");
  }
  let value: unknown;
  try {
    value = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8")) as unknown;
  } catch {
    throw new ObjectStoreError("Object metadata cannot be decoded", "INVALID_METADATA");
  }
  return value as ObjectMetadata;
}

function sendJson(
  response: ServerResponse,
  statusCode: number,
  value: unknown,
  additionalHeaders: Record<string, string> = {},
): void {
  if (response.destroyed || response.headersSent) return;
  const body = Buffer.from(JSON.stringify(value));
  response.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "content-length": String(body.length),
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    ...additionalHeaders,
  });
  response.end(body);
}

function statusFor(error: unknown): number {
  if (error instanceof ObjectStoreError) {
    if (error.code === "NOT_FOUND") return 404;
    if (error.code === "STALE_GENERATION") return 409;
    if (error.code === "OBJECT_TOO_LARGE" || error.code === "STORAGE_LIMIT") return 413;
    if (error.code === "INTEGRITY_ERROR") return 422;
    return 400;
  }
  return 500;
}

export function errorCode(error: unknown): string {
  if (error instanceof ObjectStoreError) return error.code.toLowerCase();
  if (error instanceof Error && error.name === "AbortError") return "transfer_interrupted";
  if (
    error instanceof Error &&
    /^(?:replication_http_[1-5]\d{2}|source_generation_changed|replication_ack_invalid|peer_not_configured)$/u
      .test(error.message)
  ) {
    return error.message;
  }
  return "storage_operation_failed";
}

async function readJsonBody(
  request: IncomingMessage,
  maximumBytes = jsonBodyLimit,
): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let received = 0;
  for await (const chunk of request) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    received += buffer.length;
    if (received > maximumBytes) throw new ObjectStoreError("Request body exceeds its limit", "OBJECT_TOO_LARGE");
    chunks.push(buffer);
  }
  return Buffer.concat(chunks, received);
}

function parseJson(buffer: Buffer): unknown {
  try {
    return JSON.parse(buffer.toString("utf8")) as unknown;
  } catch {
    throw new ObjectStoreError("Request JSON is invalid", "INVALID_METADATA");
  }
}

function rawHeader(request: IncomingMessage, name: string): string {
  const value = request.headers[name];
  if (typeof value !== "string") {
    throw new ObjectStoreError("Required storage-node header is missing", "INVALID_METADATA");
  }
  return value;
}

export class NativeStorageNodeServer {
  readonly nodeId: string;
  readonly host: string;
  readonly port: number;
  readonly store: NativeObjectStore;

  private readonly options: NativeStorageNodeOptions;
  private readonly peers: ReadonlyMap<string, StorageNodePeer>;
  private readonly prisma: PrismaClient | null;
  private readonly queueWorkerCredentials: QueueWorkerCredentials | null;
  private readonly queueLeaseDurationMs: number;
  private readonly nonceDirectory: string;
  private readonly identityPath: string;
  private readonly inFlightJobs = new Set<string>();
  private readonly jobsById = new Map<string, z.infer<typeof replicationJobSchema>>();
  private server: Server | undefined;
  private identity: NodeIdentity | undefined;
  private recoveryTimer: NodeJS.Timeout | undefined;
  private registrationTimer: NodeJS.Timeout | undefined;
  private nonceCount = 0;
  private activeTransfers = 0;
  private closing = false;
  private databasePump: Promise<void> | null = null;
  private replicationSuccessCount = 0;
  private replicationFailureCount = 0;
  private integrityFailureCount = 0;
  private deletePropagationCount = 0;
  private recoveryOperationCount = 0;
  private lastReplicationLatencyMs = 0;
  private activeConfiguration!: StorageConfiguration;
  private configurationVersion = 1;
  private configurationHash = createHash("sha256").update("native-storage-v1").digest("hex");
  private configurationRolloutInProgress = false;
  private lastLegacyReconcileAt = 0;
  private legacyReconciliation: Promise<void> | null = null;
  private tombstoneGcTimer: NodeJS.Timeout | undefined;
  private tombstoneGcInProgress = false;
  private tombstoneGcCollectedCount = 0;
  private tombstoneGcFailureCount = 0;

  constructor(options: NativeStorageNodeOptions) {
    if (
      !uuidPattern.test(options.nodeId) ||
      !Number.isInteger(options.port) ||
      options.port < 0 ||
      options.port > 65_535 ||
      !options.host ||
      !options.directory.startsWith("/") ||
      !Number.isSafeInteger(options.maximumReplicas) ||
      options.maximumReplicas < 1 ||
      options.maximumReplicas > 11 ||
      !Number.isSafeInteger(options.minimumReplicaCount) ||
      options.minimumReplicaCount < 1 ||
      options.minimumReplicaCount > options.maximumReplicas ||
      !Number.isInteger(options.maximumRetries) ||
      options.maximumRetries < 1 ||
      options.maximumRetries > 10 ||
      !Number.isInteger(options.requestTimeoutMs) ||
      options.requestTimeoutMs < 100 ||
      options.requestTimeoutMs > 120_000 ||
      (options.databaseUrl && !options.queueWorkerCredentials) ||
      (!options.databaseUrl && options.queueWorkerCredentials) ||
      (options.queueLeaseDurationMs !== undefined &&
        (!Number.isInteger(options.queueLeaseDurationMs) ||
          options.queueLeaseDurationMs < 3_000 ||
          options.queueLeaseDurationMs > 300_000)) ||
      (options.tombstoneGcGraceMs !== undefined &&
        (!Number.isSafeInteger(options.tombstoneGcGraceMs) ||
          options.tombstoneGcGraceMs < 0 ||
          options.tombstoneGcGraceMs > 30 * 86_400_000)) ||
      (options.tombstoneGcIntervalMs !== undefined &&
        (!Number.isSafeInteger(options.tombstoneGcIntervalMs) ||
          options.tombstoneGcIntervalMs < 0 ||
          options.tombstoneGcIntervalMs > 86_400_000)) ||
      (options.tombstoneGcBatchSize !== undefined &&
        (!Number.isSafeInteger(options.tombstoneGcBatchSize) ||
          options.tombstoneGcBatchSize < 1 ||
          options.tombstoneGcBatchSize > 10_000)) ||
      (options.jobRetentionMs !== undefined &&
        (!Number.isSafeInteger(options.jobRetentionMs) ||
          options.jobRetentionMs < 0 ||
          options.jobRetentionMs > 30 * 86_400_000))
    ) {
      throw new Error("Native storage-node configuration is invalid");
    }
    if (
      !isLoopback(options.host) &&
      !options.tls &&
      !(options.allowHttpLoopbackForTests && options.host === "0.0.0.0")
    ) {
      throw new Error("Non-loopback storage nodes require TLS key and certificate");
    }
    if (!options.clientCredential || options.clientCredential.length < 32) {
      throw new Error("Storage-node client credential must contain at least 32 characters");
    }
    if (
      options.clientOrganizationIds.length === 0 ||
      options.clientOrganizationIds.some((id) => !uuidPattern.test(id))
    ) {
      throw new Error("Storage-node client tenant authorization is invalid");
    }
    const peers = new Map<string, StorageNodePeer>();
    for (const peer of options.peers) {
      if (
        !uuidPattern.test(peer.nodeId) ||
        peer.nodeId === options.nodeId ||
        peer.credential.length < 32 ||
        peer.organizationIds.length === 0 ||
        peer.organizationIds.some((id) => !uuidPattern.test(id)) ||
        peers.has(peer.nodeId)
      ) {
        throw new Error("Storage-node peer configuration is invalid");
      }
      validateEndpoint(
        peer.endpoint,
        options.allowHttpLoopbackForTests === true,
      );
      peers.set(peer.nodeId, peer);
    }
    if (options.maximumReplicas - 1 > peers.size) {
      throw new Error("Replication factor exceeds configured peer count");
    }
    this.options = options;
    this.prisma = options.databaseUrl
      ? createPrismaClient(options.databaseUrl, {
        max: 4,
        applicationName: `storage-node-${options.nodeId.slice(0, 8)}`,
      })
      : null;
    this.queueWorkerCredentials = options.queueWorkerCredentials ?? null;
    this.queueLeaseDurationMs = options.queueLeaseDurationMs ?? 30_000;
    this.nodeId = options.nodeId;
    this.host = options.host;
    this.port = options.port;
    this.peers = peers;
    this.activeConfiguration = withStorageConfigurationHash({
      version: 1,
      replicationFactor: options.maximumReplicas,
      minimumReplicas: options.minimumReplicaCount,
      nodeMembership: [this.nodeId, ...peers.keys()],
    });
    this.store = new NativeObjectStore({
      directory: options.directory,
      maximumBytes: options.maximumBytes,
      maximumObjectBytes: options.maximumObjectBytes,
    });
    this.nonceDirectory = join(options.directory, "replay");
    this.identityPath = join(options.directory, "node-identity.json");
  }

  private get tombstoneGcGraceMs(): number {
    return this.options.tombstoneGcGraceMs ?? 86_400_000;
  }

  private get tombstoneGcBatchSize(): number {
    return this.options.tombstoneGcBatchSize ?? 100;
  }

  private get configurationTransactionPath(): string {
    return join(this.options.directory, "storage-config-transaction.json");
  }

  private tombstoneTrackingPath(objectId: string): string {
    return join(this.options.directory, "tombstones", `${objectId}.json`);
  }

  private tombstoneGcIntentPath(objectId: string): string {
    return join(this.options.directory, "gc-intent", `${objectId}.json`);
  }

  async listen(): Promise<void> {
    await this.store.initialize();
    await mkdir(this.nonceDirectory, { recursive: true, mode: 0o700 });
    const persistedNonces = await readdir(this.nonceDirectory, { withFileTypes: true });
    this.nonceCount = persistedNonces.filter(
      (entry) => entry.isFile() && sha256Pattern.test(entry.name),
    ).length;
    await this.cleanupNonces();
    await this.loadOrCreateIdentity();
    await this.loadConfiguration();
    if (this.prisma && this.queueWorkerCredentials) {
      await requireQueueWorkerAuthenticated(this.prisma, this.queueWorkerCredentials);
    }
    await this.loadPendingJobs();
    this.server = this.options.tls
      ? createHttpsServer({
        key: this.options.tls.key,
        cert: this.options.tls.certificate,
        maxHeaderSize: 16 * 1024,
      }, (request, response) => {
        void this.handle(request, response);
      })
      : createHttpServer({ maxHeaderSize: 16 * 1024 }, (request, response) => {
        void this.handle(request, response);
      });
    this.server.headersTimeout = 10_000;
    this.server.requestTimeout = 120_000;
    this.server.keepAliveTimeout = 5_000;
    this.server.maxRequestsPerSocket = 100;
    await new Promise<void>((resolveListen, rejectListen) => {
      this.server?.once("error", rejectListen);
      this.server?.listen(this.port, this.host, () => {
        this.server?.removeListener("error", rejectListen);
        resolveListen();
      });
    });
    this.recoveryTimer = setInterval(() => {
      void this.processPendingJobs().catch((error: unknown) => {
        log("error", "Native storage replication recovery failed", {
          nodeId: this.nodeId,
          errorType: error instanceof Error ? error.name : "UnknownError",
        });
      });
    }, 500);
    this.recoveryTimer.unref();
    this.registrationTimer = setInterval(() => {
      void this.registerWithPeers();
    }, 5_000);
    this.registrationTimer.unref();
    void this.registerWithPeers();
    const gcIntervalMs = this.options.tombstoneGcIntervalMs ?? 3_600_000;
    if (gcIntervalMs > 0) {
      this.tombstoneGcTimer = setInterval(() => {
        void this.collectTombstones().catch((error: unknown) => {
          log("error", "Native tombstone garbage collection failed", {
            nodeId: this.nodeId,
            errorType: error instanceof Error ? error.name : "UnknownError",
          });
        });
      }, gcIntervalMs);
      this.tombstoneGcTimer.unref();
    }
    // Crash recovery must complete (or defer deterministically) before the
    // node reports readiness to its harness/operator.
    await this.recoverConfigurationTransaction();
    await this.recoverTombstoneGarbageCollection();
    await this.pruneAcknowledgedJobs(Date.now()).catch(() => undefined);
  }

  private get jobRetentionMs(): number {
    return this.options.jobRetentionMs ?? 604_800_000;
  }

  /**
   * Bounds replication-history growth: acknowledged job records (memory map
   * + mirror files) are pruned after the retention window. DELETE jobs are
   * kept while their tombstone tracking record exists, because GC
   * eligibility evaluation reads them as acknowledgement evidence.
   * FAILED jobs are retained for operator visibility and are not pruned.
   */
  private async pruneAcknowledgedJobs(now: number): Promise<void> {
    const retentionMs = this.jobRetentionMs;
    for (const [requestId, job] of [...this.jobsById.entries()]) {
      if (job.status !== "ACKNOWLEDGED") continue;
      if (now - job.updatedAt < retentionMs) continue;
      if (job.operation === "DELETE") {
        const tracking = await this.readTombstoneTracking(job.objectId).catch(() => null);
        if (tracking) continue;
      }
      this.jobsById.delete(requestId);
      await rm(
        join(this.options.directory, "replication-jobs", `${requestId}.json`),
        { force: true },
      ).catch(() => undefined);
    }
    // Files for jobs no longer in memory (e.g. loaded map evicted above on
    // a previous run) are pruned by filename scan at startup cadence.
    const directory = join(this.options.directory, "replication-jobs");
    let entries;
    try {
      entries = await readdir(directory, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
      const requestId = entry.name.slice(0, -5);
      if (!uuidPattern.test(requestId) || this.jobsById.has(requestId)) continue;
      const job = await this.readLegacyJob(requestId).catch(() => null);
      if (!job || job.status !== "ACKNOWLEDGED") continue;
      if (now - job.updatedAt < retentionMs) {
        this.jobsById.delete(requestId);
        continue;
      }
      if (job.operation === "DELETE") {
        const tracking = await this.readTombstoneTracking(job.objectId).catch(() => null);
        if (tracking) {
          this.jobsById.delete(requestId);
          continue;
        }
      }
      this.jobsById.delete(requestId);
      await rm(join(directory, entry.name), { force: true }).catch(() => undefined);
    }
  }

  async close(): Promise<void> {
    if (this.closing) return;
    this.closing = true;
    if (this.recoveryTimer) clearInterval(this.recoveryTimer);
    if (this.registrationTimer) clearInterval(this.registrationTimer);
    if (this.tombstoneGcTimer) clearInterval(this.tombstoneGcTimer);
    const server = this.server;
    this.server = undefined;
    if (server?.listening) {
      await new Promise<void>((resolveClose, rejectClose) => {
        server.close((error) => error ? rejectClose(error) : resolveClose());
        server.closeAllConnections();
      });
    }
    await this.store.close();
    if (this.prisma) await this.prisma.$disconnect();
  }

  address(): ReturnType<Server["address"]> {
    return this.server?.address() ?? null;
  }

  private async loadOrCreateIdentity(): Promise<void> {
    try {
      const current = JSON.parse(await readFile(this.identityPath, "utf8")) as unknown;
      const identity = z.object({
        nodeId: z.string().regex(uuidPattern),
        regionId: z.string().max(128).nullable(),
        createdAt: z.number().int().positive(),
      }).strict().parse(current);
      if (
        identity.nodeId !== this.nodeId ||
        identity.regionId !== (this.options.regionId ?? null)
      ) {
        throw new Error("Persistent storage-node identity does not match configuration");
      }
      this.identity = identity;
      return;
    } catch (error) {
      if (
        error !== null &&
        typeof error === "object" &&
        "code" in error &&
        error.code !== "ENOENT"
      ) throw error;
    }
    const identity: NodeIdentity = {
      nodeId: this.nodeId,
      regionId: this.options.regionId ?? null,
      createdAt: Date.now(),
    };
    const temporaryPath = `${this.identityPath}.${randomUUID()}.tmp`;
    const handle = await open(
      temporaryPath,
      constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW,
      0o600,
    );
    try {
      await handle.writeFile(JSON.stringify(identity));
      await handle.sync();
    } finally {
      await handle.close();
    }
    await import("node:fs/promises").then((fs) => fs.rename(temporaryPath, this.identityPath));
    this.identity = identity;
  }

  private async handle(
    request: IncomingMessage,
    response: ServerResponse,
  ): Promise<void> {
    try {
      const url = new URL(request.url ?? "/", "http://storage-node.invalid");
      if (url.search || url.hash) {
        sendJson(response, 400, { error: "invalid_request_target" });
        return;
      }
      const auth = await this.authenticate(request, url.pathname);
      if (!auth) {
        sendJson(response, 401, { error: "authentication_failed" });
        return;
      }
      if (request.method === "GET" && url.pathname === "/v1/health") {
        try {
          accessSync(join(this.options.directory, "objects"), constants.W_OK);
        } catch {
          sendJson(response, 503, { status: "unhealthy", reason: "storage_not_writable" });
          return;
        }
        sendJson(response, 200, { status: this.closing ? "draining" : "healthy" });
        return;
      }
      if (request.method === "GET" && url.pathname === "/v1/metrics") {
        await this.metrics(response);
        return;
      }
      if (request.method === "POST" && url.pathname === "/v1/config") {
        await this.applyConfiguration(request, response, auth);
        return;
      }
      if (request.method === "POST" && url.pathname === "/v1/config/apply") {
        await this.applyPeerConfiguration(request, response, auth);
        return;
      }
      if (request.method === "GET" && url.pathname === "/v1/config") {
        if (auth.role !== "peer") {
          sendJson(response, 403, { error: "peer_configuration_required" });
          return;
        }
        sendJson(response, 200, {
          ...this.activeConfiguration,
          activeMember: this.activeConfiguration.nodeMembership.includes(this.nodeId),
        });
        return;
      }
      if (request.method === "GET" && url.pathname === "/v1/identity") {
        sendJson(response, 200, this.identity);
        return;
      }
      if (request.method === "POST" && url.pathname === "/v1/register") {
        await this.registerPeer(request, response, auth);
        return;
      }
      if (request.method === "POST" && url.pathname === "/v1/objects") {
        await this.receiveClientObject(request, response, auth);
        return;
      }
      if (request.method === "GET" && url.pathname.startsWith("/v1/objects/list/")) {
        await this.listStoredObjects(request, response, auth, url);
        return;
      }
      if (request.method === "POST" && url.pathname === "/v1/replications") {
        await this.createReplication(request, response, auth);
        return;
      }
      const objectMatch = /^\/v1\/objects\/([0-9a-f-]{36})\/([0-9a-f-]{36})\/([a-f0-9]{64})(?:\/(verify))?$/u.exec(url.pathname);
      if (objectMatch) {
        const [, organizationId, applicationId, objectId, verifyAction] = objectMatch;
        if (!organizationId || !applicationId || !objectId) {
          sendJson(response, 404, { error: "not_found" });
          return;
        }
        if (request.method === "PUT" && !verifyAction) {
          await this.receiveReplica(request, response, auth, organizationId, applicationId, objectId);
          return;
        }
        if (
          request.method === "DELETE" &&
          !verifyAction &&
          auth.role === "peer" &&
          auth.replicationRequestId
        ) {
          await this.receiveReplica(request, response, auth, organizationId, applicationId, objectId);
          return;
        }
        if (request.method === "GET" && verifyAction === "verify") {
          await this.verifyObject(response, auth, organizationId, applicationId, objectId);
          return;
        }
        if (request.method === "GET" && !verifyAction) {
          await this.retrieveObject(response, auth, organizationId, applicationId, objectId);
          return;
        }
        if (request.method === "DELETE" && !verifyAction) {
          await this.deleteObject(request, response, auth, organizationId, applicationId, objectId);
          return;
        }
      }
      const replicationMatch = /^\/v1\/replications\/([0-9a-f-]{36})(?:\/ack)?$/u.exec(url.pathname);
      if (replicationMatch?.[1]) {
        const isAck = url.pathname.endsWith("/ack");
        if (request.method === "GET" && !isAck) {
          await this.getReplicationStatus(response, auth, replicationMatch[1]);
          return;
        }
        if (request.method === "POST" && isAck) {
          await this.acceptAcknowledgement(request, response, auth, replicationMatch[1]);
          return;
        }
      }
      sendJson(response, 404, { error: "not_found" });
    } catch (error) {
      sendJson(response, statusFor(error), { error: errorCode(error) });
    }
  }

  private async authenticate(
    request: IncomingMessage,
    requestPath: string,
  ): Promise<AuthenticatedRequest | null> {
    const sourceNodeId = rawHeader(request, "x-storage-node-id");
    const targetNodeId = rawHeader(request, "x-storage-target-node-id");
    const timestamp = rawHeader(request, "x-storage-timestamp");
    const nonce = rawHeader(request, "x-storage-nonce");
    const organizationId = rawHeader(request, "x-storage-organization-id");
    const applicationId = rawHeader(request, "x-storage-application-id");
    const contentLengthText = rawHeader(request, "x-storage-content-length");
    const bodySha256 = rawHeader(request, "x-storage-body-sha256");
    const metadataEncoded = rawHeader(request, "x-storage-metadata");
    const signature = rawHeader(request, "x-storage-signature");
    const rawReplicationRequestId = request.headers["x-storage-replication-request-id"];
    if (Array.isArray(rawReplicationRequestId)) return null;
    const replicationRequestId = rawReplicationRequestId ?? "";
    if (
      targetNodeId !== this.nodeId ||
      !uuidPattern.test(organizationId) ||
      !uuidPattern.test(applicationId) ||
      !uuidPattern.test(nonce) ||
      !/^[0-9]{13}$/u.test(timestamp) ||
      !/^(?:0|[1-9][0-9]*)$/u.test(contentLengthText) ||
      !sha256Pattern.test(bodySha256) ||
      (metadataEncoded && metadataEncoded.length > metadataHeaderLimit) ||
      (replicationRequestId !== "" && !uuidPattern.test(replicationRequestId)) ||
      !sha256Pattern.test(signature) ||
      Math.abs(Date.now() - Number(timestamp)) > maximumClockSkewMs
    ) {
      return null;
    }
    const contentLength = Number(contentLengthText);
    if (!Number.isSafeInteger(contentLength)) return null;
    const peer = this.peers.get(sourceNodeId);
    const role = sourceNodeId === "client" ? "client" : "peer";
    const credential = role === "client" ? this.options.clientCredential : peer?.credential;
    const allowedOrganizations = role === "client"
      ? this.options.clientOrganizationIds
      : peer?.organizationIds;
    if (
      !credential ||
      !allowedOrganizations?.includes(organizationId) ||
      (role === "client" && request.method !== "POST" && request.method !== "GET" && request.method !== "DELETE") ||
      (role === "peer" && !peer)
    ) {
      return null;
    }
    const expected = createHmac("sha256", credential)
      .update(canonicalRequest({
        method: request.method ?? "",
        path: requestPath,
        sourceNodeId,
        targetNodeId,
        timestamp,
        nonce,
        organizationId,
        applicationId,
        contentLength: contentLengthText,
        bodySha256,
        metadataEncoded,
        replicationRequestId,
      }))
      .digest("hex");
    if (!safeEqualHex(expected, signature)) return null;
    this.assertNoBodyTransferEncoding(request);
    this.assertHttpContentLength(request, contentLength);
    const requestBodyPath = request.url ?? requestPath;
    if (requestBodyPath !== requestPath) {
      // The signed target is the canonical pathname; query-bearing requests are rejected.
      return null;
    }
    const replayId = digest(`${sourceNodeId}\0${nonce}`);
    if (!(await this.recordNonce(replayId, Number(timestamp)))) return null;
    return {
      nodeId: sourceNodeId,
      role,
      credential,
      organizationId,
      applicationId,
      metadataEncoded,
      bodySha256,
      contentLength,
      replicationRequestId: replicationRequestId || null,
    };
  }

  private async recordNonce(replayId: string, timestamp: number): Promise<boolean> {
    const path = join(this.nonceDirectory, replayId);
    try {
      const handle = await open(
        path,
        constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW,
        0o600,
      );
      try {
        await handle.writeFile(String(timestamp));
        await handle.sync();
      } finally {
        await handle.close();
      }
      this.nonceCount += 1;
      if (this.nonceCount > maximumNonceCount) {
        await rm(path, { force: true });
        this.nonceCount -= 1;
        return false;
      }
      if (this.nonceCount % 256 === 0) void this.cleanupNonces();
      return true;
    } catch (error) {
      if (
        error !== null &&
        typeof error === "object" &&
        "code" in error &&
        error.code === "EEXIST"
      ) return false;
      throw error;
    }
  }

  private async cleanupNonces(): Promise<void> {
    const entries = await readdir(this.nonceDirectory, { withFileTypes: true });
    const cutoff = Date.now() - maximumClockSkewMs * 2;
    let inspected = 0;
    for (const entry of entries) {
      if (!entry.isFile() || !sha256Pattern.test(entry.name) || inspected >= 2_000) continue;
      inspected += 1;
      const path = join(this.nonceDirectory, entry.name);
      const value = Number(await readFile(path, "utf8").catch(() => "0"));
      if (value < cutoff) {
        await rm(path, { force: true });
        this.nonceCount = Math.max(0, this.nonceCount - 1);
      }
    }
  }

  private async registerPeer(
    request: IncomingMessage,
    response: ServerResponse,
    auth: AuthenticatedRequest,
  ): Promise<void> {
    if (auth.role !== "peer" || auth.nodeId === this.nodeId) {
      sendJson(response, 403, { error: "peer_registration_required" });
      return;
    }
    this.assertNoBodyTransferEncoding(request);
    this.assertHttpContentLength(request, auth.contentLength);
    const body = await readJsonBody(request);
    this.verifySignedBody(auth, body);
    const parsed = registrationSchema.safeParse(parseJson(body));
    if (!parsed.success || parsed.data.nodeId !== auth.nodeId) {
      sendJson(response, 400, { error: "invalid_registration" });
      return;
    }
    const peer = this.peers.get(auth.nodeId);
    if (
      !peer ||
      !this.activeConfiguration.nodeMembership.includes(auth.nodeId)
    ) {
      sendJson(response, 403, { error: "peer_not_authorized" });
      return;
    }
    const path = join(this.options.directory, "registrations", `${auth.nodeId}.json`);
    await this.atomicWrite(path, JSON.stringify({
      ...parsed.data,
      registeredAt: Date.now(),
    }));
    sendJson(response, 201, { registered: true, nodeId: auth.nodeId });
  }

  private async receiveClientObject(
    request: IncomingMessage,
    response: ServerResponse,
    auth: AuthenticatedRequest,
  ): Promise<void> {
    if (auth.role !== "client") {
      sendJson(response, 403, { error: "client_upload_required" });
      return;
    }
    if (
      this.configurationRolloutInProgress ||
      !this.activeConfiguration.nodeMembership.includes(this.nodeId)
    ) {
      sendJson(response, 503, { error: "configuration_rollout_in_progress" });
      return;
    }
    const metadata = decodeMetadata(auth.metadataEncoded);
    if (
      metadata.organizationId !== auth.organizationId ||
      metadata.applicationId !== auth.applicationId ||
      metadata.bodyLength !== auth.contentLength ||
      metadata.bodySha256 !== auth.bodySha256 ||
      metadata.state !== "STORED"
    ) {
      sendJson(response, 400, { error: "metadata_scope_mismatch" });
      return;
    }
    this.assertNoBodyTransferEncoding(request);
    this.assertHttpContentLength(request, auth.contentLength);
    this.beginTransfer();
    try {
      await this.store.putStream(metadata, request);
      const jobs = await this.enqueueReplicationJobs(metadata, "PUT");
      const outcomes = await Promise.all(jobs.map((job) => this.processJob(job.requestId)));
      const acknowledged = outcomes.filter(Boolean).length;
      const replicaCount = 1 + acknowledged;
      const durable = replicaCount >= this.activeConfiguration.minimumReplicas;
      sendJson(response, durable ? 201 : 202, {
        metadata,
        replicaCount,
        minimumReplicaCount: this.activeConfiguration.minimumReplicas,
        configurationVersion: this.activeConfiguration.version,
        configurationHash: this.activeConfiguration.configurationHash,
        durability: durable ? "DURABLE" : "DEGRADED",
      });
    } finally {
      this.activeTransfers -= 1;
    }
  }

  private async receiveReplica(
    request: IncomingMessage,
    response: ServerResponse,
    auth: AuthenticatedRequest,
    organizationId: string,
    applicationId: string,
    objectId: string,
  ): Promise<void> {
    if (
      auth.role !== "peer" ||
      !auth.replicationRequestId ||
      auth.organizationId !== organizationId ||
      auth.applicationId !== applicationId ||
      !this.activeConfiguration.nodeMembership.includes(this.nodeId) ||
      !this.activeConfiguration.nodeMembership.includes(auth.nodeId)
    ) {
      sendJson(response, 403, { error: "replication_peer_required" });
      return;
    }
    const registered = await this.isPeerRegistered(auth.nodeId);
    if (!registered) {
      sendJson(response, 403, { error: "peer_registration_required" });
      return;
    }
    const metadata = decodeMetadata(auth.metadataEncoded);
    if (
      metadata.objectId !== objectId ||
      metadata.organizationId !== organizationId ||
      metadata.applicationId !== applicationId ||
      metadata.bodyLength !== auth.contentLength ||
      metadata.bodySha256 !== auth.bodySha256 ||
      (request.method === "PUT" && metadata.state !== "STORED")
    ) {
      sendJson(response, 400, { error: "metadata_scope_mismatch" });
      return;
    }
    this.assertNoBodyTransferEncoding(request);
    this.assertHttpContentLength(request, auth.contentLength);
    this.beginTransfer();
    try {
      if (request.method === "DELETE") {
        if (auth.contentLength !== 0) {
          sendJson(response, 400, { error: "delete_body_not_empty" });
          return;
        }
        await this.store.tombstone(metadata);
        this.deletePropagationCount += 1;
      } else {
        await this.store.putStream(metadata, request);
      }
      const ack: ReplicationAck = {
        requestId: auth.replicationRequestId,
        sourceNodeId: auth.nodeId,
        targetNodeId: this.nodeId,
        organizationId,
        applicationId,
        objectId,
        generation: metadata.generation,
        fencingToken: metadata.fencingToken,
        bodySha256: metadata.bodySha256,
        bodyLength: metadata.bodyLength,
        acknowledgedAt: Date.now(),
      };
      await this.atomicWrite(
        join(this.options.directory, "acknowledgements", `${ack.requestId}.json`),
        JSON.stringify(ack),
      );
      const ackBody = JSON.stringify(ack);
      const ackSignature = createHmac("sha256", auth.credential)
        .update(`replication-ack\n${ackBody}`)
        .digest("hex");
      sendJson(response, 200, ack, { "x-storage-ack-signature": ackSignature });
    } finally {
      this.activeTransfers -= 1;
    }
  }

  private async retrieveObject(
    response: ServerResponse,
    auth: AuthenticatedRequest,
    organizationId: string,
    applicationId: string,
    objectId: string,
  ): Promise<void> {
    this.assertAuthorizedScope(auth, organizationId, applicationId);
    const { metadata, body } = await this.store.openVerifiedBody(
      organizationId,
      applicationId,
      objectId,
    );
    response.writeHead(200, {
      "content-type": "application/octet-stream",
      "content-length": String(metadata.bodyLength),
      "x-storage-metadata": encodeMetadata(metadata),
      "x-storage-body-sha256": metadata.bodySha256,
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    });
    await pipeline(body, response);
  }

  /**
   * Bounded metadata listing for replica orphan reconciliation
   * (prompt 05). Peer-authenticated only; returns STORED object
   * metadata (never bodies) with cursor pagination so the control
   * plane can compare against replication tasks without trusting
   * replica-reported hashes for content.
   */
  private async listStoredObjects(
    _request: IncomingMessage,
    response: ServerResponse,
    auth: AuthenticatedRequest,
    url: URL,
  ): Promise<void> {
    if (auth.role !== "peer") {
      sendJson(response, 403, { error: "peer_required" });
      return;
    }
    // Path-based cursor: the signed canonical request covers only the
    // pathname, so query parameters cannot carry pagination state.
    const limit = 1_000;
    const cursorSegment = url.pathname.slice("/v1/objects/list/".length);
    const cursor = cursorSegment === "start" ? "" : decodeURIComponent(cursorSegment);
    const all = await this.store.listCurrentMetadata();
    const stored = all.filter((metadata) => metadata.state === "STORED");
    const afterCursor = cursor
      ? stored.filter((metadata) => metadata.objectId > cursor)
      : stored;
    const page = afterCursor.slice(0, limit);
    const nextCursor = afterCursor.length > limit && page.length > 0
      ? page[page.length - 1]!.objectId
      : null;
    sendJson(response, 200, {
      objects: page.map((metadata) => ({
        objectId: metadata.objectId,
        organizationId: metadata.organizationId,
        applicationId: metadata.applicationId,
        generation: metadata.generation,
        fencingToken: metadata.fencingToken,
        bodyLength: metadata.bodyLength,
        bodySha256: metadata.bodySha256,
        state: metadata.state,
      })),
      nextCursor,
      total: stored.length,
    });
  }

  private async verifyObject(
    response: ServerResponse,
    auth: AuthenticatedRequest,
    organizationId: string,
    applicationId: string,
    objectId: string,
  ): Promise<void> {
    this.assertAuthorizedScope(auth, organizationId, applicationId);
    const metadata = await this.store.verify(organizationId, applicationId, objectId);
    sendJson(response, 200, {
      objectId,
      generation: metadata.generation,
      fencingToken: metadata.fencingToken,
      bodyLength: metadata.bodyLength,
      bodySha256: metadata.bodySha256,
      valid: true,
    });
  }

  private async deleteObject(
    request: IncomingMessage,
    response: ServerResponse,
    auth: AuthenticatedRequest,
    organizationId: string,
    applicationId: string,
    objectId: string,
  ): Promise<void> {
    this.assertAuthorizedScope(auth, organizationId, applicationId);
    this.assertNoBodyTransferEncoding(request);
    this.assertHttpContentLength(request, 0);
    const metadata = decodeMetadata(auth.metadataEncoded);
    if (
      metadata.objectId !== objectId ||
      metadata.organizationId !== organizationId ||
      metadata.applicationId !== applicationId ||
      metadata.state !== "DELETED" ||
      metadata.bodyLength !== 0 ||
      auth.contentLength !== 0
    ) {
      sendJson(response, 400, { error: "invalid_tombstone" });
      return;
    }

    const storedTombstone = await this.store.tombstone(metadata);
    // Pin GC tracking BEFORE enqueueing: a crash after enqueue but before
    // tracking would strand the tombstone forever (safe-side, but a leak).
    // Tracking first means the worst case is a fully tracked tombstone
    // whose jobs were never created — evaluation then blocks on the missing
    // job evidence, which is fail-closed.
    const eligiblePeers = this.selectReplicationPeers(storedTombstone);
    await this.writeTombstoneTracking(
      storedTombstone,
      eligiblePeers.map((peer) => peer.nodeId),
    );
    const jobs = await this.enqueueReplicationJobs(storedTombstone, "DELETE", eligiblePeers);
    void Promise.all(jobs.map((job) => this.processJob(job.requestId))).catch((error: unknown) => {
      log("error", "Native storage delete propagation could not be scheduled", {
        nodeId: this.nodeId,
        errorType: error instanceof Error ? error.name : "UnknownError",
      });
    });
    sendJson(response, 202, {
      objectId,
      generation: metadata.generation,
      status: jobs.length > 0 ? "DELETE_PROPAGATING" : "DELETED",
    });
  }

  private async createReplication(
    request: IncomingMessage,
    response: ServerResponse,
    auth: AuthenticatedRequest,
  ): Promise<void> {
    this.assertNoBodyTransferEncoding(request);
    this.assertHttpContentLength(request, auth.contentLength);
    const body = await readJsonBody(request);
    this.verifySignedBody(auth, body);
    const parsed = replicationRequestSchema.safeParse(parseJson(body));
    if (!parsed.success) {
      sendJson(response, 400, { error: "invalid_replication_request" });
      return;
    }
    const metadata = await this.store.currentMetadata(
      auth.organizationId,
      auth.applicationId,
      parsed.data.objectId,
    );
    if (!metadata || (parsed.data.operation === "PUT" && metadata.state !== "STORED")) {
      sendJson(response, 404, { error: "source_object_not_found" });
      return;
    }
    if (parsed.data.operation === "DELETE" && metadata.state !== "DELETED") {
      sendJson(response, 409, { error: "source_tombstone_required" });
      return;
    }
    const peer = this.peers.get(parsed.data.targetNodeId);
    if (
      !peer ||
      !this.activeConfiguration.nodeMembership.includes(this.nodeId) ||
      !this.activeConfiguration.nodeMembership.includes(peer.nodeId) ||
      !peer.organizationIds.includes(auth.organizationId) ||
      (auth.role === "peer" &&
        (!this.activeConfiguration.nodeMembership.includes(auth.nodeId) ||
          !this.peers.get(auth.nodeId)?.organizationIds.includes(auth.organizationId)))
    ) {
      sendJson(response, 403, { error: "replication_target_not_authorized" });
      return;
    }
    const job = await this.createJob(metadata, peer, parsed.data.operation);
    const acknowledged = await this.processJob(job.requestId);
    const current = this.jobsById.get(job.requestId) ?? job;
    const replicaCount = 1 + (acknowledged ? 1 : 0);
    const durable = replicaCount >= this.activeConfiguration.minimumReplicas;
    sendJson(response, durable ? 201 : 202, {
      ...current,
      replicaCount,
      minimumReplicaCount: this.activeConfiguration.minimumReplicas,
      configurationVersion: this.activeConfiguration.version,
      configurationHash: this.activeConfiguration.configurationHash,
      durability: durable ? "DURABLE" : "DEGRADED",
    });
  }

  private async getReplicationStatus(
    response: ServerResponse,
    auth: AuthenticatedRequest,
    requestId: string,
  ): Promise<void> {
    const job = this.prisma
      ? await this.readJob(requestId)
      : this.jobsById.get(requestId) ?? await this.readJob(requestId);
    if (
      !job ||
      job.organizationId !== auth.organizationId ||
      job.applicationId !== auth.applicationId
    ) {
      sendJson(response, 404, { error: "replication_not_found" });
      return;
    }
    const replicaCount = job.status === "ACKNOWLEDGED" ? 2 : 1;
    const durable = replicaCount >= this.activeConfiguration.minimumReplicas;
    sendJson(response, 200, {
      ...job,
      replicaCount,
      minimumReplicaCount: this.activeConfiguration.minimumReplicas,
      configurationVersion: this.activeConfiguration.version,
      configurationHash: this.activeConfiguration.configurationHash,
      durability: durable ? "DURABLE" : "DEGRADED",
    });
  }

  private async acceptAcknowledgement(
    request: IncomingMessage,
    response: ServerResponse,
    auth: AuthenticatedRequest,
    requestId: string,
  ): Promise<void> {
    if (auth.role !== "peer") {
      sendJson(response, 403, { error: "peer_acknowledgement_required" });
      return;
    }
    this.assertNoBodyTransferEncoding(request);
    this.assertHttpContentLength(request, auth.contentLength);
    const body = await readJsonBody(request);
    this.verifySignedBody(auth, body);
    const parsed = ackSchema.safeParse(parseJson(body));
    const job = this.prisma
      ? await this.readJob(requestId)
      : this.jobsById.get(requestId) ?? await this.readJob(requestId);
    if (
      !parsed.success ||
      !job ||
      parsed.data.requestId !== requestId ||
      parsed.data.sourceNodeId !== this.nodeId ||
      parsed.data.targetNodeId !== auth.nodeId ||
      parsed.data.organizationId !== auth.organizationId ||
      parsed.data.applicationId !== auth.applicationId ||
      parsed.data.organizationId !== job.organizationId ||
      parsed.data.applicationId !== job.applicationId ||
      job.targetNodeId !== auth.nodeId ||
      job.objectId !== parsed.data.objectId ||
      job.generation !== parsed.data.generation ||
      job.fencingToken !== parsed.data.fencingToken ||
      job.bodySha256 !== parsed.data.bodySha256 ||
      job.bodyLength !== parsed.data.bodyLength
    ) {
      sendJson(response, 409, { error: "replication_acknowledgement_mismatch" });
      return;
    }
    if (this.prisma) {
      if (job.status === "ACKNOWLEDGED") {
        sendJson(response, 200, { acknowledged: true, requestId });
        return;
      }
      sendJson(response, 202, {
        acknowledged: false,
        requestId,
        status: "pending_worker_verification",
      });
      return;
    }
    const acknowledgedAt = Date.now();
    const updated = {
      ...job,
      status: "ACKNOWLEDGED" as const,
      lastErrorCode: null,
      updatedAt: acknowledgedAt,
      acknowledgedAt,
    };
    await this.saveJob(updated);
    sendJson(response, 200, { acknowledged: true, requestId });
  }

  private deterministicReplicationRequestId(
    sourceNodeId: string,
    targetNodeId: string,
    objectId: string,
    generation: number,
    fencingToken: number,
    operation: "PUT" | "DELETE",
  ): string {
    const identity = [
      sourceNodeId,
      targetNodeId,
      objectId,
      generation,
      fencingToken,
      operation,
    ].join("\0");
    const digestHex = createHash("sha256").update(identity).digest("hex").slice(0, 32);
    return `${digestHex.slice(0, 8)}-${digestHex.slice(8, 12)}-4${digestHex.slice(13, 16)}-8${digestHex.slice(17, 20)}-${digestHex.slice(20, 32)}`;
  }

  private selectReplicationPeers(metadata: ObjectMetadata): StorageNodePeer[] {
    return [...this.peers.values()]
      .filter((peer) => this.activeConfiguration.nodeMembership.includes(peer.nodeId))
      .filter((peer) => peer.organizationIds.includes(metadata.organizationId))
      .slice(0, this.activeConfiguration.replicationFactor - 1);
  }

  private async enqueueReplicationJobs(
    metadata: ObjectMetadata,
    operation: "PUT" | "DELETE",
    preselectedPeers?: readonly StorageNodePeer[],
  ): Promise<z.infer<typeof replicationJobSchema>[]> {
    const peers = preselectedPeers ?? this.selectReplicationPeers(metadata);
    const eligiblePeerNodeIds = peers.map((peer) => peer.nodeId);
    const jobs: z.infer<typeof replicationJobSchema>[] = [];
    for (const peer of peers) {
      jobs.push(await this.createJob(metadata, peer, operation, eligiblePeerNodeIds));
    }
    return jobs;
  }

  private async createJob(
    metadata: ObjectMetadata,
    peer: StorageNodePeer,
    operation: "PUT" | "DELETE",
    eligiblePeerNodeIds: readonly string[] = [peer.nodeId],
  ): Promise<z.infer<typeof replicationJobSchema>> {
    const uuid = this.deterministicReplicationRequestId(
      this.nodeId,
      peer.nodeId,
      metadata.objectId,
      metadata.generation,
      metadata.fencingToken,
      operation,
    );
    const localCurrent = this.jobsById.get(uuid) ?? await this.readLegacyJob(uuid);
    const job = replicationJobSchema.parse({
      version: 1,
      requestId: uuid,
      sourceNodeId: this.nodeId,
      targetNodeId: peer.nodeId,
      organizationId: metadata.organizationId,
      applicationId: metadata.applicationId,
      objectId: metadata.objectId,
      operation,
      generation: metadata.generation,
      fencingToken: metadata.fencingToken,
      bodySha256: metadata.bodySha256,
      bodyLength: metadata.bodyLength,
      status: "PENDING",
      attempts: 0,
      nextAttemptAt: Date.now(),
      lastErrorCode: null,
      updatedAt: Date.now(),
      configurationVersion: this.activeConfiguration.version,
      eligiblePeerNodeIds: [...eligiblePeerNodeIds],
    });
    if (this.prisma && this.queueWorkerCredentials) {
      if (!localCurrent) await this.saveJob(job);
      const persisted = await enqueuePersistentJob(this.prisma, {
        organizationId: metadata.organizationId,
        jobType: "NATIVE_STORAGE_REPLICATION",
        payload: {
          version: 1,
          requestId: uuid,
          sourceNodeId: this.nodeId,
          targetNodeId: peer.nodeId,
          organizationId: metadata.organizationId,
          applicationId: metadata.applicationId,
          objectId: metadata.objectId,
          operation,
          generation: metadata.generation,
          fencingToken: metadata.fencingToken,
          bodySha256: metadata.bodySha256,
          bodyLength: metadata.bodyLength,
          configurationVersion: this.activeConfiguration.version,
          eligiblePeerNodeIds: [...eligiblePeerNodeIds],
        },
        idempotencyKey: `native-storage:${uuid}`,
        maxAttempts: this.options.maximumRetries,
        workerCredentials: this.queueWorkerCredentials,
      });
      const runtimeJob = this.toRuntimeJob(persisted.job);
      await this.saveJob(runtimeJob);
      return runtimeJob;
    }
    if (localCurrent) return localCurrent;
    await this.saveJob(job);
    return job;
  }

  private async processPendingJobs(): Promise<void> {
    if (this.prisma && this.queueWorkerCredentials) {
      await this.reconcileLegacyJobs();
      await this.processDatabaseJobs();
      return;
    }
    for (const job of this.jobsById.values()) {
      if (
        (job.status === "PENDING" || job.status === "FAILED") &&
        job.attempts < this.options.maximumRetries &&
        job.nextAttemptAt <= Date.now()
      ) {
        void this.processJob(job.requestId);
      }
    }
  }

  private async processJob(requestId: string): Promise<boolean> {
    if (this.prisma && this.queueWorkerCredentials) {
      await this.processDatabaseJobs();
      const current = await this.readJob(requestId);
      return current?.status === "ACKNOWLEDGED";
    }
    if (this.inFlightJobs.has(requestId)) {
      return this.jobsById.get(requestId)?.status === "ACKNOWLEDGED";
    }
    let job = this.jobsById.get(requestId) ?? await this.readJob(requestId);
    if (!job) return false;
    if (job.status === "ACKNOWLEDGED") return true;
    if (job.attempts >= this.options.maximumRetries) return false;
    const peer = this.peers.get(job.targetNodeId);
    if (!peer) {
      await this.updateJobFailure(job, "peer_not_configured");
      return false;
    }
    this.inFlightJobs.add(requestId);
    try {
      job = { ...job, status: "IN_PROGRESS", attempts: job.attempts + 1, updatedAt: Date.now() };
      await this.saveJob(job);
      await this.transferObject(job);
      const acknowledgedAt = Date.now();
      const acknowledged = { ...job, status: "ACKNOWLEDGED" as const, lastErrorCode: null, updatedAt: acknowledgedAt, acknowledgedAt };
      await this.saveJob(acknowledged);
      return true;
    } catch (error) {
      const current = this.jobsById.get(requestId) ?? job;
      await this.updateJobFailure(current, errorCode(error));
      return false;
    } finally {
      this.inFlightJobs.delete(requestId);
    }
  }

  private async processDatabaseJobs(): Promise<void> {
    if (!this.prisma || !this.queueWorkerCredentials) return;
    if (this.databasePump) return this.databasePump;
    const pump = (async () => {
      const filter = {
        jobTypes: ["NATIVE_STORAGE_REPLICATION"] as const,
        payloadContains: { sourceNodeId: this.nodeId },
      };
      await recoverExpiredPersistentJobs(
        this.prisma!,
        this.queueWorkerCredentials!,
        100,
        filter,
      );
      for (let claimedCount = 0; claimedCount < 4 && !this.closing; claimedCount += 1) {
        const claimed = await claimNextPersistentJob(
          this.prisma!,
          this.queueWorkerCredentials!,
          this.queueLeaseDurationMs,
          filter,
        );
        if (!claimed) break;
        const payload = parseQueueJobPayload(claimed.jobType, claimed.payload);
        if (
          !("requestId" in payload) ||
          payload.sourceNodeId !== this.nodeId ||
          payload.organizationId !== claimed.organizationId
        ) {
          await failPersistentJob(
            this.prisma!,
            this.queueWorkerCredentials!,
            claimed,
            new QueueExecutionError("native_replication_payload_scope_invalid", false),
          );
          continue;
        }
        const job = replicationJobSchema.parse({
          ...payload,
          status: "IN_PROGRESS",
          attempts: claimed.attemptCount,
          nextAttemptAt: Date.now(),
          lastErrorCode: null,
          updatedAt: Date.now(),
        });
        const abortController = new AbortController();
        let leaseLost = false;
        let renewalPending = false;
        const renewalTimer = setInterval(() => {
          if (renewalPending || leaseLost) return;
          renewalPending = true;
          void renewPersistentJobLease(
            this.prisma!,
            this.queueWorkerCredentials!,
            claimed,
            this.queueLeaseDurationMs,
          ).then((renewed) => {
            if (!renewed) {
              leaseLost = true;
              abortController.abort(new Error("replication_lease_lost"));
            }
          }).catch((error: unknown) => {
            leaseLost = true;
            abortController.abort(new Error("replication_lease_renewal_failed"));
            log("error", "Native replication lease renewal failed", {
              nodeId: this.nodeId,
              errorType: error instanceof Error ? error.name : "UnknownError",
            });
          }).finally(() => {
            renewalPending = false;
          });
        }, Math.max(1_000, Math.floor(this.queueLeaseDurationMs / 3)));
        renewalTimer.unref();
        try {
          await this.transferObject(job, abortController.signal);
          if (!leaseLost) {
            const completed = await completePersistentJob(
              this.prisma!,
              this.queueWorkerCredentials!,
              claimed,
              {
                requestId: job.requestId,
                targetNodeId: job.targetNodeId,
                operation: job.operation,
                generation: job.generation,
                fencingToken: job.fencingToken,
                bodySha256: job.bodySha256,
                bodyLength: job.bodyLength,
              },
            );
            if (!completed) {
              leaseLost = true;
              log("info", "Stale native replication worker could not finalize its job", {
                nodeId: this.nodeId,
                attempt: claimed.attemptCount,
              });
            }
          }
        } catch (error) {
          if (!leaseLost) {
            const permanent = [
              "source_generation_changed",
              "peer_not_configured",
              "replication_ack_invalid",
            ].includes(errorCode(error));
            await failPersistentJob(
              this.prisma!,
              this.queueWorkerCredentials!,
              claimed,
              new QueueExecutionError(errorCode(error), !permanent),
            );
          }
        } finally {
          clearInterval(renewalTimer);
        }
      }
    })();
    this.databasePump = pump;
    try {
      await pump;
    } finally {
      if (this.databasePump === pump) this.databasePump = null;
    }
  }

  private async transferObject(
    job: z.infer<typeof replicationJobSchema>,
    signal?: AbortSignal,
  ): Promise<void> {
    const startedAt = Date.now();
    try {
    const peer = this.peers.get(job.targetNodeId);
    if (!peer) throw new Error("peer_not_configured");
    const metadata = await this.store.currentMetadata(
      job.organizationId,
      job.applicationId,
      job.objectId,
    );
    if (
      !metadata ||
      metadata.generation !== job.generation ||
      metadata.fencingToken !== job.fencingToken ||
      metadata.bodySha256 !== job.bodySha256 ||
      metadata.bodyLength !== job.bodyLength ||
      metadata.state !== (job.operation === "DELETE" ? "DELETED" : "STORED")
    ) {
      throw new Error("source_generation_changed");
    }
    const path =
      `/v1/objects/${job.organizationId}/${job.applicationId}/${job.objectId}`;
    const target = validateEndpoint(
      peer.endpoint,
      this.options.allowHttpLoopbackForTests === true,
    );
    const metadataEncoded = encodeMetadata(metadata);
    const transferJob = job;
    const response = await this.sendTransfer({
      target,
      method: job.operation === "DELETE" ? "DELETE" : "PUT",
      path,
      peer,
      job,
      metadataEncoded,
      requestId: job.requestId,
      createBody: () => metadata.state === "STORED"
        ? this.store.readBodyStream(
          this.store.bodyPath(
            this.store.objectDirectory(
              transferJob.organizationId,
              transferJob.applicationId,
              transferJob.objectId,
            ),
            metadata,
          ),
          metadata.bodyLength,
          metadata.bodySha256,
        )
        : Promise.resolve(Readable.from([])),
      contentLength: job.operation === "DELETE" ? 0 : metadata.bodyLength,
      ...(signal ? { signal } : {}),
    });
    if (response.statusCode !== 200) {
      throw new Error(`replication_http_${response.statusCode}`);
    }
    const ack = ackSchema.safeParse(JSON.parse(response.body));
    const ackSignature = response.headers["x-storage-ack-signature"];
    const expectedAckSignature = createHmac("sha256", peer.credential)
      .update(`replication-ack\n${response.body}`)
      .digest("hex");
    if (
      !ack.success ||
      typeof ackSignature !== "string" ||
      !safeEqualHex(ackSignature, expectedAckSignature) ||
      ack.data.requestId !== job.requestId ||
      ack.data.sourceNodeId !== this.nodeId ||
      ack.data.targetNodeId !== peer.nodeId ||
      ack.data.organizationId !== job.organizationId ||
      ack.data.applicationId !== job.applicationId ||
      ack.data.objectId !== job.objectId ||
      ack.data.generation !== job.generation ||
      ack.data.fencingToken !== job.fencingToken ||
      ack.data.bodySha256 !== job.bodySha256 ||
      ack.data.bodyLength !== job.bodyLength
    ) {
      throw new Error("replication_ack_invalid");
    }
      this.replicationSuccessCount += 1;
      this.lastReplicationLatencyMs = Math.max(0, Date.now() - startedAt);
    } catch (error) {
      this.replicationFailureCount += 1;
      if (error instanceof ObjectStoreError && error.code === "INTEGRITY_ERROR") {
        this.integrityFailureCount += 1;
      }
      throw error;
    }
  }

  private async sendTransfer(input: {
    readonly target: URL;
    readonly method: "PUT" | "DELETE";
    readonly path: string;
    readonly peer: StorageNodePeer;
    readonly job: z.infer<typeof replicationJobSchema>;
    readonly metadataEncoded: string;
    readonly requestId: string;
    readonly createBody: () => Promise<Readable>;
    readonly contentLength: number;
    readonly signal?: AbortSignal;
  }): Promise<{ statusCode: number; headers: IncomingHttpHeaders; body: string }> {
    const signedHeaders = createStorageNodeAuthHeaders({
        method: input.method,
        path: input.path,
        sourceNodeId: this.nodeId,
        targetNodeId: input.peer.nodeId,
        credential: input.peer.credential,
        organizationId: input.job.organizationId,
        applicationId: input.job.applicationId,
        contentLength: input.contentLength,
        bodySha256: input.job.bodySha256,
        metadataEncoded: input.metadataEncoded,
        replicationRequestId: input.requestId,
    });
    const body = await input.createBody();
    return new Promise((resolveResponse, rejectResponse) => {
          const send = input.target.protocol === "https:" ? httpsRequest : httpRequest;
          const request = send(input.target, {
            method: input.method,
            path: input.path,
            headers: {
              ...signedHeaders,
              "content-length": String(input.contentLength),
              host: input.target.host,
            },
            timeout: this.options.requestTimeoutMs,
          }, (response) => {
            const chunks: Buffer[] = [];
            let size = 0;
            response.on("data", (chunk: Buffer | string) => {
              const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
              size += buffer.length;
              if (size > jsonBodyLimit) {
                response.destroy(new Error("Replication acknowledgement exceeds the limit"));
                return;
              }
              chunks.push(buffer);
            });
            response.once("error", rejectResponse);
            response.once("end", () => resolveResponse({
              statusCode: response.statusCode ?? 0,
              headers: response.headers,
              body: Buffer.concat(chunks, size).toString("utf8"),
            }));
          });
          request.once("error", rejectResponse);
          request.once("timeout", () => request.destroy(new Error("replication_timeout")));
          const transfer = input.signal
            ? pipeline(body, request, { signal: input.signal })
            : pipeline(body, request);
          void transfer.catch(rejectResponse);
    });
  }

  private async updateJobFailure(
    job: z.infer<typeof replicationJobSchema>,
    code: string,
  ): Promise<void> {
    const attempts = job.attempts;
    const nextAttemptAt = Date.now() + Math.min(30_000, 500 * 2 ** Math.min(attempts, 6));
    await this.saveJob({
      ...job,
      status: "FAILED",
      nextAttemptAt,
      lastErrorCode: code.slice(0, 80),
      updatedAt: Date.now(),
    });
  }

  private async saveJob(job: z.infer<typeof replicationJobSchema>): Promise<void> {
    const checked = replicationJobSchema.parse(job);
    await this.atomicWrite(
      join(this.options.directory, "replication-jobs", `${checked.requestId}.json`),
      JSON.stringify(checked),
    );
    this.jobsById.set(checked.requestId, checked);
  }

  private async readJob(requestId: string): Promise<z.infer<typeof replicationJobSchema> | null> {
    if (!uuidPattern.test(requestId)) return null;
    if (this.prisma) {
      const persisted = await this.prisma.persistentJob.findFirst({
        where: {
          jobType: "NATIVE_STORAGE_REPLICATION",
          idempotencyKey: `native-storage:${requestId}`,
        },
      });
      return persisted ? this.toRuntimeJob(persisted) : null;
    }
    return this.readLegacyJob(requestId);
  }

  private async readLegacyJob(
    requestId: string,
  ): Promise<z.infer<typeof replicationJobSchema> | null> {
    try {
      const value = JSON.parse(await readFile(
        join(this.options.directory, "replication-jobs", `${requestId}.json`),
        "utf8",
      )) as unknown;
      const job = replicationJobSchema.parse(value);
      this.jobsById.set(requestId, job);
      return job;
    } catch (error) {
      if (
        error !== null &&
        typeof error === "object" &&
        "code" in error &&
        error.code === "ENOENT"
      ) return null;
      throw error;
    }
  }

  private toRuntimeJob(
    persisted: Prisma.PersistentJobGetPayload<object>,
  ): z.infer<typeof replicationJobSchema> {
    const payload = parseQueueJobPayload(
      "NATIVE_STORAGE_REPLICATION",
      persisted.payload,
    );
    if (!("requestId" in payload)) {
      throw new Error("Persisted native replication job payload is invalid");
    }
    const statuses = {
      QUEUED: "PENDING",
      RUNNING: "IN_PROGRESS",
      RETRY_SCHEDULED: "FAILED",
      SUCCEEDED: "ACKNOWLEDGED",
      FAILED: "FAILED",
      DEAD_LETTER: "FAILED",
      CANCELLED: "FAILED",
    } as const;
    return replicationJobSchema.parse({
      ...payload,
      status: statuses[persisted.status],
      attempts: persisted.attemptCount,
      nextAttemptAt: persisted.availableAt.getTime(),
      lastErrorCode: persisted.lastErrorCode,
      updatedAt: persisted.updatedAt.getTime(),
      // PersistentJob.updatedAt is stamped by the completion write, so it
      // is the durable acknowledgement time in PostgreSQL mode.
      ...(statuses[persisted.status] === "ACKNOWLEDGED"
        ? { acknowledgedAt: persisted.updatedAt.getTime() }
        : {}),
    });
  }

  private async loadConfiguration(): Promise<void> {
    try {
      const parsed = storageConfigSchema.safeParse(
        JSON.parse(await readFile(
          join(this.options.directory, "storage-config.json"),
          "utf8",
        )) as unknown,
      );
      if (!parsed.success || !this.validateStorageConfiguration(parsed.data)) {
        throw new Error("Persisted storage-node configuration is invalid");
      }
      this.activeConfiguration = parsed.data;
      this.configurationVersion = parsed.data.version;
      this.configurationHash = parsed.data.configurationHash;
    } catch (error) {
      if (
        error !== null &&
        typeof error === "object" &&
        "code" in error &&
        error.code === "ENOENT"
      ) return;
      throw error;
    }
  }

  private async loadPendingJobs(): Promise<void> {
    if (this.prisma && this.queueWorkerCredentials) {
      await this.reconcileLegacyJobs(true);
      return;
    }
    const directory = join(this.options.directory, "replication-jobs");
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      if (!entry.isFile() || !uuidPattern.test(entry.name.replace(/\.json$/u, ""))) continue;
      const job = await this.readJob(entry.name.slice(0, -5));
      if (job?.status === "IN_PROGRESS") {
        await this.saveJob({ ...job, status: "PENDING", nextAttemptAt: Date.now(), updatedAt: Date.now() });
      }
    }
  }

  private async reconcileLegacyJobs(force = false): Promise<void> {
    const prisma = this.prisma;
    const workerCredentials = this.queueWorkerCredentials;
    if (!prisma || !workerCredentials) return;
    if (!force && Date.now() - this.lastLegacyReconcileAt < 5_000) return;
    if (this.legacyReconciliation) return this.legacyReconciliation;
    const reconciliation = (async () => {
      const directory = join(this.options.directory, "replication-jobs");
      for (const entry of await readdir(directory, { withFileTypes: true })) {
        const requestId = entry.name.replace(/\.json$/u, "");
        if (!entry.isFile() || !uuidPattern.test(requestId)) continue;
        const legacy = await this.readLegacyJob(requestId);
        if (
          !legacy ||
          legacy.status === "ACKNOWLEDGED" ||
          legacy.attempts >= this.options.maximumRetries
        ) continue;
        const peer = this.peers.get(legacy.targetNodeId);
        if (
          !peer ||
          !this.activeConfiguration.nodeMembership.includes(peer.nodeId) ||
          !this.activeConfiguration.nodeMembership.includes(this.nodeId) ||
          legacy.sourceNodeId !== this.nodeId
        ) continue;
        const remainingAttempts = Math.max(1, this.options.maximumRetries - legacy.attempts);
        await enqueuePersistentJob(prisma, {
          organizationId: legacy.organizationId,
          jobType: "NATIVE_STORAGE_REPLICATION",
          payload: {
            version: 1,
            requestId: legacy.requestId,
            sourceNodeId: legacy.sourceNodeId,
            targetNodeId: legacy.targetNodeId,
            organizationId: legacy.organizationId,
            applicationId: legacy.applicationId,
            objectId: legacy.objectId,
            operation: legacy.operation,
            generation: legacy.generation,
            fencingToken: legacy.fencingToken,
            bodySha256: legacy.bodySha256,
            bodyLength: legacy.bodyLength,
            ...(legacy.configurationVersion !== undefined
              ? { configurationVersion: legacy.configurationVersion }
              : {}),
            ...(legacy.eligiblePeerNodeIds !== undefined
              ? { eligiblePeerNodeIds: [...legacy.eligiblePeerNodeIds] }
              : {}),
          },
          idempotencyKey: `native-storage:${legacy.requestId}`,
          maxAttempts: remainingAttempts,
          ...(legacy.status === "IN_PROGRESS"
            ? { availableAt: new Date() }
            : { availableAt: new Date(legacy.nextAttemptAt) }),
          workerCredentials,
        });
      }
      this.lastLegacyReconcileAt = Date.now();
    })();
    this.legacyReconciliation = reconciliation;
    try {
      await reconciliation;
    } finally {
      if (this.legacyReconciliation === reconciliation) {
        this.legacyReconciliation = null;
      }
    }
  }

  private async registerWithPeers(): Promise<void> {
    const bodyValue = {
      nodeId: this.nodeId,
      regionId: this.identity?.regionId ?? null,
      protocolVersion: 1,
    };
    const body = Buffer.from(JSON.stringify(bodyValue));
    const applicationId = "00000000-0000-4000-8000-000000000001";
    await Promise.all([...this.peers.values()].map(async (peer) => {
      try {
        const target = validateEndpoint(
          peer.endpoint,
          this.options.allowHttpLoopbackForTests === true,
        );
        const headers = createStorageNodeAuthHeaders({
          method: "POST",
          path: "/v1/register",
          sourceNodeId: this.nodeId,
          targetNodeId: peer.nodeId,
          credential: peer.credential,
          organizationId: peer.organizationIds[0]!,
          applicationId,
          contentLength: body.length,
          bodySha256: digest(body),
        });
        const response = await this.sendJsonRequest(target, "/v1/register", body, headers);
        if (response.statusCode !== 201) return;
      } catch {
        // Peer registration is retried by the next recovery cycle.
      }
    }));
  }

  private async sendJsonRequest(
    target: URL,
    path: string,
    body: Buffer,
    headers: Record<string, string>,
  ): Promise<{ statusCode: number; body: string }> {
    return new Promise((resolveResponse, rejectResponse) => {
      const send = target.protocol === "https:" ? httpsRequest : httpRequest;
      const request = send(target, {
        method: "POST",
        path,
        headers: {
          ...headers,
          "content-length": String(body.length),
          host: target.host,
        },
        timeout: this.options.requestTimeoutMs,
      }, (response) => {
        const chunks: Buffer[] = [];
        response.on("data", (chunk: Buffer | string) =>
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)),
        );
        response.once("error", rejectResponse);
        response.once("end", () => resolveResponse({
          statusCode: response.statusCode ?? 0,
          body: Buffer.concat(chunks).toString("utf8"),
        }));
      });
      request.once("error", rejectResponse);
      request.once("timeout", () => request.destroy(new Error("registration_timeout")));
      request.end(body);
    });
  }

  private async isPeerRegistered(nodeId: string): Promise<boolean> {
    try {
      const registration = JSON.parse(await readFile(
        join(this.options.directory, "registrations", `${nodeId}.json`),
        "utf8",
      )) as { nodeId?: unknown };
      return registration.nodeId === nodeId;
    } catch {
      return false;
    }
  }

  private async applyConfiguration(
    request: IncomingMessage,
    response: ServerResponse,
    auth: AuthenticatedRequest,
  ): Promise<void> {
    if (auth.role !== "peer") {
      sendJson(response, 403, { error: "peer_configuration_required" });
      return;
    }
    this.assertNoBodyTransferEncoding(request);
    this.assertHttpContentLength(request, auth.contentLength);
    const body = await readJsonBody(request);
    this.verifySignedBody(auth, body);
    const parsed = storageConfigSchema.safeParse(parseJson(body));
    if (
      !parsed.success ||
      !this.validateStorageConfiguration(parsed.data)
    ) {
      sendJson(response, 400, { error: "invalid_storage_configuration" });
      return;
    }
    const data = parsed.data;
    if (!this.activeConfiguration.nodeMembership.includes(this.nodeId)) {
      sendJson(response, 403, { error: "configuration_coordinator_not_active" });
      return;
    }
    if (data.version < this.configurationVersion) {
      sendJson(response, 409, { error: "stale_configuration_version" });
      return;
    }
    if (
      data.version === this.configurationVersion &&
      data.configurationHash !== this.configurationHash
    ) {
      sendJson(response, 409, { error: "configuration_version_conflict" });
      return;
    }
    if (data.version === this.configurationVersion) {
      sendJson(response, 200, this.configurationAcknowledgement("SYNCHRONIZED", []));
      return;
    }
    if (data.version !== this.configurationVersion + 1) {
      sendJson(response, 409, { error: "configuration_version_gap" });
      return;
    }
    if (data.version >= 2_147_483_647) {
      sendJson(response, 409, { error: "configuration_version_exhausted" });
      return;
    }
    if (this.configurationRolloutInProgress || !(await this.configurationQuiescent())) {
      sendJson(response, 409, { error: "configuration_rollout_requires_quiescence" });
      return;
    }

    this.configurationRolloutInProgress = true;
    try {
      const previous = this.activeConfiguration;
      const now = Date.now();
      const journal: ConfigurationTransaction = {
        version: 1,
        phase: "ATTEMPTING",
        organizationId: auth.organizationId,
        applicationId: auth.applicationId,
        attempted: data,
        previous,
        rollback: null,
        createdAt: now,
        updatedAt: now,
      };
      try {
        await this.atomicWrite(
          this.configurationTransactionPath,
          JSON.stringify(configurationTransactionSchema.parse(journal)),
        );
      } catch {
        sendJson(response, 503, { error: "configuration_journal_unavailable" });
        return;
      }
      const peerResults = await Promise.all([...this.peers.values()].map(async (peer) => {
      // Peers absent from the target membership cannot accept the config
      // (recipients require self-membership). Removal is their outcome:
      // they are neither pushed to nor counted as failures.
      if (!data.nodeMembership.includes(peer.nodeId)) {
        return { nodeId: peer.nodeId, ok: true as const, acknowledged: false as const };
      }
      try {
        if (!peer.organizationIds.includes(auth.organizationId)) {
          throw new Error("peer_tenant_not_authorized");
        }
        await this.sendConfigurationToPeer(peer, auth.organizationId, auth.applicationId, data);
        return { nodeId: peer.nodeId, ok: true as const, acknowledged: true as const };
      } catch {
        return { nodeId: peer.nodeId, ok: false as const, acknowledged: false as const };
      }
      }));
      const failedNodes = peerResults.filter((item) => !item.ok).map((item) => item.nodeId);
      if (failedNodes.length === 0) {
        await this.installConfiguration(data);
        await this.clearConfigurationTransaction().catch(() => undefined);
        sendJson(response, 200, this.configurationAcknowledgement(
          "SYNCHRONIZED",
          peerResults.filter((item) => item.acknowledged).map((item) => item.nodeId),
        ));
        return;
      }

      const rollback = withStorageConfigurationHash({
        version: data.version + 1,
        replicationFactor: previous.replicationFactor,
        minimumReplicas: previous.minimumReplicas,
        nodeMembership: previous.nodeMembership,
      });
      await this.atomicWrite(
        this.configurationTransactionPath,
        JSON.stringify(configurationTransactionSchema.parse({
          ...journal,
          phase: "ROLLING_BACK",
          rollback,
          updatedAt: Date.now(),
        } satisfies ConfigurationTransaction)),
      ).catch((error: unknown) => {
        // Recovery re-synthesizes the same deterministic rollback from the
        // ATTEMPTING journal, so a failed phase flip converges anyway —
        // but it must be visible, not silent.
        log("error", "Native storage rollback journal update failed; recovery will re-derive the rollback", {
          nodeId: this.nodeId,
          errorType: error instanceof Error ? error.name : "UnknownError",
        });
      });
      const rollbackResults = await Promise.all([...this.peers.values()].map(async (peer) => {
      if (!rollback.nodeMembership.includes(peer.nodeId)) {
        return { nodeId: peer.nodeId, ok: true as const, acknowledged: false as const };
      }
      try {
        if (!peer.organizationIds.includes(auth.organizationId)) {
          throw new Error("peer_tenant_not_authorized");
        }
        await this.sendConfigurationToPeer(
          peer,
          auth.organizationId,
          auth.applicationId,
          rollback,
        );
        return { nodeId: peer.nodeId, ok: true as const, acknowledged: true as const };
      } catch {
        return { nodeId: peer.nodeId, ok: false as const, acknowledged: false as const };
      }
      }));
      await this.installConfiguration(rollback);
      await this.clearConfigurationTransaction().catch(() => undefined);
      const rollbackFailedNodes = rollbackResults
        .filter((item) => !item.ok)
        .map((item) => item.nodeId);
      sendJson(response, 503, {
        ...this.configurationAcknowledgement(
          rollbackFailedNodes.length === 0 ? "ROLLED_BACK" : "PARTIAL_ROLLBACK",
          rollbackResults.filter((item) => item.acknowledged).map((item) => item.nodeId),
        ),
        failedNodes,
        rollbackFailedNodes,
        attemptedVersion: data.version,
      });
    } finally {
      this.configurationRolloutInProgress = false;
    }
  }

  private async applyPeerConfiguration(
    request: IncomingMessage,
    response: ServerResponse,
    auth: AuthenticatedRequest,
  ): Promise<void> {
    if (auth.role !== "peer" || !this.peers.has(auth.nodeId)) {
      sendJson(response, 403, { error: "peer_configuration_required" });
      return;
    }
    this.assertNoBodyTransferEncoding(request);
    this.assertHttpContentLength(request, auth.contentLength);
    const body = await readJsonBody(request);
    this.verifySignedBody(auth, body);
    const parsed = storageConfigSchema.safeParse(parseJson(body));
    if (
      !parsed.success ||
      !this.validateStorageConfiguration(parsed.data)
    ) {
      sendJson(response, 400, { error: "invalid_storage_configuration" });
      return;
    }
    const data = parsed.data;
    if (data.version < this.configurationVersion) {
      sendJson(response, 409, { error: "stale_configuration_version" });
      return;
    }
    if (
      data.version === this.configurationVersion &&
      data.configurationHash !== this.configurationHash
    ) {
      sendJson(response, 409, { error: "configuration_version_conflict" });
      return;
    }
    if (data.version === this.configurationVersion) {
      sendJson(response, 200, this.configurationAcknowledgement("SYNCHRONIZED", []));
      return;
    }
    if (this.configurationRolloutInProgress || !(await this.configurationQuiescent())) {
      sendJson(response, 409, { error: "configuration_rollout_requires_quiescence" });
      return;
    }
    this.configurationRolloutInProgress = true;
    try {
      await this.installConfiguration(data);
      sendJson(response, 200, this.configurationAcknowledgement("SYNCHRONIZED", []));
    } finally {
      this.configurationRolloutInProgress = false;
    }
  }

  private validateStorageConfiguration(
    data: StorageConfiguration,
  ): boolean {
    const uniqueNodes = new Set(data.nodeMembership);
    if (
      data.minimumReplicas > data.replicationFactor ||
      data.replicationFactor > data.nodeMembership.length ||
      uniqueNodes.size !== data.nodeMembership.length ||
      !uniqueNodes.has(this.nodeId) ||
      data.nodeMembership.some((nodeId) => nodeId !== this.nodeId && !this.peers.has(nodeId))
    ) return false;
    return safeEqualHex(
      createHash("sha256").update(storageConfigurationCanonical(data)).digest("hex"),
      data.configurationHash,
    );
  }

  private async configurationQuiescent(): Promise<boolean> {
    if (
      this.activeTransfers > 0 ||
      this.inFlightJobs.size > 0 ||
      [...this.jobsById.values()].some((job) =>
        job.status === "PENDING" || job.status === "IN_PROGRESS"
      )
    ) return false;
    if (!this.prisma) return true;
    const activeJobs = await this.prisma.persistentJob.count({
      where: {
        jobType: "NATIVE_STORAGE_REPLICATION",
        status: { in: ["QUEUED", "RUNNING", "RETRY_SCHEDULED"] },
      },
    });
    return activeJobs === 0;
  }

  private async removeFileAndSync(path: string): Promise<void> {
    await rm(path, { force: true });
    const parent = await open(join(path, ".."), constants.O_RDONLY).catch(() => null);
    if (parent) {
      try {
        await parent.sync();
      } finally {
        await parent.close();
      }
    }
  }

  private async writeTombstoneTracking(
    metadata: ObjectMetadata,
    eligiblePeerNodeIds: readonly string[],
  ): Promise<void> {
    const tracking = tombstoneTrackingSchema.parse({
      version: 1,
      organizationId: metadata.organizationId,
      applicationId: metadata.applicationId,
      objectId: metadata.objectId,
      generation: metadata.generation,
      fencingToken: metadata.fencingToken,
      deletedAt: metadata.deletedAt ?? Date.now(),
      eligiblePeerNodeIds: [...eligiblePeerNodeIds],
      configurationVersion: this.activeConfiguration.version,
      createdAt: Date.now(),
    });
    await this.atomicWrite(
      this.tombstoneTrackingPath(metadata.objectId),
      JSON.stringify(tracking),
    );
  }

  private async readTombstoneTracking(
    objectId: string,
  ): Promise<TombstoneTracking | null> {
    try {
      return tombstoneTrackingSchema.parse(JSON.parse(
        await readFile(this.tombstoneTrackingPath(objectId), "utf8"),
      ) as unknown);
    } catch (error) {
      if (
        error !== null &&
        typeof error === "object" &&
        "code" in error &&
        error.code === "ENOENT"
      ) return null;
      throw error;
    }
  }

  private async evaluateTombstoneCollection(
    metadata: ObjectMetadata,
    tracking: TombstoneTracking,
    now: number,
  ): Promise<{ readonly eligible: boolean; readonly reason: string; readonly lastAcknowledgedAt: number }> {
    let lastAcknowledgedAt = tracking.deletedAt;
    for (const peerNodeId of tracking.eligiblePeerNodeIds) {
      const requestId = this.deterministicReplicationRequestId(
        this.nodeId,
        peerNodeId,
        metadata.objectId,
        metadata.generation,
        metadata.fencingToken,
        "DELETE",
      );
      // A read failure here (e.g. PostgreSQL unavailable) propagates and
      // aborts the whole sweep: collection fails closed, never partial.
      const job = await this.readJob(requestId);
      if (job?.status === "ACKNOWLEDGED") {
        lastAcknowledgedAt = Math.max(
          lastAcknowledgedAt,
          job.acknowledgedAt ?? job.updatedAt,
        );
        continue;
      }
      const removedFromMembership =
        !this.activeConfiguration.nodeMembership.includes(peerNodeId) &&
        this.activeConfiguration.version > tracking.configurationVersion;
      if (removedFromMembership) continue;
      return {
        eligible: false,
        reason: job ? `peer_${job.status.toLowerCase()}` : "peer_job_missing",
        lastAcknowledgedAt,
      };
    }
    const eligible = now >= lastAcknowledgedAt + this.tombstoneGcGraceMs;
    return {
      eligible,
      reason: eligible ? "all_eligible_peers_acknowledged" : "grace_period_pending",
      lastAcknowledgedAt,
    };
  }

  private async backfillTombstoneTracking(
    metadata: ObjectMetadata,
  ): Promise<TombstoneTracking | null> {
    // Legacy tombstones (predating tracking) and crash-window tombstones
    // have no tracking file. The eligible set is reconstructable exactly
    // from deterministic DELETE job ids: a peer was eligible iff a DELETE
    // job for this (generation, fencingToken) exists for it. If no job
    // evidence exists (e.g. crash before any enqueue, or RF=1 with jobs
    // legitimately absent before Phase 8 tracking), remain uncollected.
    const eligiblePeerNodeIds: string[] = [];
    let configurationVersion: number | undefined;
    for (const peer of this.peers.values()) {
      const requestId = this.deterministicReplicationRequestId(
        this.nodeId,
        peer.nodeId,
        metadata.objectId,
        metadata.generation,
        metadata.fencingToken,
        "DELETE",
      );
      const job = await this.readJob(requestId);
      if (
        job &&
        job.operation === "DELETE" &&
        job.objectId === metadata.objectId &&
        job.generation === metadata.generation &&
        job.fencingToken === metadata.fencingToken
      ) {
        eligiblePeerNodeIds.push(peer.nodeId);
        configurationVersion ??= job.configurationVersion;
      }
    }
    if (eligiblePeerNodeIds.length === 0) return null;
    const tracking = tombstoneTrackingSchema.parse({
      version: 1,
      organizationId: metadata.organizationId,
      applicationId: metadata.applicationId,
      objectId: metadata.objectId,
      generation: metadata.generation,
      fencingToken: metadata.fencingToken,
      deletedAt: metadata.deletedAt ?? Date.now(),
      eligiblePeerNodeIds,
      configurationVersion: configurationVersion ?? this.activeConfiguration.version,
      createdAt: Date.now(),
    });
    await this.atomicWrite(
      this.tombstoneTrackingPath(metadata.objectId),
      JSON.stringify(tracking),
    );
    log("info", "Native tombstone tracking backfilled from replication jobs", {
      nodeId: this.nodeId,
      objectId: metadata.objectId,
      generation: metadata.generation,
      fencingToken: metadata.fencingToken,
      eligiblePeers: eligiblePeerNodeIds.length,
    });
    return tracking;
  }

  private async tryCollectTombstone(
    metadata: ObjectMetadata,
    now: number,
  ): Promise<"collected" | "pending" | "skipped"> {
    let tracking = await this.readTombstoneTracking(metadata.objectId);
    if (!tracking) tracking = await this.backfillTombstoneTracking(metadata);
    if (!tracking) return "skipped";
    if (
      tracking.objectId !== metadata.objectId ||
      tracking.organizationId !== metadata.organizationId ||
      tracking.applicationId !== metadata.applicationId
    ) {
      await this.removeFileAndSync(this.tombstoneTrackingPath(metadata.objectId));
      return "skipped";
    }
    if (
      tracking.generation !== metadata.generation ||
      tracking.fencingToken !== metadata.fencingToken
    ) {
      // Superseded tombstone: the tracking record no longer describes the
      // current object generation, so it can be discarded safely.
      await this.removeFileAndSync(this.tombstoneTrackingPath(metadata.objectId));
      return "skipped";
    }
    const evaluation = await this.evaluateTombstoneCollection(metadata, tracking, now);
    if (!evaluation.eligible) return "pending";

    const intent = tombstoneGcIntentSchema.parse({
      version: 1,
      organizationId: metadata.organizationId,
      applicationId: metadata.applicationId,
      objectId: metadata.objectId,
      generation: metadata.generation,
      fencingToken: metadata.fencingToken,
      createdAt: now,
    });
    await this.atomicWrite(
      this.tombstoneGcIntentPath(metadata.objectId),
      JSON.stringify(intent),
    );
    try {
      const current = await this.store.currentMetadata(
        metadata.organizationId,
        metadata.applicationId,
        metadata.objectId,
      );
      if (
        !current ||
        current.state !== "DELETED" ||
        current.generation !== metadata.generation ||
        current.fencingToken !== metadata.fencingToken
      ) {
        return "pending";
      }
      const collected = await this.store.collectTombstone(
        metadata.organizationId,
        metadata.applicationId,
        metadata.objectId,
        {
          generation: metadata.generation,
          fencingToken: metadata.fencingToken,
        },
      );
      if (!collected) return "pending";
      await this.removeFileAndSync(this.tombstoneTrackingPath(metadata.objectId));
      this.tombstoneGcCollectedCount += 1;
      log("info", "Native tombstone garbage collected", {
        nodeId: this.nodeId,
        organizationId: metadata.organizationId,
        applicationId: metadata.applicationId,
        objectId: metadata.objectId,
        generation: metadata.generation,
        fencingToken: metadata.fencingToken,
        lastAcknowledgedAt: evaluation.lastAcknowledgedAt,
      });
      return "collected";
    } finally {
      await this.removeFileAndSync(this.tombstoneGcIntentPath(metadata.objectId));
    }
  }

  private async collectTombstones(): Promise<void> {
    if (this.tombstoneGcInProgress || this.closing) return;
    this.tombstoneGcInProgress = true;
    try {
      const now = Date.now();
      await this.pruneAcknowledgedJobs(now);
      const currents = await this.store.listCurrentMetadata();
      let examined = 0;
      for (const current of currents) {
        if (examined >= this.tombstoneGcBatchSize) break;
        if (current.state !== "DELETED") continue;
        examined++;
        await this.tryCollectTombstone(current, now);
      }
    } catch (error) {
      this.tombstoneGcFailureCount += 1;
      log("error", "Native tombstone garbage collection sweep aborted", {
        nodeId: this.nodeId,
        errorType: error instanceof Error ? error.name : "UnknownError",
      });
      throw error;
    } finally {
      this.tombstoneGcInProgress = false;
    }
  }

  private async recoverTombstoneGarbageCollection(): Promise<void> {
    const intentDirectory = join(this.options.directory, "gc-intent");
    let entries;
    try {
      entries = await readdir(intentDirectory, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
      const objectId = entry.name.slice(0, -5);
      if (!sha256Pattern.test(objectId)) continue;
      const intentPath = this.tombstoneGcIntentPath(objectId);
      try {
        const intent = tombstoneGcIntentSchema.parse(JSON.parse(
          await readFile(intentPath, "utf8"),
        ) as unknown);
        const current = await this.store.currentMetadata(
          intent.organizationId,
          intent.applicationId,
          intent.objectId,
        );
        if (
          !current ||
          current.state !== "DELETED" ||
          current.generation !== intent.generation ||
          current.fencingToken !== intent.fencingToken
        ) {
          await this.removeFileAndSync(intentPath);
          continue;
        }
        const outcome = await this.tryCollectTombstone(current, Date.now());
        await this.removeFileAndSync(intentPath);
        if (outcome === "collected") this.recoveryOperationCount += 1;
        log("info", "Native tombstone garbage collection intent recovered", {
          nodeId: this.nodeId,
          objectId,
          generation: intent.generation,
          fencingToken: intent.fencingToken,
          outcome,
        });
      } catch (error) {
        // Keep the intent for the next restart rather than guessing.
        log("error", "Native tombstone garbage collection recovery failed safely", {
          nodeId: this.nodeId,
          objectId,
          errorType: error instanceof Error ? error.name : "UnknownError",
        });
      }
    }
  }

  private async clearConfigurationTransaction(): Promise<void> {
    await this.removeFileAndSync(this.configurationTransactionPath);
  }

  private async pushConfigurationForRecovery(
    organizationId: string,
    applicationId: string,
    config: StorageConfiguration,
  ): Promise<{
    readonly acknowledged: string[];
    readonly conflicts: string[];
    readonly deferred: string[];
  }> {
    const acknowledged: string[] = [];
    const conflicts: string[] = [];
    const deferred: string[] = [];
    await Promise.all([...this.peers.values()].map(async (peer) => {
      // A peer absent from the target membership cannot accept the config
      // (recipients require self-membership): removal is the acknowledgement.
      if (!config.nodeMembership.includes(peer.nodeId)) {
        acknowledged.push(peer.nodeId);
        return;
      }
      if (!peer.organizationIds.includes(organizationId)) {
        deferred.push(peer.nodeId);
        return;
      }
      try {
        await this.sendConfigurationToPeer(peer, organizationId, applicationId, config);
        acknowledged.push(peer.nodeId);
      } catch (error) {
        if (
          error instanceof PeerConfigurationRejectedError &&
          (error.peerError === "configuration_version_conflict" ||
            error.peerError === "stale_configuration_version")
        ) {
          conflicts.push(peer.nodeId);
        } else {
          deferred.push(peer.nodeId);
        }
      }
    }));
    return { acknowledged, conflicts, deferred };
  }

  private async recoverConfigurationTransaction(): Promise<void> {
    // The HTTP server is already listening while recovery runs, so gate
    // every rollout/upload entry point for the whole recovery window:
    // a manual rollout or peer apply interleaved here could install a
    // different config at the same version and then be overwritten.
    this.configurationRolloutInProgress = true;
    try {
      await this.recoverConfigurationTransactionUnlocked();
    } finally {
      this.configurationRolloutInProgress = false;
    }
  }

  private async recoverConfigurationTransactionUnlocked(): Promise<void> {
    let journal: ConfigurationTransaction;
    try {
      journal = configurationTransactionSchema.parse(JSON.parse(
        await readFile(this.configurationTransactionPath, "utf8"),
      ) as unknown);
    } catch (error) {
      if (
        error !== null &&
        typeof error === "object" &&
        "code" in error &&
        error.code === "ENOENT"
      ) return;
      this.recoveryOperationCount += 1;
      log("error", "Native storage configuration transaction journal is invalid; keeping it for operator review", {
        nodeId: this.nodeId,
        errorType: error instanceof Error ? error.name : "UnknownError",
      });
      return;
    }
    const active = this.activeConfiguration;
    const alreadyApplied = (config: StorageConfiguration): boolean =>
      active.version === config.version &&
      active.configurationHash === config.configurationHash;
    const audit = (outcome: string, detail: string): void => {
      this.recoveryOperationCount += 1;
      log("info", "Native storage configuration transaction recovery", {
        nodeId: this.nodeId,
        outcome,
        detail,
        phase: journal.phase,
        attemptedVersion: journal.attempted.version,
        activeVersion: this.activeConfiguration.version,
      });
    };

    if (journal.phase === "ATTEMPTING") {
      if (
        alreadyApplied(journal.attempted) ||
        active.version > journal.attempted.version
      ) {
        await this.clearConfigurationTransaction();
        audit("already_applied", "attempted configuration is installed or superseded");
        return;
      }
      if (active.version === journal.attempted.version) {
        this.recoveryOperationCount += 1;
        log("error", "Native storage configuration transaction conflicts with the installed version; journal retained", {
          nodeId: this.nodeId,
          attemptedVersion: journal.attempted.version,
        });
        return;
      }
      const push = await this.pushConfigurationForRecovery(
        journal.organizationId,
        journal.applicationId,
        journal.attempted,
      );
      if (push.conflicts.length === 0 && push.deferred.length === 0) {
        await this.installConfiguration(journal.attempted);
        await this.clearConfigurationTransaction();
        audit("committed", "attempted configuration pushed to all peers after restart");
        return;
      }
      if (push.conflicts.length === 0) {
        log("info", "Native storage configuration transaction recovery deferred", {
          nodeId: this.nodeId,
          attemptedVersion: journal.attempted.version,
          deferredPeers: push.deferred.length,
        });
        return;
      }
      const rollback = journal.rollback ?? withStorageConfigurationHash({
        version: journal.attempted.version + 1,
        replicationFactor: journal.previous.replicationFactor,
        minimumReplicas: journal.previous.minimumReplicas,
        nodeMembership: journal.previous.nodeMembership,
      });
      const rollbackJournal: ConfigurationTransaction = {
        ...journal,
        version: 1,
        phase: "ROLLING_BACK",
        rollback,
        updatedAt: Date.now(),
      };
      await this.atomicWrite(
        this.configurationTransactionPath,
        JSON.stringify(configurationTransactionSchema.parse(rollbackJournal)),
      );
      const rollbackPush = await this.pushConfigurationForRecovery(
        journal.organizationId,
        journal.applicationId,
        rollback,
      );
      if (rollbackPush.conflicts.length === 0 && rollbackPush.deferred.length === 0) {
        await this.installConfiguration(rollback);
        await this.clearConfigurationTransaction();
        audit("rolled_back", "conflicting attempt rolled back after restart");
        return;
      }
      log("info", "Native storage configuration transaction rollback recovery deferred", {
        nodeId: this.nodeId,
        attemptedVersion: journal.attempted.version,
        rollbackVersion: rollback.version,
        deferredPeers: rollbackPush.deferred.length,
        conflictedPeers: rollbackPush.conflicts.length,
      });
      return;
    }

    const rollback = journal.rollback;
    if (!rollback) {
      this.recoveryOperationCount += 1;
      log("error", "Native storage configuration transaction is rolling back without a rollback configuration; journal retained", {
        nodeId: this.nodeId,
        attemptedVersion: journal.attempted.version,
      });
      return;
    }
    if (alreadyApplied(rollback) || active.version > rollback.version) {
      await this.clearConfigurationTransaction();
      audit("already_applied", "rollback configuration is installed or superseded");
      return;
    }
    if (active.version === rollback.version) {
      this.recoveryOperationCount += 1;
      log("error", "Native storage configuration rollback conflicts with the installed version; journal retained", {
        nodeId: this.nodeId,
        rollbackVersion: rollback.version,
      });
      return;
    }
    const push = await this.pushConfigurationForRecovery(
      journal.organizationId,
      journal.applicationId,
      rollback,
    );
    if (push.conflicts.length === 0 && push.deferred.length === 0) {
      await this.installConfiguration(rollback);
      await this.clearConfigurationTransaction();
      audit("rolled_back", "rollback configuration pushed to all peers after restart");
      return;
    }
    log("info", "Native storage configuration transaction rollback recovery deferred", {
      nodeId: this.nodeId,
      attemptedVersion: journal.attempted.version,
      rollbackVersion: rollback.version,
      deferredPeers: push.deferred.length,
      conflictedPeers: push.conflicts.length,
    });
  }

  private async installConfiguration(data: StorageConfiguration): Promise<void> {
    await this.atomicWrite(
      join(this.options.directory, "storage-config.json"),
      JSON.stringify(data),
    );
    this.activeConfiguration = data;
    this.configurationVersion = data.version;
    this.configurationHash = data.configurationHash;
  }

  private configurationAcknowledgement(
    status: "SYNCHRONIZED" | "ROLLED_BACK" | "PARTIAL_ROLLBACK",
    acknowledgedNodes: readonly string[],
  ): Record<string, unknown> {
    return {
      status,
      configurationVersion: this.activeConfiguration.version,
      configurationHash: this.activeConfiguration.configurationHash,
      replicationFactor: this.activeConfiguration.replicationFactor,
      minimumReplicas: this.activeConfiguration.minimumReplicas,
      nodeMembership: this.activeConfiguration.nodeMembership,
      acknowledgedNodes: [...new Set([this.nodeId, ...acknowledgedNodes])],
    };
  }

  private async sendConfigurationToPeer(
    peer: StorageNodePeer,
    organizationId: string,
    applicationId: string,
    config: StorageConfiguration,
  ): Promise<void> {
    const target = validateEndpoint(
      peer.endpoint,
      this.options.allowHttpLoopbackForTests === true,
    );
    const body = Buffer.from(JSON.stringify(config));
    const path = "/v1/config/apply";
    const headers = createStorageNodeAuthHeaders({
      method: "POST",
      path,
      sourceNodeId: this.nodeId,
      targetNodeId: peer.nodeId,
      credential: peer.credential,
      organizationId,
      applicationId,
      contentLength: body.length,
      bodySha256: digest(body),
    });
    const result = await this.sendJsonRequest(target, path, body, headers);
    if (result.statusCode !== 200) {
      let peerError = "";
      try {
        const parsed = JSON.parse(result.body) as { error?: unknown };
        peerError = typeof parsed.error === "string" ? parsed.error : "";
      } catch {
        peerError = "";
      }
      throw new PeerConfigurationRejectedError(result.statusCode, peerError);
    }
    const acknowledgement = JSON.parse(result.body) as {
      configurationVersion?: unknown;
      configurationHash?: unknown;
    };
    if (
      acknowledgement.configurationVersion !== config.version ||
      acknowledgement.configurationHash !== config.configurationHash
    ) {
      throw new Error("peer_configuration_acknowledgement_mismatch");
    }
  }

  private async metrics(response: ServerResponse): Promise<void> {
    const stats = await this.store.statistics();
    const pendingTombstones = await readdir(
      join(this.options.directory, "tombstones"),
    ).then(
      (entries) => entries.filter((name) => name.endsWith(".json")).length,
      () => 0,
    );
    const queue = this.prisma
      ? await this.prisma.persistentJob.count({
        where: {
          jobType: "NATIVE_STORAGE_REPLICATION",
          status: { in: ["QUEUED", "RUNNING", "RETRY_SCHEDULED"] },
        },
      })
      : [...this.jobsById.values()].filter((job) =>
        job.status === "PENDING" ||
        job.status === "IN_PROGRESS" ||
        job.status === "FAILED"
      ).length;
    const lines = [
      "# HELP novaedge_native_storage_node_available Node availability.",
      "# TYPE novaedge_native_storage_node_available gauge",
      `novaedge_native_storage_node_available{node_id="${this.nodeId}"} 1`,
      "# HELP novaedge_native_storage_capacity_bytes Maximum storage capacity.",
      "# TYPE novaedge_native_storage_capacity_bytes gauge",
      `novaedge_native_storage_capacity_bytes{node_id="${this.nodeId}"} ${this.options.maximumBytes}`,
      "# HELP novaedge_native_storage_used_bytes Used storage capacity.",
      "# TYPE novaedge_native_storage_used_bytes gauge",
      `novaedge_native_storage_used_bytes{node_id="${this.nodeId}"} ${stats.usedBytes}`,
      "# HELP novaedge_native_storage_object_count Stored object count.",
      "# TYPE novaedge_native_storage_object_count gauge",
      `novaedge_native_storage_object_count{node_id="${this.nodeId}"} ${stats.objectCount}`,
      "# HELP novaedge_native_replication_queue_depth Pending replication jobs.",
      "# TYPE novaedge_native_replication_queue_depth gauge",
      `novaedge_native_replication_queue_depth{node_id="${this.nodeId}"} ${queue}`,
      "# HELP novaedge_native_replication_success_total Replication acknowledgements.",
      "# TYPE novaedge_native_replication_success_total counter",
      `novaedge_native_replication_success_total{node_id="${this.nodeId}"} ${this.replicationSuccessCount}`,
      "# HELP novaedge_native_replication_failure_total Replication failures.",
      "# TYPE novaedge_native_replication_failure_total counter",
      `novaedge_native_replication_failure_total{node_id="${this.nodeId}"} ${this.replicationFailureCount}`,
      "# HELP novaedge_native_replication_integrity_failures_total Integrity failures.",
      "# TYPE novaedge_native_replication_integrity_failures_total counter",
      `novaedge_native_replication_integrity_failures_total{node_id="${this.nodeId}"} ${this.integrityFailureCount}`,
      "# HELP novaedge_native_replication_last_latency_ms Latest replication latency.",
      "# TYPE novaedge_native_replication_last_latency_ms gauge",
      `novaedge_native_replication_last_latency_ms{node_id="${this.nodeId}"} ${this.lastReplicationLatencyMs}`,
      "# HELP novaedge_native_delete_propagation_total Delete propagation acknowledgements.",
      "# TYPE novaedge_native_delete_propagation_total counter",
      `novaedge_native_delete_propagation_total{node_id="${this.nodeId}"} ${this.deletePropagationCount}`,
      "# HELP novaedge_native_recovery_operations_total Recovery operations.",
      "# TYPE novaedge_native_recovery_operations_total counter",
      `novaedge_native_recovery_operations_total{node_id="${this.nodeId}"} ${this.recoveryOperationCount}`,
      "# HELP novaedge_native_tombstone_gc_collected_total Tombstones garbage collected.",
      "# TYPE novaedge_native_tombstone_gc_collected_total counter",
      `novaedge_native_tombstone_gc_collected_total{node_id="${this.nodeId}"} ${this.tombstoneGcCollectedCount}`,
      "# HELP novaedge_native_tombstone_gc_failures_total Tombstone GC sweep failures.",
      "# TYPE novaedge_native_tombstone_gc_failures_total counter",
      `novaedge_native_tombstone_gc_failures_total{node_id="${this.nodeId}"} ${this.tombstoneGcFailureCount}`,
      "# HELP novaedge_native_tombstones_pending Tracked tombstones awaiting collection.",
      "# TYPE novaedge_native_tombstones_pending gauge",
      `novaedge_native_tombstones_pending{node_id="${this.nodeId}"} ${pendingTombstones}`,
    ].join("\n") + "\n";
    response.writeHead(200, {
      "content-type": "text/plain; version=0.0.4",
      "cache-control": "no-store",
    });
    response.end(lines);
  }

  private verifySignedBody(auth: AuthenticatedRequest, body: Buffer): void {
    if (
      body.length !== auth.contentLength ||
      !safeEqualHex(digest(body), auth.bodySha256)
    ) {
      throw new ObjectStoreError("Signed request body failed integrity validation", "INTEGRITY_ERROR");
    }
  }

  private assertAuthorizedScope(
    auth: AuthenticatedRequest,
    organizationId: string,
    applicationId: string,
  ): void {
    if (
      auth.organizationId !== organizationId ||
      auth.applicationId !== applicationId
    ) {
      throw new ObjectStoreError("Request scope does not match object identity", "INVALID_METADATA");
    }
  }

  private assertNoBodyTransferEncoding(request: IncomingMessage): void {
    const transferEncodings: string[] = [];
    for (let index = 0; index < request.rawHeaders.length; index += 2) {
      if (request.rawHeaders[index]?.toLowerCase() === "transfer-encoding") {
        transferEncodings.push(request.rawHeaders[index + 1] ?? "");
      }
    }
    if (transferEncodings.length > 0) {
      throw new ObjectStoreError("Transfer-Encoding is not allowed on storage requests", "INVALID_METADATA");
    }
  }

  private assertHttpContentLength(
    request: IncomingMessage,
    signedLength: number,
  ): void {
    const lengths: string[] = [];
    for (let index = 0; index < request.rawHeaders.length; index += 2) {
      if (request.rawHeaders[index]?.toLowerCase() === "content-length") {
        lengths.push(request.rawHeaders[index + 1] ?? "");
      }
    }
    if (
      lengths.length !== 1 ||
      lengths[0] !== String(signedLength) ||
      request.headers["transfer-encoding"] !== undefined
    ) {
      throw new ObjectStoreError("HTTP content length does not match signed length", "INVALID_METADATA");
    }
  }

  private beginTransfer(): void {
    if (this.activeTransfers >= 32) {
      throw new ObjectStoreError("Storage-node transfer capacity is exhausted", "STORAGE_LIMIT");
    }
    this.activeTransfers += 1;
  }

  private async atomicWrite(path: string, content: string): Promise<void> {
    const temporaryPath = `${path}.${randomUUID()}.tmp`;
    const handle = await open(
      temporaryPath,
      constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW,
      0o600,
    );
    try {
      await handle.writeFile(content);
      await handle.sync();
    } finally {
      await handle.close();
    }
    await import("node:fs/promises").then((fs) => fs.rename(temporaryPath, path));
    const parent = await open(join(path, ".."), constants.O_RDONLY).catch(() => null);
    if (parent) {
      try {
        await parent.sync();
      } finally {
        await parent.close();
      }
    }
  }
}

export function storageNodeOptionsFromEnvironment(
  environment: NodeJS.ProcessEnv,
): NativeStorageNodeOptions {
  const nodeId = environment.STORAGE_NODE_ID?.trim() ?? "";
  const host = environment.STORAGE_NODE_HOST?.trim() || "127.0.0.1";
  const port = Number(environment.STORAGE_NODE_PORT ?? "0");
  const directory = environment.STORAGE_NODE_DIRECTORY?.trim() ?? "";
  const maxBytes = Number(environment.STORAGE_NODE_MAX_BYTES ?? String(512 * 1024 * 1024));
  const maximumObjectBytes = Number(
    environment.STORAGE_NODE_MAX_OBJECT_BYTES ?? String(64 * 1024 * 1024),
  );
  const maximumReplicas = Number(environment.STORAGE_NODE_REPLICATION_FACTOR ?? "2");
  const minimumReplicaCount = Number(environment.STORAGE_NODE_MINIMUM_REPLICAS ?? "2");
  const maximumRetries = Number(environment.STORAGE_NODE_MAX_RETRIES ?? "3");
  const requestTimeoutMs = Number(environment.STORAGE_NODE_TIMEOUT_MS ?? "10000");
  const databaseUrl = environment.STORAGE_NODE_DATABASE_URL?.trim();
  const workerId = environment.STORAGE_NODE_QUEUE_WORKER_ID?.trim();
  const workerToken = environment.STORAGE_NODE_QUEUE_WORKER_TOKEN?.trim();
  if (
    Boolean(databaseUrl) !== Boolean(workerId) ||
    Boolean(databaseUrl) !== Boolean(workerToken)
  ) {
    throw new Error(
      "PostgreSQL coordination requires a database URL and queue-worker credentials",
    );
  }
  let peers: StorageNodePeer[];
  let clientOrganizationIds: string[];
  try {
    peers = z.array(z.object({
      nodeId: z.string().regex(uuidPattern),
      endpoint: z.string().url(),
      credential: z.string().min(32).max(512),
      organizationIds: z.array(z.string().regex(uuidPattern)).min(1).max(1_000),
    }).strict()).max(32).parse(JSON.parse(environment.STORAGE_NODE_PEERS ?? "[]")) as StorageNodePeer[];
    clientOrganizationIds = z.array(z.string().regex(uuidPattern)).min(1).max(1_000)
      .parse(JSON.parse(environment.STORAGE_NODE_CLIENT_ORGANIZATIONS ?? "[]"));
  } catch {
    throw new Error("Storage-node peer or tenant authorization configuration is invalid");
  }
  const tlsKeyFile = environment.STORAGE_NODE_TLS_KEY_FILE?.trim();
  const tlsCertificateFile = environment.STORAGE_NODE_TLS_CERTIFICATE_FILE?.trim();
  if (Boolean(tlsKeyFile) !== Boolean(tlsCertificateFile)) {
    throw new Error("Storage-node TLS key and certificate must be configured together");
  }
  if (!directory || !uuidPattern.test(nodeId)) {
    throw new Error("Storage-node identity and absolute storage directory are required");
  }
  return {
    nodeId,
    host,
    port,
    directory,
    maximumBytes: maxBytes,
    maximumObjectBytes,
    maximumReplicas,
    minimumReplicaCount,
    maximumRetries,
    requestTimeoutMs,
    peers,
    clientCredential: environment.STORAGE_NODE_CLIENT_CREDENTIAL ?? "",
    clientOrganizationIds,
    ...(databaseUrl && workerId && workerToken
      ? {
        databaseUrl,
        queueWorkerCredentials: { workerId, token: workerToken },
        queueLeaseDurationMs: Number(
          environment.STORAGE_NODE_QUEUE_LEASE_MS ?? "30000",
        ),
      }
      : {}),
    ...(environment.STORAGE_NODE_REGION_ID?.trim()
      ? { regionId: environment.STORAGE_NODE_REGION_ID.trim() }
      : {}),
    tombstoneGcGraceMs: Number(
      environment.STORAGE_NODE_TOMBSTONE_GC_GRACE_MS ?? String(86_400_000),
    ),
    tombstoneGcIntervalMs: Number(
      environment.STORAGE_NODE_TOMBSTONE_GC_INTERVAL_MS ?? String(3_600_000),
    ),
    tombstoneGcBatchSize: Number(
      environment.STORAGE_NODE_TOMBSTONE_GC_BATCH_SIZE ?? "100",
    ),
    jobRetentionMs: Number(
      environment.STORAGE_NODE_JOB_RETENTION_MS ?? String(604_800_000),
    ),
    ...(tlsKeyFile && tlsCertificateFile
      ? {
        tls: {
            key: readFileSync(tlsKeyFile),
            certificate: readFileSync(tlsCertificateFile),
        },
      }
      : {}),
    allowHttpLoopbackForTests:
      environment.NODE_ENV === "test" &&
      environment.STORAGE_NODE_ALLOW_HTTP_LOOPBACK_TESTS === "true",
  };
}

export async function startNativeStorageNode(
  environment: NodeJS.ProcessEnv = process.env,
): Promise<{ readonly node: NativeStorageNodeServer; readonly close: () => Promise<void> }> {
  const node = new NativeStorageNodeServer(storageNodeOptionsFromEnvironment(environment));
  try {
    await node.listen();
  } catch (error) {
    await node.close();
    throw error;
  }
  return { node, close: () => node.close() };
}

export type StorageNodeReplicationStatus = z.infer<typeof replicationJobSchema>["status"];
