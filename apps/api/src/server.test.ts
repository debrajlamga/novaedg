import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { once } from "node:events";
import dgram from "node:dgram";
import http from "node:http";
import net from "node:net";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import dnsPacket, { DNSSEC_OK } from "dns-packet";
import { createAppServer, markServerDraining } from "./app.js";
import { startServer } from "./server.js";
import { AuthoritativeDnsServer } from "./authoritative-dns.js";
import { readConfig } from "./config.js";
import {
  createTlsEncryptionKeyProvider,
  decryptTlsSecretWithProvider,
  encryptTlsSecretWithProvider,
} from "./tls-crypto.js";
import { rotateStoredTlsKeys } from "./tls-key-rotation.js";
import { createPrismaClient } from "./database.js";
import {
  getTestDatabaseUrl as getVerifiedTestDatabaseUrl,
  verifyTestDatabaseIdentity as verifyVerifiedTestDatabaseIdentity,
} from "./test-database-safety.js";
import { dnskeyDsDigest } from "./dnssec.js";
import {
  ACCESS_COOKIE,
  createOpaqueToken,
  digestToken,
  REFRESH_COOKIE,
} from "./security.js";
import {
  decryptEmailPayload,
  SYSTEM_MAIL_ORGANIZATION_ID,
} from "./email-content.js";
import { generateEmailDkimKey } from "./email-dkim.js";
import {
  runDnssecSigningJobs,
  startDnssecSigningLeaseRenewal,
} from "./dnssec-signing-jobs.js";
import {
  activateProxyConfigurationVersion,
  configurationHash,
  createProxyConfigurationVersion,
  deactivateProxyApplication,
} from "./proxy-control.js";
import {
  parseProxyCachePurgeBatch,
  parseProxyRuntimeManifest,
  readProxySyncFile,
  writeProxySyncFile,
} from "./proxy-sync-protocol.js";
import { createProxyHttpServer } from "./proxy-runtime.js";
import { parseProxyConfiguration } from "./proxy-config.js";
import { parseOpenApiSpec } from "./api-security.js";
import { ProxyCacheStorage } from "./proxy-cache-store.js";
import {
  PrismaProxyAnalyticsStorage,
  ProxyAnalyticsWriter,
} from "./proxy-analytics.js";
import { startProxySynchronizationWorker } from "./proxy-synchronization-worker.js";
import { startProxyOriginHealthWorker } from "./proxy-origin-health-worker.js";
import { startTlsCertificateWorker } from "./tls-certificate-worker.js";
import {
  issueQueueWorkerIdentity,
  revokeQueueWorkerIdentity,
  type QueueWorkerCredentials,
} from "./queue-worker-auth.js";
import type { Prisma, PrismaClient } from "./generated/prisma/client.js";

const origin = "http://localhost:3000";
const password = "a-long-test-password-2026";
const testDnssecMasterKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const hasDelv = spawnSync("delv", ["-v"], { encoding: "utf8" }).status === 0;
let ownerCookieForCsrf = "";

async function unusedTcpPort(): Promise<number> {
  const server = net.createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("Unable to allocate a worker health port");
  }
  await new Promise<void>((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
  return address.port;
}

function dnssecPacket(name: string, type: "A" | "DNSKEY" | "RRSIG"): Buffer {
  return dnsPacket.encode({
    type: "query",
    id: 907,
    flags: 0,
    questions: [{ type, name, class: "IN" }],
    additionals: [{
      type: "OPT",
      name: ".",
      udpPayloadSize: 1232,
      extendedRcode: 0,
      ednsVersion: 0,
      flags: DNSSEC_OK,
      flag_do: true,
      options: [],
    }],
  });
}

function queryAuthoritativeUdp(port: number, query: Buffer): Promise<Buffer> {
  const socket = dgram.createSocket("udp4");
  return new Promise((resolve, reject) => {
    socket.once("error", (error) => {
      socket.close();
      reject(error);
    });
    socket.once("message", (response) => {
      socket.close();
      resolve(Buffer.from(response));
    });
    socket.send(query, port, "127.0.0.1", (error) => {
      if (error) {
        socket.close();
        reject(error);
      }
    });
  });
}

function queryAuthoritativeTcp(port: number, query: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(port, "127.0.0.1");
    let output = Buffer.alloc(0);
    socket.once("error", reject);
    socket.on("data", (chunk) => {
      output = Buffer.concat([output, Buffer.from(chunk)]);
      if (output.length < 2) return;
      const length = output.readUInt16BE(0);
      if (output.length < length + 2) return;
      socket.destroy();
      resolve(output.subarray(2, length + 2));
    });
    socket.once("connect", () => {
      socket.write(dnsPacket.streamEncode(dnsPacket.decode(query)));
    });
  });
}

async function validateWithDelv(
  anchorFile: string,
  zoneName: string,
  port: number,
  name: string,
  type: string,
): Promise<string> {
  return await new Promise((resolve, reject) => {
    const child = spawn(
      "delv",
      [
        "-a",
        anchorFile,
        `+root=${zoneName}`,
        "@127.0.0.1",
        "-p",
        String(port),
        name,
        type,
        "+dnssec",
        "+vtrace",
      ],
      { timeout: 10_000, stdio: ["ignore", "pipe", "pipe"] },
    );
    let output = "";
    child.stdout.setEncoding("utf8").on("data", (chunk: string) => {
      output += chunk;
    });
    child.stderr.setEncoding("utf8").on("data", (chunk: string) => {
      output += chunk;
    });
    child.once("error", reject);
    child.once("close", () => resolve(output));
  });
}

async function startLocalSigningWorker(
  prisma: PrismaClient,
  input: {
  readonly databaseUrl: string;
  readonly jwtSecret: string;
  readonly dnssecMasterKey: string;
  readonly maxRetries?: number;
  readonly pauseAtFirstSign?: boolean;
  readonly proxySyncDirectory?: string;
  },
): Promise<{
  readonly workerId: string;
  readonly child: ChildProcess;
  readonly output: () => string;
  readonly signingStarted: Promise<void>;
}> {
  const issuedWorker = await issueQueueWorkerIdentity(
    prisma,
    `m17-dnssec-${randomUUID()}`,
  );
  const credentials: QueueWorkerCredentials = {
    workerId: issuedWorker.workerId,
    token: issuedWorker.token,
  };
  const healthPort = await unusedTcpPort();
  const args = input.pauseAtFirstSign
    ? [
      "--import",
      "./test-fixtures/pause-on-first-sign.mjs",
      "--import",
      "tsx",
      "src/worker.ts",
    ]
    : ["--import", "tsx", "src/worker.ts"];
  const child = spawn(
    process.execPath,
    args,
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        NODE_ENV: "test",
        EMAIL_VERIFICATION_REQUIRED: "false",
        DATABASE_URL: input.databaseUrl,
        JWT_SECRET: input.jwtSecret,
        CORS_ORIGINS: origin,
        DNSSEC_MASTER_KEY: input.dnssecMasterKey,
        DNS_RESOLVERS: "127.0.0.1",
        DNS_LOOKUP_TIMEOUT_MS: "100",
        WORKER_ENABLED: "true",
        API_HOST: "127.0.0.1",
        API_PORT: String(healthPort),
        QUEUE_WORKER_ID: credentials.workerId,
        QUEUE_WORKER_TOKEN: credentials.token,
        WORKER_CONCURRENCY: "1",
        WORKER_POLL_INTERVAL: "1000",
        WORKER_MAX_RETRIES: String(input.maxRetries ?? 4),
        PROXY_SYNC_DIR:
          input.proxySyncDirectory ??
          join(tmpdir(), `novaedge-signing-worker-sync-${process.pid}`),
      },
      stdio: ["ignore", "pipe", "pipe", "ipc"],
    },
  );
  let capturedOutput = "";
  let signalSigningStarted!: () => void;
  const signingStarted = new Promise<void>((resolve) => {
    signalSigningStarted = resolve;
  });
  if (!child.stdout || !child.stderr) {
    throw new Error("Local signing worker pipes were not configured");
  }
  const capture = (chunk: Buffer): void => {
    capturedOutput = `${capturedOutput}${chunk.toString("utf8")}`.slice(-8_000);
  };
  child.stdout.on("data", capture);
  child.stderr.on("data", capture);
  child.on("message", (message: unknown) => {
    if (
      typeof message === "object" &&
      message !== null &&
      "type" in message &&
      message.type === "dnssec-crypto-sign-entered"
    ) {
      signalSigningStarted();
    }
  });
  return {
    workerId: credentials.workerId,
    child,
    output: () => capturedOutput,
    signingStarted,
  };
}

async function waitForSigningToStart(
  worker: Awaited<ReturnType<typeof startLocalSigningWorker>>,
): Promise<void> {
  let timeout: NodeJS.Timeout | undefined;
  try {
    await Promise.race([
      worker.signingStarted,
      new Promise<never>((_, reject) => {
        timeout = setTimeout(
          () => reject(new Error(`Worker never entered crypto signing: ${worker.output()}`)),
          20_000,
        );
      }),
    ]);
  } finally {
    if (timeout) clearTimeout(timeout);
  }
}

async function killLocalSigningWorkerAbruptly(
  child: ChildProcess,
): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) {
    assert.equal(child.signalCode, "SIGKILL");
    return;
  }
  const exited = new Promise<{
    readonly code: number | null;
    readonly signal: NodeJS.Signals | null;
  }>((resolve) => {
    child.once("exit", (code, signal) => resolve({ code, signal }));
  });
  child.kill("SIGKILL");
  const result = await Promise.race([
    exited,
    new Promise<"timeout">((resolve) => {
      setTimeout(() => resolve("timeout"), 8_000).unref();
    }),
  ]);
  if (result === "timeout") {
    child.kill("SIGKILL");
    await exited;
    throw new Error("Local signing worker did not terminate after SIGKILL");
  }
  assert.equal(result.signal, "SIGKILL");
}

async function waitForSigningJobStatus(
  prisma: PrismaClient,
  zoneId: string,
  expectedStatus: "WAITING_ROLLOVER" | "SUCCEEDED",
  worker: { readonly child: ChildProcess; readonly output: () => string },
): Promise<void> {
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    const job = await prisma.dnssecSigningJob.findUniqueOrThrow({
      where: { zoneId },
    });
    if (job.status === expectedStatus) return;
    if (worker.child.exitCode !== null || worker.child.signalCode !== null) {
      throw new Error(
        `Signing worker exited before ${expectedStatus}: ${worker.output()}`,
      );
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(
    `Signing job did not reach ${expectedStatus}: ${worker.output()}`,
  );
}

async function stopLocalSigningWorker(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const exited = new Promise<{
    readonly code: number | null;
    readonly signal: NodeJS.Signals | null;
  }>((resolve) => {
    child.once("exit", (code, signal) => resolve({ code, signal }));
  });
  child.kill("SIGTERM");
  const result = await Promise.race([
    exited,
    new Promise<"timeout">((resolve) => {
      setTimeout(() => resolve("timeout"), 8_000).unref();
    }),
  ]);
  if (result === "timeout") {
    child.kill("SIGKILL");
    await exited;
    throw new Error("Local signing worker did not stop after SIGTERM");
  }
  assert.equal(result.code, 0, "Local signing worker exited unsuccessfully");
  assert.equal(result.signal, null, "Local signing worker was not shut down gracefully");
}

async function runLocalSigningWorkerUntil(
  prisma: PrismaClient,
  zoneId: string,
  expectedStatus: "WAITING_ROLLOVER" | "SUCCEEDED",
  input: {
    readonly databaseUrl: string;
    readonly jwtSecret: string;
    readonly dnssecMasterKey: string;
    readonly maxRetries?: number;
  },
): Promise<void> {
  const worker = await startLocalSigningWorker(prisma, input);
  try {
    await waitForSigningJobStatus(prisma, zoneId, expectedStatus, worker);
  } finally {
    try {
      await stopLocalSigningWorker(worker.child);
    } finally {
      await revokeQueueWorkerIdentity(prisma, worker.workerId);
    }
  }
}

function injectSnapshotConstructionFailure(
  prisma: PrismaClient,
  failureOnSignature: number,
): { readonly restore: () => void; readonly writes: () => number } {
  const originalTransaction = prisma.$transaction.bind(prisma);
  let signatureWrites = 0;
  const injectedTransaction = async <T>(
    callback: (transaction: Prisma.TransactionClient) => Promise<T>,
  ): Promise<T> =>
    await originalTransaction(async (transaction) => {
      const signatureDelegate = new Proxy(transaction.dnssecSignature, {
        get(target, property, receiver) {
          if (property === "create") {
            const create = target.create.bind(target);
            return async (args: Parameters<typeof target.create>[0]) => {
              signatureWrites += 1;
              if (signatureWrites === failureOnSignature) {
                throw new Error("Injected signed-snapshot construction failure");
              }
              return await create(args);
            };
          }
          return Reflect.get(target, property, receiver);
        },
      });
      const transactionProxy = new Proxy(transaction, {
        get(target, property, receiver) {
          if (property === "dnssecSignature") return signatureDelegate;
          return Reflect.get(target, property, receiver);
        },
      });
      return await callback(transactionProxy);
    });
  Object.defineProperty(prisma, "$transaction", {
    configurable: true,
    value: injectedTransaction,
  });
  return {
    restore: () => {
      Object.defineProperty(prisma, "$transaction", {
        configurable: true,
        value: originalTransaction,
      });
    },
    writes: () => signatureWrites,
  };
}

async function assertServedRolloverSnapshot(input: {
  readonly manager: ConstructorParameters<typeof AuthoritativeDnsServer>[0];
  readonly domain: string;
  readonly ksk: {
    readonly flags: number;
    readonly algorithm: number;
    readonly keyTag: number;
    readonly publicKey: string;
  };
  readonly expectedDnskeyCount: number;
  readonly expectedASignatureCount: number;
  readonly expectedASignatureKeyTags?: readonly number[];
  readonly forbiddenPublishedDnskeys?: readonly string[];
}): Promise<string | null> {
  const server = new AuthoritativeDnsServer(
    input.manager,
    "127.0.0.1",
    "127.0.0.1",
    0,
    0,
  );
  await server.start();
  let temporaryDirectory: string | null = null;
  try {
    const udpPort = server.getStatus().udpPort;
    const tcpPort = server.getStatus().tcpPort;
    assert.ok(udpPort);
    assert.ok(tcpPort);
    const dnskeyResponse = dnsPacket.decode(
      await queryAuthoritativeUdp(
        udpPort,
        dnssecPacket(input.domain, "DNSKEY"),
      ),
    );
    assert.equal(dnskeyResponse.flags! & 0x0f, 0);
    const publishedDnskeys = dnskeyResponse.answers?.filter(
      (answer) => answer.type === "DNSKEY",
    ) ?? [];
    assert.equal(publishedDnskeys.length, input.expectedDnskeyCount);
    for (const forbiddenDnskey of input.forbiddenPublishedDnskeys ?? []) {
      assert.equal(
        publishedDnskeys.some(
          (answer) =>
            answer.type === "DNSKEY" &&
            Buffer.from(answer.data.key).toString("base64") === forbiddenDnskey,
        ),
        false,
        `Retired DNSKEY ${forbiddenDnskey} is still served`,
      );
    }
    assert.ok(
      dnskeyResponse.answers?.some(
        (answer) => answer.type === "RRSIG" && answer.data.typeCovered === "DNSKEY",
      ),
    );
    const rrsigQuery = dnssecPacket(input.domain, "RRSIG");
    const truncatedRrsigResponse = dnsPacket.decode(
      await queryAuthoritativeUdp(udpPort, rrsigQuery),
    );
    const udpRrsigCount = truncatedRrsigResponse.answers?.filter(
      (answer) => answer.type === "RRSIG" && answer.data.typeCovered === "A",
    ).length ?? 0;
    assert.ok(
      truncatedRrsigResponse.flag_tc || udpRrsigCount === input.expectedASignatureCount,
      `Incomplete UDP RRSIG response without truncation: ${
        JSON.stringify({
          flags: truncatedRrsigResponse.flags,
          flagTc: truncatedRrsigResponse.flag_tc,
          answerCount: truncatedRrsigResponse.answers?.length ?? 0,
          udpRrsigCount,
        })
      }`,
    );
    const rrsigResponse = dnsPacket.decode(
      await queryAuthoritativeTcp(tcpPort, rrsigQuery),
    );
    assert.equal(rrsigResponse.flags! & 0x0f, 0);
    assert.equal(
      rrsigResponse.answers?.filter(
        (answer) => answer.type === "RRSIG" && answer.data.typeCovered === "A",
      ).length,
      input.expectedASignatureCount,
    );
    const aResponse = dnsPacket.decode(
      await queryAuthoritativeUdp(udpPort, dnssecPacket(input.domain, "A")),
    );
    assert.equal(aResponse.flags! & 0x0f, 0);
    const aSignatures = aResponse.answers?.filter(
      (answer) => answer.type === "RRSIG" && answer.data.typeCovered === "A",
    ) ?? [];
    assert.equal(aSignatures.length, input.expectedASignatureCount);
    if (input.expectedASignatureKeyTags) {
      assert.deepEqual(
        aSignatures.map((answer) =>
          answer.type === "RRSIG" ? answer.data.keyTag : 0
        )
          .sort((left, right) => left - right),
        [...input.expectedASignatureKeyTags].sort((left, right) => left - right),
      );
    }

    if (!hasDelv) return null;
    temporaryDirectory = await mkdtemp(join(tmpdir(), "novaedge-db-rollover-"));
    const anchorFile = join(temporaryDirectory, "anchor.key");
    const publicKey = Buffer.from(input.ksk.publicKey, "base64");
    const digest = dnskeyDsDigest(input.domain, {
      flags: input.ksk.flags,
      algorithm: input.ksk.algorithm,
      publicKey,
    });
    await writeFile(
      anchorFile,
      `trust-anchors { "${input.domain}." static-ds ${input.ksk.keyTag} ${input.ksk.algorithm} 2 "${digest}"; };\n`,
    );
    const output = await validateWithDelv(
      anchorFile,
      input.domain,
      udpPort,
      input.domain,
      "A",
    );
    assert.match(output, /fully validated/i, output);
    return output;
  } finally {
    await server.stop();
    if (temporaryDirectory) {
      await rm(temporaryDirectory, { recursive: true, force: true });
    }
  }
}

function responseCookie(
  headers: { readonly "set-cookie"?: string | string[] | undefined },
  name: string,
): string {
  const rawCookies = headers["set-cookie"];
  const cookies = Array.isArray(rawCookies)
    ? rawCookies
    : rawCookies
      ? [rawCookies]
      : [];
  const cookie = cookies.find((value) => value.startsWith(`${name}=`));
  assert.ok(cookie, `expected ${name} cookie`);
  return cookie.split(";", 1)[0] ?? "";
}

function cookieHeader(...cookies: string[]): string {
  return cookies.filter(Boolean).join("; ");
}

async function organizationInvitationToken(
  prisma: PrismaClient,
  config: ReturnType<typeof readConfig>,
  recipient: string,
): Promise<{ readonly idempotencyKey: string; readonly token: string }> {
  const messages = await prisma.emailMessage.findMany({
    where: {
      organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
      idempotencyKey: { startsWith: "organization-invitation:" },
    },
    orderBy: [{ createdAt: "desc" }, { id: "desc" }],
    take: 100,
  });
  for (const message of messages) {
    const payload = decryptEmailPayload(config, message);
    if (
      payload.templateId !== "organization_invitation" ||
      payload.recipients[0] !== recipient
    ) {
      continue;
    }
    const match = /#token=([A-Za-z0-9_-]{43})/.exec(payload.text ?? "");
    assert.ok(match?.[1], "the invitation email must contain a fragment token");
    return { idempotencyKey: message.idempotencyKey, token: match[1] };
  }
  throw new Error("Queued organization invitation email was not found");
}

async function waitForProxyManifestHash(
  directory: string,
  applicationHash: string,
  versionId: string,
): Promise<ReturnType<typeof parseProxyRuntimeManifest>> {
  const deadline = Date.now() + 3_000;
  while (Date.now() < deadline) {
    const raw = await readProxySyncFile(directory, "manifest.json");
    if (raw !== null) {
      const manifest = parseProxyRuntimeManifest(raw);
      if (
        manifest.applications[0]?.hash === applicationHash &&
        manifest.applications[0]?.versionId === versionId
      ) {
        return manifest;
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error(`Proxy worker did not publish application snapshot ${versionId}`);
}

async function waitForProxySyncStatus(
  prisma: PrismaClient,
  proxyApplicationId: string,
  status: "RUNTIME_UNAVAILABLE" | "SYNCHRONIZED",
): Promise<void> {
  const deadline = Date.now() + 3_000;
  while (Date.now() < deadline) {
    const synchronization = await prisma.proxySynchronization.findUnique({
      where: { proxyApplicationId },
      select: { status: true },
    });
    if (synchronization?.status === status) return;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error(`Proxy synchronization did not reach ${status}`);
}

async function waitForCondition(
  predicate: () => Promise<boolean>,
  failureMessage: string,
  timeoutMs = 5_000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error(failureMessage);
}

function getTestDatabaseUrl(): string {
  return getVerifiedTestDatabaseUrl();
}

async function verifyTestDatabaseIdentity(
  prisma: PrismaClient,
  databaseUrl: string,
): Promise<void> {
  await verifyVerifiedTestDatabaseIdentity(prisma, databaseUrl);
}

test("integration tests refuse non-local or non-dedicated databases", () => {
  const keys = [
    "DATABASE_URL",
    "TEST_DATABASE_URL",
    "TEST_DATABASE_NAME",
    "TEST_DATABASE_HOST",
    "TEST_DATABASE_PORT",
    "TEST_DATABASE_SYSTEM_IDENTIFIER",
    "TEST_DATABASE_ENVIRONMENT",
    "TEST_DATABASE_DISPOSABLE",
    "TEST_DATABASE_RUN_ID",
  ] as const;
  const originalValues = new Map(keys.map((key) => [key, process.env[key]]));
  const runId = "m14_5_run_001";
  const databaseName = `novaedge_${runId}_test`;
  try {
    process.env.DATABASE_URL = `postgresql://app:app@127.0.0.1:5432/${databaseName}`;
    process.env.TEST_DATABASE_URL = `postgresql://test:test@127.0.0.1:5432/${databaseName}?schema=public`;
    process.env.TEST_DATABASE_NAME = databaseName;
    process.env.TEST_DATABASE_HOST = "127.0.0.1";
    process.env.TEST_DATABASE_PORT = "5432";
    process.env.TEST_DATABASE_SYSTEM_IDENTIFIER = "1234567890";
    process.env.TEST_DATABASE_ENVIRONMENT = "test";
    process.env.TEST_DATABASE_DISPOSABLE = "true";
    process.env.TEST_DATABASE_RUN_ID = runId;
    assert.equal(getTestDatabaseUrl(), process.env.TEST_DATABASE_URL);

    process.env.TEST_DATABASE_URL =
      "postgresql://test:test@database.example:5432/novaedge_test?schema=public";
    assert.throws(getTestDatabaseUrl, /approved local PostgreSQL host/);

    process.env.TEST_DATABASE_HOST = "localhost";
    process.env.TEST_DATABASE_URL =
      "postgresql://test:test@localhost:5432/novaedge?schema=public";
    assert.throws(getTestDatabaseUrl, /uniquely named disposable _test database/);

    process.env.TEST_DATABASE_HOST = "127.0.0.1";
    process.env.TEST_DATABASE_URL =
      "postgresql://test:test@127.0.0.1:5432/novaedge_dev";
    process.env.TEST_DATABASE_NAME = "novaedge_dev";
    assert.throws(getTestDatabaseUrl, /uniquely named disposable _test database/);

    process.env.TEST_DATABASE_URL =
      "postgresql://test:test@127.0.0.1:5432/novaedge_m2_dev";
    process.env.TEST_DATABASE_NAME = "novaedge_m2_dev";
    assert.throws(getTestDatabaseUrl, /uniquely named disposable _test database/);

    process.env.DATABASE_URL =
      "postgresql://app:app@127.0.0.1:5432/novaedge_m2_dev";
    process.env.TEST_DATABASE_URL =
      `postgresql://test:test@127.0.0.1:5432/${databaseName}?schema=public`;
    process.env.TEST_DATABASE_NAME = databaseName;
    assert.throws(getTestDatabaseUrl, /DATABASE_URL conflicts/);
  } finally {
    for (const [key, value] of originalValues) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

async function clearTestData(prisma: PrismaClient): Promise<void> {
  await verifyTestDatabaseIdentity(prisma, getTestDatabaseUrl());
  await prisma.$executeRaw`
    TRUNCATE TABLE "ProxyCachePurgeRequest",
      "ProxyTrafficMinute",
      "ProxySynchronization",
      "ProxyActivation",
      "ProxyConfigurationVersion",
      "ProxyOrigin",
      "ProxyHostname",
      "ProxyApplication"
    CASCADE
  `;
  await prisma.proxyRuntimeSyncState.deleteMany();
  await prisma.dnssecSignature.deleteMany();
  await prisma.dnssecNsec.deleteMany();
  await prisma.dnssecState.deleteMany();
  await prisma.dnssecKey.deleteMany();
  await prisma.authoritativeTransfer.deleteMany();
  await prisma.authoritativeZoneState.deleteMany();
  await prisma.domainMonitorAttempt.deleteMany();
  await prisma.domainMonitoringJob.deleteMany();
  await prisma.domainEvent.deleteMany();
  await prisma.domainNameserver.deleteMany();
  await prisma.domainSettings.deleteMany();
  await prisma.domainVerification.deleteMany();
  await prisma.managedDomain.deleteMany();
  await prisma.dnsImportJob.deleteMany();
  await prisma.dnsChangeLog.deleteMany();
  await prisma.dnsRecord.deleteMany();
  await prisma.dnsZoneSoa.deleteMany();
  await prisma.dnsZone.deleteMany();
  await prisma.queueWorkerHeartbeat.deleteMany();
  await prisma.queueWorkerCredential.deleteMany();
  await prisma.queueWorkerIdentity.deleteMany();
  await prisma.persistentJobAttempt.deleteMany();
  await prisma.persistentJob.deleteMany();
  await prisma.rateLimitPolicy.deleteMany();
  await prisma.rateLimitHit.deleteMany();
  await prisma.rateLimitTokenBucket.deleteMany();
  await prisma.rateLimitIdentityKey.deleteMany();
  await prisma.auditLog.deleteMany();
  await prisma.apiKey.deleteMany();
  await prisma.refreshToken.deleteMany();
  await prisma.project.deleteMany();
  await prisma.organizationMember.deleteMany();
  await prisma.organization.deleteMany({
    where: { id: { not: SYSTEM_MAIL_ORGANIZATION_ID } },
  });
  await prisma.user.deleteMany();
  await prisma.rateLimitBucket.deleteMany();
}

test("M2 API authentication, tenant authorization and API-key integration", async (suite) => {
  const systemEmailDomainName = `m2-${randomUUID().slice(0, 8)}.system.example.test`;
  const config = readConfig({
    ...process.env,
    NODE_ENV: "test",
    EMAIL_VERIFICATION_REQUIRED: "false",
    DATABASE_URL: getTestDatabaseUrl(),
    JWT_SECRET: process.env.JWT_SECRET ?? "test-only-secret-that-is-at-least-32-bytes",
    CORS_ORIGINS: origin,
    PROXY_SYNC_DIR: join(tmpdir(), "novaedge-proxy-sync-api-test"),
    DNS_RESOLVERS: "127.0.0.1",
    DNS_LOOKUP_TIMEOUT_MS: "100",
    DNSSEC_MASTER_KEY: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    CERTIFICATE_MASTER_KEY: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    EMAIL_ENCRYPTION_KEYRING_JSON: JSON.stringify({ 1: "2a".repeat(32) }),
    EMAIL_FROM_ADDRESS: `noreply@${systemEmailDomainName}`,
    WEB_URL: origin,
  });
  const prisma = createPrismaClient(config.databaseUrl);
  await prisma.$connect();
  await verifyTestDatabaseIdentity(prisma, config.databaseUrl);
  await clearTestData(prisma);
  assert.ok(
    await prisma.organization.findUnique({
      where: { id: SYSTEM_MAIL_ORGANIZATION_ID },
    }),
    "test cleanup must preserve the reserved system mail organization",
  );

  const app = createAppServer(config, prisma);
  await app.ready();
  const systemInvitationEmailKeys = new Set<string>();
  const quotaWindowStart = new Date();
  quotaWindowStart.setUTCHours(0, 0, 0, 0);
  const systemEmailQuotaSnapshot = await prisma.emailDeliveryQuota.findMany({
    where: {
      organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
      windowStart: quotaWindowStart,
    },
  });
  const systemDkim = generateEmailDkimKey(config);
  const systemDomain = await prisma.$transaction(async (transaction) => {
    const domain = await transaction.emailSenderDomain.create({
      data: {
        organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
        domain: systemEmailDomainName,
        verificationTokenHash: randomUUID().replaceAll("-", "").padEnd(64, "0"),
        verifiedAt: new Date(),
      },
    });
    await transaction.emailDkimKey.create({
      data: {
        organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
        senderDomainId: domain.id,
        selector: systemDkim.selector,
        publicKey: systemDkim.publicKey,
        privateKeyCiphertext: Uint8Array.from(systemDkim.encrypted.privateKeyCiphertext),
        privateKeyIv: Uint8Array.from(systemDkim.encrypted.privateKeyIv),
        privateKeyTag: Uint8Array.from(systemDkim.encrypted.privateKeyTag),
        encryptionKeyVersion: systemDkim.encrypted.encryptionKeyVersion,
        activatedAt: new Date(),
      },
    });
    return domain;
  });
  suite.after(async () => {
    try {
      if (systemInvitationEmailKeys.size > 0) {
        const messages = await prisma.emailMessage.findMany({
          where: {
            organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
            idempotencyKey: { in: [...systemInvitationEmailKeys] },
          },
          select: { id: true },
        });
        const messageIds = messages.map((message) => message.id);
        await prisma.emailDeliveryAttempt.deleteMany({
          where: { messageId: { in: messageIds } },
        });
        await prisma.emailMessage.deleteMany({
          where: {
            organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
            idempotencyKey: { in: [...systemInvitationEmailKeys] },
          },
        });
      }
      await prisma.emailDkimKey.deleteMany({
        where: { senderDomainId: systemDomain.id },
      });
      await prisma.emailSenderDomain.delete({
        where: { id: systemDomain.id },
      });
      await prisma.$transaction(async (transaction) => {
        await transaction.emailDeliveryQuota.deleteMany({
          where: {
            organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
            windowStart: quotaWindowStart,
          },
        });
        if (systemEmailQuotaSnapshot.length > 0) {
          await transaction.emailDeliveryQuota.createMany({
            data: systemEmailQuotaSnapshot,
          });
        }
      });
      await clearTestData(prisma);
    } finally {
      await app.close();
      await prisma.$disconnect();
    }
  });

  await suite.test("API readiness fails closed when the attachment scanner is unavailable", async () => {
    const scannerUnavailableApp = createAppServer({ ...config, clamAvPort: 1 }, prisma);
    try {
      await scannerUnavailableApp.ready();
      const readiness = await scannerUnavailableApp.inject({
        method: "GET",
        url: "/health/ready",
      });
      assert.equal(readiness.statusCode, 503);
      assert.equal(readiness.json<{ dependency: string }>().dependency, "attachment_scanner");
      assert.equal(readiness.json<{ attachmentScanner: string }>().attachmentScanner, "unavailable");
    } finally {
      await scannerUnavailableApp.close();
    }
  });

  await suite.test("allows browser preflight for DDoS policy updates", async () => {
    const preflight = await app.inject({
      method: "OPTIONS",
      url: "/api/v1/proxy-applications/00000000-0000-4000-8000-000000000001/ddos/policies?organizationId=00000000-0000-4000-8000-000000000002",
      headers: {
        origin,
        "access-control-request-method": "PUT",
        "access-control-request-headers": "content-type",
      },
    });
    assert.equal(preflight.statusCode, 204);
    assert.match(preflight.headers["access-control-allow-methods"] ?? "", /\bPUT\b/);
    assert.equal(preflight.headers["access-control-allow-origin"], origin);
  });

  await suite.test("refuses destructive test cleanup when PostgreSQL identity mismatches", async () => {
    const organization = await prisma.organization.create({
      data: { name: "Cleanup guard test", slug: `cleanup-guard-${randomUUID().slice(0, 8)}` },
    });
    const originalSystemIdentifier = process.env.TEST_DATABASE_SYSTEM_IDENTIFIER;
    try {
      process.env.TEST_DATABASE_SYSTEM_IDENTIFIER = "0000000000";
      await assert.rejects(
        clearTestData(prisma),
        /system identity does not match/,
      );
      assert.ok(await prisma.organization.findUnique({ where: { id: organization.id } }));
    } finally {
      if (originalSystemIdentifier === undefined) {
        delete process.env.TEST_DATABASE_SYSTEM_IDENTIFIER;
      } else {
        process.env.TEST_DATABASE_SYSTEM_IDENTIFIER = originalSystemIdentifier;
      }
      await verifyTestDatabaseIdentity(prisma, getTestDatabaseUrl());
      await prisma.organization.deleteMany({ where: { id: organization.id } });
    }
  });

  await suite.test("TLS key rotation safely resumes and verifies encrypted records", async () => {
    const suffix = randomUUID();
    const organization = await prisma.organization.create({
      data: { name: "TLS rotation test", slug: `tls-rotation-${suffix.slice(0, 8)}` },
    });
    const oldKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const newKey = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    const oldVersion = 1_000 + Number.parseInt(suffix.slice(0, 6), 16) % 1_000_000;
    const targetVersion = oldVersion + 1;
    const oldProvider = createTlsEncryptionKeyProvider({
      keyringJson: JSON.stringify({ [oldVersion]: oldKey }),
      activeKeyVersion: oldVersion,
    })!;
    const accountSecret = Buffer.from("rotation-account-secret");
    const certificateSecret = Buffer.from("rotation-certificate");
    const privateKeySecret = Buffer.from("rotation-private-key");
    const challengeSecret = Buffer.from("rotation-challenge-secret");
    const encryptedAccount = encryptTlsSecretWithProvider(accountSecret, oldProvider);
    const encryptedCertificate = encryptTlsSecretWithProvider(certificateSecret, oldProvider);
    const encryptedPrivateKey = encryptTlsSecretWithProvider(privateKeySecret, oldProvider);
    const encryptedChallenge = encryptTlsSecretWithProvider(challengeSecret, oldProvider);
    accountSecret.fill(0);
    certificateSecret.fill(0);
    privateKeySecret.fill(0);
    challengeSecret.fill(0);

    try {
      const account = await prisma.acmeAccount.create({
        data: {
          organizationId: organization.id,
          directoryUrl: "https://acme-staging-v02.api.letsencrypt.org/directory",
          email: `rotation-${suffix}@example.test`,
          accountKeyEncrypted: new Uint8Array(encryptedAccount.ciphertext),
          accountKeyIv: new Uint8Array(encryptedAccount.iv),
          accountKeyTag: new Uint8Array(encryptedAccount.tag),
          keyVersion: oldVersion,
          status: "REGISTERED",
        },
      });
      const certificate = await prisma.tlsCertificate.create({
        data: {
          organizationId: organization.id,
          acmeAccountId: account.id,
          primaryHostname: "rotation.example.test",
          certificatePemCiphertext: new Uint8Array(encryptedCertificate.ciphertext),
          certificatePemIv: new Uint8Array(encryptedCertificate.iv),
          certificatePemTag: new Uint8Array(encryptedCertificate.tag),
          privateKeyCiphertext: new Uint8Array(encryptedPrivateKey.ciphertext),
          privateKeyIv: new Uint8Array(encryptedPrivateKey.iv),
          privateKeyTag: new Uint8Array(encryptedPrivateKey.tag),
          keyVersion: oldVersion,
        },
      });
      const order = await prisma.tlsCertificateOrder.create({
        data: {
          organizationId: organization.id,
          certificateId: certificate.id,
          acmeOrderUrl: `https://acme-staging-v02.api.letsencrypt.org/order/${suffix}`,
          status: "PENDING",
        },
      });
      const challenge = await prisma.tlsCertificateChallenge.create({
        data: {
          organizationId: organization.id,
          certificateId: certificate.id,
          orderId: order.id,
          hostname: certificate.primaryHostname,
          challengeType: "HTTP_01",
          acmeUrl: `https://acme-staging-v02.api.letsencrypt.org/challenge/${suffix}`,
          tokenHash: "e".repeat(64),
          keyAuthorizationHash: "f".repeat(64),
          httpContentCiphertext: new Uint8Array(encryptedChallenge.ciphertext),
          httpContentIv: new Uint8Array(encryptedChallenge.iv),
          httpContentTag: new Uint8Array(encryptedChallenge.tag),
          keyVersion: oldVersion,
        },
      });
      const wrongProvider = createTlsEncryptionKeyProvider({
        keyringJson: JSON.stringify({
          [oldVersion]: "f".repeat(64),
          [targetVersion]: newKey,
        }),
        activeKeyVersion: targetVersion,
      })!;
      await assert.rejects(rotateStoredTlsKeys(prisma, wrongProvider));
      const failedRotation = await prisma.tlsKeyRotation.findFirstOrThrow({
        where: { targetKeyVersion: targetVersion },
        orderBy: { startedAt: "desc" },
      });
      assert.equal(failedRotation.status, "FAILED");
      assert.equal((await prisma.acmeAccount.findUniqueOrThrow({
        where: { id: account.id },
      })).keyVersion, oldVersion, "failed rotation must preserve source ciphertext");

      const rotationProvider = createTlsEncryptionKeyProvider({
        keyringJson: JSON.stringify({
          [oldVersion]: oldKey,
          [targetVersion]: newKey,
        }),
        activeKeyVersion: targetVersion,
      })!;
      const result = await rotateStoredTlsKeys(prisma, rotationProvider);
      assert.equal(result.status, "COMPLETED");
      const rotatedCertificate = await prisma.tlsCertificate.findUniqueOrThrow({
        where: { id: certificate.id },
      });
      assert.equal(rotatedCertificate.keyVersion, targetVersion);
      const plaintext = decryptTlsSecretWithProvider({
        ciphertext: Buffer.from(rotatedCertificate.privateKeyCiphertext!),
        iv: Buffer.from(rotatedCertificate.privateKeyIv!),
        tag: Buffer.from(rotatedCertificate.privateKeyTag!),
      }, targetVersion, rotationProvider);
      try {
        assert.equal(plaintext.toString(), "rotation-private-key");
      } finally {
        plaintext.fill(0);
      }
      const rotatedChallenge = await prisma.tlsCertificateChallenge.findUniqueOrThrow({
        where: { id: challenge.id },
      });
      assert.equal(rotatedChallenge.keyVersion, targetVersion);
      const progress = await prisma.tlsKeyRotation.findUniqueOrThrow({
        where: { id: result.id },
      });
      assert.equal(progress.status, "COMPLETED");
      assert.equal(progress.lastSourceKeyVersion, oldVersion);
      assert.equal(progress.processedAccounts, 1);
      assert.equal(progress.processedCertificates, 1);
      assert.equal(progress.processedChallenges, 1);

      const lateSecret = Buffer.from("late-old-version-account");
      const lateEncrypted = encryptTlsSecretWithProvider(lateSecret, oldProvider);
      lateSecret.fill(0);
      const lateAccount = await prisma.acmeAccount.create({
        data: {
          organizationId: organization.id,
          directoryUrl: "https://acme-staging-v02.api.letsencrypt.org/directory",
          email: `late-rotation-${suffix}@example.test`,
          accountKeyEncrypted: new Uint8Array(lateEncrypted.ciphertext),
          accountKeyIv: new Uint8Array(lateEncrypted.iv),
          accountKeyTag: new Uint8Array(lateEncrypted.tag),
          keyVersion: oldVersion,
          status: "REGISTERED",
        },
      });
      await assert.rejects(rotateStoredTlsKeys(prisma, rotationProvider));
      assert.equal(
        (await prisma.tlsKeyRotation.findUniqueOrThrow({
          where: { id: result.id },
        })).status,
        "FAILED",
        "a completed run must be downgraded if verification detects a late old-key record",
      );
      const resumed = await rotateStoredTlsKeys(prisma, rotationProvider);
      assert.equal(resumed.status, "COMPLETED");
      assert.equal((await prisma.acmeAccount.findUniqueOrThrow({
        where: { id: lateAccount.id },
      })).keyVersion, targetVersion);
    } finally {
      await prisma.organization.deleteMany({ where: { id: organization.id } });
    }
  });

  await suite.test("M8.6 API server starts and closes with sync workers enabled", async () => {
    const syncDirectory = await mkdtemp(join(tmpdir(), "novaedge-m86-server-sync-"));
    let workerServer: Awaited<ReturnType<typeof startServer>> | undefined;
    try {
      workerServer = await startServer({
        ...config,
        port: 0,
        workerEnabled: true,
        workerPollInterval: 1_000,
        proxySyncDirectory: syncDirectory,
      });
      const workerHealth = await workerServer.inject({
        method: "GET",
        url: "/health/worker",
      });
      assert.equal(workerHealth.statusCode, 200);
      assert.equal(workerHealth.json<{ status: string }>().status, "enabled");
    } finally {
      if (workerServer) await workerServer.close();
      await rm(syncDirectory, { recursive: true, force: true });
    }
  });

  await suite.test("registration, validation and protected current-user response", async () => {
    const invalid = await app.inject({
      method: "POST",
      url: "/api/v1/auth/register",
      headers: { origin },
      payload: { email: "owner@example.test", password: "short" },
    });
    assert.equal(invalid.statusCode, 400);

    const anonymous = await app.inject({
      method: "GET",
      url: "/api/v1/auth/me",
    });
    assert.equal(anonymous.statusCode, 401);

    const registered = await app.inject({
      method: "POST",
      url: "/api/v1/auth/register",
      headers: { origin },
      payload: { email: "Owner@Example.test", password },
    });
    assert.equal(registered.statusCode, 201);
    assert.ok(registered.headers["x-request-id"]);
    assert.equal(registered.json<{ user: { email: string } }>().user.email, "owner@example.test");
    assert.equal(JSON.stringify(registered.json()).includes("passwordHash"), false);
    const setCookieHeader = registered.headers["set-cookie"];
    assert.ok(setCookieHeader);
    const cookieLines = Array.isArray(setCookieHeader)
      ? setCookieHeader
      : [setCookieHeader];
    assert.ok(cookieLines.every((value) => /HttpOnly/i.test(value)));
    assert.ok(cookieLines.every((value) => /SameSite=Lax/i.test(value)));

    const user = await prisma.user.findUniqueOrThrow({
      where: { email: "owner@example.test" },
    });
    assert.match(user.passwordHash, /^\$argon2id\$/);
    assert.notEqual(user.passwordHash, password);

    const duplicate = await app.inject({
      method: "POST",
      url: "/api/v1/auth/register",
      headers: { origin },
      payload: { email: "owner@example.test", password },
    });
    assert.equal(duplicate.statusCode, 409);

    const ownerCookies = cookieHeader(
      responseCookie(registered.headers, "novaedge_access"),
      responseCookie(registered.headers, "novaedge_refresh"),
    );
    ownerCookieForCsrf = ownerCookies;
    const currentUser = await app.inject({
      method: "GET",
      url: "/api/v1/auth/me",
      headers: { cookie: ownerCookies },
    });
    assert.equal(currentUser.statusCode, 200);
    assert.equal(currentUser.json<{ user: { email: string } }>().user.email, "owner@example.test");
    assert.equal(JSON.stringify(currentUser.json()).includes("passwordHash"), false);
  });

  await suite.test("login failures, refresh rotation, reuse detection and logout", async () => {
    const invalidLogin = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      headers: { origin },
      payload: { email: "owner@example.test", password: "wrong-password" },
    });
    assert.equal(invalidLogin.statusCode, 401);

    const login = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      headers: { origin },
      payload: { email: "owner@example.test", password },
    });
    assert.equal(login.statusCode, 200);
    const oldRefreshCookie = responseCookie(login.headers, "novaedge_refresh");
    const oldRefresh = oldRefreshCookie.slice("novaedge_refresh=".length);

    const refresh = await app.inject({
      method: "POST",
      url: "/api/v1/auth/refresh",
      headers: { origin, cookie: oldRefreshCookie },
    });
    assert.equal(refresh.statusCode, 200);
    const newRefreshCookie = responseCookie(refresh.headers, "novaedge_refresh");
    assert.notEqual(newRefreshCookie, oldRefreshCookie);

    const replay = await app.inject({
      method: "POST",
      url: "/api/v1/auth/refresh",
      headers: { origin, cookie: oldRefreshCookie },
    });
    assert.equal(replay.statusCode, 401);
    const oldToken = await prisma.refreshToken.findUniqueOrThrow({
      where: { tokenHash: digestToken(oldRefresh) },
    });
    const familyTokens = await prisma.refreshToken.findMany({
      where: { familyId: oldToken.familyId },
    });
    assert.ok(familyTokens.every((token) => token.revokedAt !== null));

    const loggedOut = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      headers: { origin },
      payload: { email: "owner@example.test", password },
    });
    const loggedOutAccess = responseCookie(loggedOut.headers, "novaedge_access");
    const logoutCookie = cookieHeader(
      loggedOutAccess,
      responseCookie(loggedOut.headers, "novaedge_refresh"),
    );
    const logout = await app.inject({
      method: "POST",
      url: "/api/v1/auth/logout",
      headers: { origin, cookie: logoutCookie },
    });
    assert.equal(logout.statusCode, 204);
    const afterLogout = await app.inject({
      method: "GET",
      url: "/api/v1/auth/me",
      headers: { cookie: loggedOutAccess },
    });
    assert.equal(afterLogout.statusCode, 401);
  });

  await suite.test("organization role checks, project isolation and API-key lifecycle", async (organizationSuite) => {
    const owner = await app.inject({
      method: "POST",
      url: "/api/v1/auth/register",
      headers: { origin },
      payload: { email: "tenant-owner@example.test", password },
    });
    assert.equal(owner.statusCode, 201);
    const ownerUser = owner.json<{ user: { id: string } }>().user;
    const ownerCookie = cookieHeader(
      responseCookie(owner.headers, "novaedge_access"),
      responseCookie(owner.headers, "novaedge_refresh"),
    );

    const viewer = await app.inject({
      method: "POST",
      url: "/api/v1/auth/register",
      headers: { origin },
      payload: { email: "viewer@example.test", password },
    });
    assert.equal(viewer.statusCode, 201);
    const viewerUser = viewer.json<{ user: { id: string } }>().user;
    const viewerCookie = cookieHeader(
      responseCookie(viewer.headers, "novaedge_access"),
      responseCookie(viewer.headers, "novaedge_refresh"),
    );
    const outsider = await app.inject({
      method: "POST",
      url: "/api/v1/auth/register",
      headers: { origin },
      payload: { email: "outsider@example.test", password },
    });
    assert.equal(outsider.statusCode, 201);
    const outsiderUser = outsider.json<{ user: { id: string } }>().user;
    const outsiderCookie = cookieHeader(
      responseCookie(outsider.headers, "novaedge_access"),
      responseCookie(outsider.headers, "novaedge_refresh"),
    );
    const ownerRecord = await prisma.user.findUniqueOrThrow({
      where: { id: ownerUser.id },
    });
    const developerUser = await prisma.user.create({
      data: {
        email: "developer@example.test",
        passwordHash: ownerRecord.passwordHash,
      },
    });
    const adminUser = await prisma.user.create({
      data: {
        email: "admin@example.test",
        passwordHash: ownerRecord.passwordHash,
      },
    });
    const developerLogin = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      headers: { origin },
      payload: { email: "developer@example.test", password },
    });
    const developerCookie = cookieHeader(
      responseCookie(developerLogin.headers, "novaedge_access"),
      responseCookie(developerLogin.headers, "novaedge_refresh"),
    );
    const adminLogin = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      headers: { origin },
      payload: { email: "admin@example.test", password },
    });
    const adminCookie = cookieHeader(
      responseCookie(adminLogin.headers, "novaedge_access"),
      responseCookie(adminLogin.headers, "novaedge_refresh"),
    );

    const createdOrganization = await app.inject({
      method: "POST",
      url: "/api/v1/organizations",
      headers: { origin, cookie: ownerCookie },
      payload: { name: "NOVA test workspace", slug: "nova-test-workspace" },
    });
    assert.equal(createdOrganization.statusCode, 201);
    const organizationId = createdOrganization.json<{ organization: { id: string } }>().organization.id;
    await prisma.organizationMember.create({
      data: { organizationId, userId: viewerUser.id, role: "VIEWER" },
    });
    await prisma.organizationMember.create({
      data: { organizationId, userId: developerUser.id, role: "DEVELOPER" },
    });
    await prisma.organizationMember.create({
      data: { organizationId, userId: adminUser.id, role: "ADMIN" },
    });

    const organizations = await app.inject({
      method: "GET",
      url: "/api/v1/organizations",
      headers: { cookie: ownerCookie },
    });
    assert.equal(organizations.statusCode, 200);
    assert.equal(
      organizations.json<{ organizations: Array<{ id: string }> }>().organizations[0]?.id,
      organizationId,
    );
    const organizationDetails = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${organizationId}`,
      headers: { cookie: viewerCookie },
    });
    assert.equal(organizationDetails.statusCode, 200);
    const members = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${organizationId}/members`,
      headers: { cookie: ownerCookie },
    });
    assert.equal(members.statusCode, 200);
    assert.equal(members.json<{ members: unknown[] }>().members.length, 4);

    const viewerOrganizationUpdate = await app.inject({
      method: "PATCH",
      url: `/api/v1/organizations/${organizationId}`,
      headers: { origin, cookie: viewerCookie },
      payload: { name: "Unauthorized organization edit" },
    });
    assert.equal(viewerOrganizationUpdate.statusCode, 403);
    const developerOrganizationUpdate = await app.inject({
      method: "PATCH",
      url: `/api/v1/organizations/${organizationId}`,
      headers: { origin, cookie: developerCookie },
      payload: { name: "Unauthorized developer edit" },
    });
    assert.equal(developerOrganizationUpdate.statusCode, 403);
    const adminOrganizationUpdate = await app.inject({
      method: "PATCH",
      url: `/api/v1/organizations/${organizationId}`,
      headers: { origin, cookie: adminCookie },
      payload: { name: "NOVA test workspace updated" },
    });
    assert.equal(adminOrganizationUpdate.statusCode, 200);

    const createdProject = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/projects`,
      headers: { origin, cookie: ownerCookie },
      payload: { name: "Test project", slug: "test-project" },
    });
    assert.equal(createdProject.statusCode, 201);
    const projectId = createdProject.json<{ project: { id: string } }>().project.id;
    const outsiderOrganizationResponse = await app.inject({
      method: "POST",
      url: "/api/v1/organizations",
      headers: { origin, cookie: outsiderCookie },
      payload: { name: "Outsider workspace", slug: "outsider-workspace" },
    });
    assert.equal(outsiderOrganizationResponse.statusCode, 201);
    const outsiderOrganizationId = outsiderOrganizationResponse.json<{
      organization: { id: string };
    }>().organization.id;
    const outsiderProjectResponse = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${outsiderOrganizationId}/projects`,
      headers: { origin, cookie: outsiderCookie },
      payload: { name: "Outsider project", slug: "outsider-project" },
    });
    assert.equal(outsiderProjectResponse.statusCode, 201);
    const outsiderProjectId = outsiderProjectResponse.json<{
      project: { id: string };
    }>().project.id;
    const crossOrganizationOrgUpdate = await app.inject({
      method: "PATCH",
      url: `/api/v1/organizations/${organizationId}`,
      headers: { origin, cookie: outsiderCookie },
      payload: { name: "Cross-tenant organization update" },
    });
    assert.equal(crossOrganizationOrgUpdate.statusCode, 404);
    const developerProject = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/projects`,
      headers: { origin, cookie: developerCookie },
      payload: { name: "Developer project", slug: "developer-project" },
    });
    assert.equal(developerProject.statusCode, 201);
    const projectList = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${organizationId}/projects`,
      headers: { cookie: viewerCookie },
    });
    assert.equal(projectList.statusCode, 200);
    assert.equal(projectList.json<{ projects: unknown[] }>().projects.length, 2);

    const viewerRead = await app.inject({
      method: "GET",
      url: `/api/v1/projects/${projectId}`,
      headers: { cookie: viewerCookie },
    });
    assert.equal(viewerRead.statusCode, 200);
    const viewerWrite = await app.inject({
      method: "PATCH",
      url: `/api/v1/projects/${projectId}`,
      headers: { origin, cookie: viewerCookie },
      payload: { name: "Unauthorized edit" },
    });
    assert.equal(viewerWrite.statusCode, 403);
    const developerWrite = await app.inject({
      method: "PATCH",
      url: `/api/v1/projects/${projectId}`,
      headers: { origin, cookie: developerCookie },
      payload: { description: "Updated by an authorized developer" },
    });
    assert.equal(developerWrite.statusCode, 200);
    const crossOrganizationRead = await app.inject({
      method: "GET",
      url: `/api/v1/projects/${projectId}`,
      headers: { cookie: outsiderCookie },
    });
    assert.equal(crossOrganizationRead.statusCode, 404);
    const viewerArchive = await app.inject({
      method: "DELETE",
      url: `/api/v1/projects/${projectId}`,
      headers: { origin, cookie: viewerCookie },
    });
    assert.equal(viewerArchive.statusCode, 403);
    const crossOrganizationUpdate = await app.inject({
      method: "PATCH",
      url: `/api/v1/projects/${projectId}`,
      headers: { origin, cookie: outsiderCookie },
      payload: { name: "Cross-tenant update" },
    });
    assert.equal(crossOrganizationUpdate.statusCode, 404);
    const crossOrganizationArchive = await app.inject({
      method: "DELETE",
      url: `/api/v1/projects/${projectId}`,
      headers: { origin, cookie: outsiderCookie },
    });
    assert.equal(crossOrganizationArchive.statusCode, 404);
    const ownerCrossOrganizationRead = await app.inject({
      method: "GET",
      url: `/api/v1/projects/${outsiderProjectId}`,
      headers: { cookie: ownerCookie },
    });
    assert.equal(ownerCrossOrganizationRead.statusCode, 404);
    const ownerCrossOrganizationUpdate = await app.inject({
      method: "PATCH",
      url: `/api/v1/projects/${outsiderProjectId}`,
      headers: { origin, cookie: ownerCookie },
      payload: { name: "Owner cross-tenant update" },
    });
    assert.equal(ownerCrossOrganizationUpdate.statusCode, 404);
    const ownerCrossOrganizationArchive = await app.inject({
      method: "DELETE",
      url: `/api/v1/projects/${outsiderProjectId}`,
      headers: { origin, cookie: ownerCookie },
    });
    assert.equal(ownerCrossOrganizationArchive.statusCode, 404);
    const invalidProjectId = await app.inject({
      method: "GET",
      url: `/api/v1/projects/${randomUUID()}-invalid`,
      headers: { cookie: ownerCookie },
    });
    assert.equal(invalidProjectId.statusCode, 400);
    const attemptedProjectMove = await app.inject({
      method: "PATCH",
      url: `/api/v1/projects/${projectId}`,
      headers: { origin, cookie: ownerCookie },
      payload: { organizationId: randomUUID() },
    });
    assert.equal(attemptedProjectMove.statusCode, 400);
    const unchangedProjectOrganization = await prisma.project.findUniqueOrThrow({
      where: { id: projectId },
      select: { organizationId: true },
    });
    assert.equal(unchangedProjectOrganization.organizationId, organizationId);

    await organizationSuite.test("organization invitations, membership permissions and ownership transfer", async () => {
      const membershipRunId = randomUUID().slice(0, 8);
      const createMembershipTestUser = async (email: string) => {
        const user = await prisma.user.create({
          data: {
            email,
            passwordHash: ownerRecord.passwordHash,
            emailVerifiedAt: new Date(),
          },
        });
        const familyId = randomUUID();
        const refreshToken = createOpaqueToken();
        await prisma.refreshToken.create({
          data: {
            userId: user.id,
            familyId,
            tokenHash: digestToken(refreshToken),
            expiresAt: new Date(Date.now() + 60 * 60_000),
          },
        });
        const accessToken = app.jwt.sign(
          { sub: user.id, sid: familyId, tokenType: "access" },
          { expiresIn: 15 * 60 },
        );
        return {
          userId: user.id,
          cookie: cookieHeader(
            `${ACCESS_COOKIE}=${accessToken}`,
            `${REFRESH_COOKIE}=${refreshToken}`,
          ),
        };
      };
      const invitedEmail = `member-${membershipRunId}@example.test`;
      const invitee = await createMembershipTestUser(invitedEmail);
      const verifiedAt = new Date();
      await prisma.user.updateMany({
        where: {
          id: {
            in: [
              ownerUser.id,
              viewerUser.id,
              developerUser.id,
              adminUser.id,
              invitee.userId,
            ],
          },
        },
        data: { emailVerifiedAt: verifiedAt },
      });

      const csrfDenied = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/invitations`,
        headers: { cookie: ownerCookie },
        payload: { email: invitedEmail, role: "VIEWER" },
      });
      assert.equal(csrfDenied.statusCode, 403);
      const invalidEmail = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/invitations`,
        headers: { origin, cookie: ownerCookie },
        payload: { email: "not-an-email", role: "VIEWER" },
      });
      assert.equal(invalidEmail.statusCode, 400);
      const ownerRoleInvitation = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/invitations`,
        headers: { origin, cookie: ownerCookie },
        payload: { email: invitedEmail, role: "OWNER" },
      });
      assert.equal(ownerRoleInvitation.statusCode, 400);
      const ownerInvite = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/invitations`,
        headers: { origin, cookie: ownerCookie },
        payload: { email: invitedEmail, role: "DEVELOPER" },
      });
      assert.equal(ownerInvite.statusCode, 201, ownerInvite.body);
      assert.equal(ownerInvite.json<{ delivery: string }>().delivery, "queued");
      assert.equal(JSON.stringify(ownerInvite.json()).includes("token"), false);
      const invitationId = ownerInvite.json<{ invitation: { id: string } }>().invitation.id;
      systemInvitationEmailKeys.add(`organization-invitation:${invitationId}`);
      const inviteToken = await organizationInvitationToken(prisma, config, invitedEmail);
      const invitationRecord = await prisma.organizationInvitation.findUniqueOrThrow({
        where: { id: invitationId },
      });
      assert.equal(invitationRecord.tokenHash, digestToken(inviteToken.token));
      assert.notEqual(invitationRecord.tokenHash, inviteToken.token);
      assert.ok(await prisma.auditLog.findFirst({
        where: {
          organizationId,
          action: "organization.invitation.created",
          resourceId: invitationId,
        },
      }));
      const anonymousAcceptance = await app.inject({
        method: "POST",
        url: "/api/v1/organizations/invitations/accept",
        headers: { origin },
        payload: { token: inviteToken.token },
      });
      assert.equal(anonymousAcceptance.statusCode, 401);
      const queuedEmail = await prisma.emailMessage.findUniqueOrThrow({
        where: {
          organizationId_id: {
            organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
            id: (await prisma.emailMessage.findFirstOrThrow({
              where: {
                organizationId: SYSTEM_MAIL_ORGANIZATION_ID,
                idempotencyKey: inviteToken.idempotencyKey,
              },
              select: { id: true },
            })).id,
          },
        },
        select: { status: true },
      });
      assert.equal(queuedEmail.status, "QUEUED");

      const duplicateInvite = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/invitations`,
        headers: { origin, cookie: ownerCookie },
        payload: { email: invitedEmail, role: "VIEWER" },
      });
      assert.equal(duplicateInvite.statusCode, 409);
      const existingMemberInvite = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/invitations`,
        headers: { origin, cookie: ownerCookie },
        payload: { email: "viewer@example.test", role: "VIEWER" },
      });
      assert.equal(existingMemberInvite.statusCode, 409);
      const unauthorizedInvite = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/invitations`,
        headers: { origin, cookie: viewerCookie },
        payload: { email: `unauthorized-${membershipRunId}@example.test`, role: "VIEWER" },
      });
      assert.equal(unauthorizedInvite.statusCode, 403);
      const crossTenantInvitations = await app.inject({
        method: "GET",
        url: `/api/v1/organizations/${outsiderOrganizationId}/invitations`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(crossTenantInvitations.statusCode, 404);
      const outsiderInvite = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/invitations`,
        headers: { origin, cookie: outsiderCookie },
        payload: { email: `cross-tenant-${membershipRunId}@example.test`, role: "VIEWER" },
      });
      assert.equal(outsiderInvite.statusCode, 404);

      const wrongIdentityPreview = await app.inject({
        method: "POST",
        url: "/api/v1/organizations/invitations/preview",
        headers: { origin, cookie: ownerCookie },
        payload: { token: inviteToken.token },
      });
      assert.equal(wrongIdentityPreview.statusCode, 403);
      const preview = await app.inject({
        method: "POST",
        url: "/api/v1/organizations/invitations/preview",
        headers: { origin, cookie: invitee.cookie },
        payload: { token: inviteToken.token },
      });
      assert.equal(preview.statusCode, 200, preview.body);
      assert.equal(preview.json<{ invitation: { role: string } }>().invitation.role, "developer");
      const accepted = await app.inject({
        method: "POST",
        url: "/api/v1/organizations/invitations/accept",
        headers: { origin, cookie: invitee.cookie },
        payload: { token: inviteToken.token },
      });
      assert.equal(accepted.statusCode, 201, accepted.body);
      assert.equal(accepted.json<{ membership: { role: string } }>().membership.role, "developer");
      assert.equal(JSON.stringify(accepted.json()).includes(inviteToken.token), false);
      const acceptedMember = await prisma.organizationMember.findUniqueOrThrow({
        where: {
          organizationId_userId: {
            organizationId,
            userId: invitee.userId,
          },
        },
      });
      assert.equal(acceptedMember.role, "DEVELOPER");
      const replay = await app.inject({
        method: "POST",
        url: "/api/v1/organizations/invitations/accept",
        headers: { origin, cookie: invitee.cookie },
        payload: { token: inviteToken.token },
      });
      assert.equal(replay.statusCode, 404);
      const invitationAudit = await prisma.auditLog.findFirst({
        where: {
          organizationId,
          action: "organization.invitation.accepted",
          resourceId: invitationId,
        },
      });
      assert.ok(invitationAudit);
      const acceptedInvitationList = await app.inject({
        method: "GET",
        url: `/api/v1/organizations/${organizationId}/invitations`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(
        acceptedInvitationList.json<{
          invitations: Array<{ id: string; status: string }>;
        }>().invitations.find((item) => item.id === invitationId)?.status,
        "accepted",
      );

      const unauthorizedRoleChange = await app.inject({
        method: "PATCH",
        url: `/api/v1/organizations/${organizationId}/members/${developerUser.id}`,
        headers: { origin, cookie: adminCookie },
        payload: { role: "VIEWER" },
      });
      assert.equal(unauthorizedRoleChange.statusCode, 403);
      const unauthorizedRemoval = await app.inject({
        method: "DELETE",
        url: `/api/v1/organizations/${organizationId}/members/${developerUser.id}`,
        headers: { origin, cookie: viewerCookie },
      });
      assert.equal(unauthorizedRemoval.statusCode, 403);
      const crossTenantRoleChange = await app.inject({
        method: "PATCH",
        url: `/api/v1/organizations/${organizationId}/members/${developerUser.id}`,
        headers: { origin, cookie: outsiderCookie },
        payload: { role: "VIEWER" },
      });
      assert.equal(crossTenantRoleChange.statusCode, 404);
      const crossTenantMemberRemoval = await app.inject({
        method: "DELETE",
        url: `/api/v1/organizations/${organizationId}/members/${developerUser.id}`,
        headers: { origin, cookie: outsiderCookie },
      });
      assert.equal(crossTenantMemberRemoval.statusCode, 404);
      const ownerAssignment = await app.inject({
        method: "PATCH",
        url: `/api/v1/organizations/${organizationId}/members/${invitee.userId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { role: "OWNER" },
      });
      assert.equal(ownerAssignment.statusCode, 400);
      const selfRoleChange = await app.inject({
        method: "PATCH",
        url: `/api/v1/organizations/${organizationId}/members/${ownerUser.id}`,
        headers: { origin, cookie: ownerCookie },
        payload: { role: "ADMIN" },
      });
      assert.equal(selfRoleChange.statusCode, 400);
      const ownerRemoval = await app.inject({
        method: "DELETE",
        url: `/api/v1/organizations/${organizationId}/members/${ownerUser.id}`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(ownerRemoval.statusCode, 409);
      const roleChange = await app.inject({
        method: "PATCH",
        url: `/api/v1/organizations/${organizationId}/members/${invitee.userId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { role: "VIEWER" },
      });
      assert.equal(roleChange.statusCode, 200);
      assert.equal(roleChange.json<{ member: { role: string } }>().member.role, "viewer");
      assert.ok(await prisma.auditLog.findFirst({
        where: {
          organizationId,
          action: "organization.member.role_changed",
          resourceId: acceptedMember.id,
        },
      }));
      const removedMember = await app.inject({
        method: "DELETE",
        url: `/api/v1/organizations/${organizationId}/members/${invitee.userId}`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(removedMember.statusCode, 204);
      assert.equal(await prisma.organizationMember.count({
        where: { organizationId, userId: invitee.userId },
      }), 0);
      assert.ok(await prisma.user.findUnique({ where: { id: invitee.userId } }));
      assert.ok(await prisma.auditLog.findFirst({
        where: {
          organizationId,
          action: "organization.member.removed",
          resourceId: acceptedMember.id,
        },
      }));

      const secondOrganizationResponse = await app.inject({
        method: "POST",
        url: "/api/v1/organizations",
        headers: { origin, cookie: ownerCookie },
        payload: {
          name: "Invitation lifecycle workspace",
          slug: `invitation-${membershipRunId}`,
        },
      });
      assert.equal(secondOrganizationResponse.statusCode, 201);
      const secondOrganizationId = secondOrganizationResponse.json<{
        organization: { id: string };
      }>().organization.id;
      const revokedInvitationResponse = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${secondOrganizationId}/invitations`,
        headers: { origin, cookie: ownerCookie },
        payload: { email: invitedEmail, role: "VIEWER" },
      });
      assert.equal(revokedInvitationResponse.statusCode, 201);
      const revokedInvitationId = revokedInvitationResponse.json<{
        invitation: { id: string };
      }>().invitation.id;
      systemInvitationEmailKeys.add(`organization-invitation:${revokedInvitationId}`);
      const revokedToken = await organizationInvitationToken(prisma, config, invitedEmail);
      const revoked = await app.inject({
        method: "DELETE",
        url: `/api/v1/organizations/${secondOrganizationId}/invitations/${revokedInvitationId}`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(revoked.statusCode, 204);
      const revokedPreview = await app.inject({
        method: "POST",
        url: "/api/v1/organizations/invitations/preview",
        headers: { origin, cookie: invitee.cookie },
        payload: { token: revokedToken.token },
      });
      assert.equal(revokedPreview.statusCode, 404);
      const revokedInvitationList = await app.inject({
        method: "GET",
        url: `/api/v1/organizations/${secondOrganizationId}/invitations`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(
        revokedInvitationList.json<{
          invitations: Array<{ id: string; status: string }>;
        }>().invitations.find((item) => item.id === revokedInvitationId)?.status,
        "revoked",
      );
      assert.ok(await prisma.auditLog.findFirst({
        where: {
          organizationId: secondOrganizationId,
          action: "organization.invitation.revoked",
          resourceId: revokedInvitationId,
        },
      }));

      const expiredInvitationResponse = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${secondOrganizationId}/invitations`,
        headers: { origin, cookie: ownerCookie },
        payload: { email: invitedEmail, role: "VIEWER" },
      });
      assert.equal(expiredInvitationResponse.statusCode, 201);
      const expiredInvitationId = expiredInvitationResponse.json<{
        invitation: { id: string };
      }>().invitation.id;
      systemInvitationEmailKeys.add(`organization-invitation:${expiredInvitationId}`);
      const expiredToken = await organizationInvitationToken(prisma, config, invitedEmail);
      await prisma.organizationInvitation.update({
        where: { id: expiredInvitationId },
        data: { expiresAt: new Date(Date.now() - 1_000) },
      });
      const expiredPreview = await app.inject({
        method: "POST",
        url: "/api/v1/organizations/invitations/preview",
        headers: { origin, cookie: invitee.cookie },
        payload: { token: expiredToken.token },
      });
      assert.equal(expiredPreview.statusCode, 404);
      const invitationStates = await app.inject({
        method: "GET",
        url: `/api/v1/organizations/${secondOrganizationId}/invitations`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(invitationStates.statusCode, 200);
      assert.equal(invitationStates.json<{
        invitations: Array<{ id: string; status: string }>;
      }>().invitations.find((item) => item.id === expiredInvitationId)?.status, "expired");
      const rateLimitOrganizationResponse = await app.inject({
        method: "POST",
        url: "/api/v1/organizations",
        headers: { origin, cookie: ownerCookie },
        payload: {
          name: "Invitation rate limit workspace",
          slug: `invite-limit-${membershipRunId}`,
        },
      });
      assert.equal(rateLimitOrganizationResponse.statusCode, 201);
      const rateLimitOrganizationId = rateLimitOrganizationResponse.json<{
        organization: { id: string };
      }>().organization.id;
      for (let index = 0; index < 5; index += 1) {
        const rateLimitedInvite = await app.inject({
          method: "POST",
          url: `/api/v1/organizations/${rateLimitOrganizationId}/invitations`,
          headers: { origin, cookie: ownerCookie },
          payload: {
            email: `rate-${index}-${membershipRunId}@example.test`,
            role: "VIEWER",
          },
        });
        assert.equal(rateLimitedInvite.statusCode, 201, rateLimitedInvite.body);
        const rateLimitedInvitationId = rateLimitedInvite.json<{
          invitation: { id: string };
        }>().invitation.id;
        systemInvitationEmailKeys.add(`organization-invitation:${rateLimitedInvitationId}`);
      }
      const overLimitInvite = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${rateLimitOrganizationId}/invitations`,
        headers: { origin, cookie: ownerCookie },
        payload: { email: `rate-last-${membershipRunId}@example.test`, role: "VIEWER" },
      });
      assert.equal(overLimitInvite.statusCode, 429);

      const invalidTarget = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/ownership-transfer`,
        headers: { origin, cookie: ownerCookie },
        payload: {
          newOwnerUserId: outsiderUser.id,
          organizationSlug: "incorrect-slug",
        },
      });
      assert.equal(invalidTarget.statusCode, 400);
      const nonMemberTarget = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/ownership-transfer`,
        headers: { origin, cookie: ownerCookie },
        payload: {
          newOwnerUserId: outsiderUser.id,
          organizationSlug: "nova-test-workspace",
        },
      });
      assert.equal(nonMemberTarget.statusCode, 404);
      const nonOwnerTransfer = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/ownership-transfer`,
        headers: { origin, cookie: adminCookie },
        payload: {
          newOwnerUserId: developerUser.id,
          organizationSlug: "nova-test-workspace",
        },
      });
      assert.equal(nonOwnerTransfer.statusCode, 403);
      const crossTenantTransfer = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/ownership-transfer`,
        headers: { origin, cookie: outsiderCookie },
        payload: {
          newOwnerUserId: ownerUser.id,
          organizationSlug: "nova-test-workspace",
        },
      });
      assert.equal(crossTenantTransfer.statusCode, 404);
      const transfer = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/ownership-transfer`,
        headers: { origin, cookie: ownerCookie },
        payload: {
          newOwnerUserId: developerUser.id,
          organizationSlug: "nova-test-workspace",
        },
      });
      assert.equal(transfer.statusCode, 200, transfer.body);
      assert.equal(await prisma.organizationMember.count({
        where: { organizationId, role: "OWNER" },
      }), 1);
      assert.equal((await prisma.organizationMember.findUniqueOrThrow({
        where: {
          organizationId_userId: {
            organizationId,
            userId: ownerUser.id,
          },
        },
      })).role, "ADMIN");
      const oldOwnerRoleChange = await app.inject({
        method: "PATCH",
        url: `/api/v1/organizations/${organizationId}/members/${viewerUser.id}`,
        headers: { origin, cookie: ownerCookie },
        payload: { role: "ADMIN" },
      });
      assert.equal(oldOwnerRoleChange.statusCode, 403);
      const oldOwnerRemoval = await app.inject({
        method: "DELETE",
        url: `/api/v1/organizations/${organizationId}/members/${viewerUser.id}`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(oldOwnerRemoval.statusCode, 403);
      const oldOwnerTransfer = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/ownership-transfer`,
        headers: { origin, cookie: ownerCookie },
        payload: {
          newOwnerUserId: viewerUser.id,
          organizationSlug: "nova-test-workspace",
        },
      });
      assert.equal(oldOwnerTransfer.statusCode, 403);
      const transferBack = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/ownership-transfer`,
        headers: { origin, cookie: developerCookie },
        payload: {
          newOwnerUserId: ownerUser.id,
          organizationSlug: "nova-test-workspace",
        },
      });
      assert.equal(transferBack.statusCode, 200, transferBack.body);
      assert.equal(await prisma.organizationMember.count({
        where: { organizationId, role: "OWNER" },
      }), 1);
      const simultaneousTransfers = await Promise.all([
        app.inject({
          method: "POST",
          url: `/api/v1/organizations/${organizationId}/ownership-transfer`,
          headers: { origin, cookie: ownerCookie },
          payload: {
            newOwnerUserId: adminUser.id,
            organizationSlug: "nova-test-workspace",
          },
        }),
        app.inject({
          method: "POST",
          url: `/api/v1/organizations/${organizationId}/ownership-transfer`,
          headers: { origin, cookie: ownerCookie },
          payload: {
            newOwnerUserId: viewerUser.id,
            organizationSlug: "nova-test-workspace",
          },
        }),
      ]);
      const winningTransfer = simultaneousTransfers.find((response) => response.statusCode === 200);
      assert.ok(winningTransfer, "one concurrent ownership transfer should succeed");
      assert.equal(simultaneousTransfers.filter((response) => response.statusCode === 200).length, 1);
      assert.ok(
        simultaneousTransfers.every((response) => [200, 403, 409].includes(response.statusCode)),
        simultaneousTransfers.map((response) => response.body).join("\n"),
      );
      const winningTargetUserId = winningTransfer.json<{
        transfer: { newOwnerUserId: string };
      }>().transfer.newOwnerUserId;
      const winningTargetCookie = winningTargetUserId === adminUser.id
        ? adminCookie
        : viewerCookie;
      const restoreOwner = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/ownership-transfer`,
        headers: { origin, cookie: winningTargetCookie },
        payload: {
          newOwnerUserId: ownerUser.id,
          organizationSlug: "nova-test-workspace",
        },
      });
      assert.equal(restoreOwner.statusCode, 200, restoreOwner.body);
      assert.equal(await prisma.organizationMember.count({
        where: { organizationId, role: "OWNER" },
      }), 1);
      for (const [userId, role] of [
        [viewerUser.id, "VIEWER"],
        [developerUser.id, "DEVELOPER"],
        [adminUser.id, "ADMIN"],
      ] as const) {
        const restoreRole = await app.inject({
          method: "PATCH",
          url: `/api/v1/organizations/${organizationId}/members/${userId}`,
          headers: { origin, cookie: ownerCookie },
          payload: { role },
        });
        assert.equal(restoreRole.statusCode, 200, restoreRole.body);
        assert.equal(
          restoreRole.json<{ member: { role: string } }>().member.role.toUpperCase(),
          role,
        );
      }
      assert.ok((await prisma.auditLog.count({
        where: { organizationId, action: "organization.ownership.transferred" },
      })) >= 4);
    });

    await organizationSuite.test("rate-limit policy APIs enforce RBAC, tenant isolation, and real API limits", async (rateLimitSuite) => {
      rateLimitSuite.after(async () => {
        const policies = await prisma.rateLimitPolicy.findMany({
          where: { organizationId },
          select: { id: true },
        });
        const identities = await prisma.rateLimitIdentityKey.findMany({
          where: { policyId: { in: policies.map((policy) => policy.id) } },
          select: { key: true },
        });
        const keys = identities.map((identity) => identity.key);
        await prisma.rateLimitHit.deleteMany({ where: { key: { in: keys } } });
        await prisma.rateLimitTokenBucket.deleteMany({ where: { key: { in: keys } } });
        await prisma.rateLimitPolicy.deleteMany({ where: { organizationId } });
      });

      const requestPolicy = {
        scopeTypes: ["USER"],
        algorithm: "SLIDING_WINDOW",
        action: "BLOCK",
        enabled: true,
        priority: 1,
        methods: ["GET"],
        requestLimit: 1,
        windowMs: 60_000,
        endpointPattern: "/api/v1/auth/me",
      };
      const viewerCreate = await app.inject({
        method: "POST",
        url: `/api/v1/rate-limits/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: viewerCookie },
        payload: requestPolicy,
      });
      assert.equal(viewerCreate.statusCode, 403);

      const createdPolicy = await app.inject({
        method: "POST",
        url: `/api/v1/rate-limits/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: requestPolicy,
      });
      assert.equal(createdPolicy.statusCode, 201);
      const policyId = createdPolicy.json<{ policy: { id: string; activationStatus: string } }>().policy.id;
      assert.equal(createdPolicy.json<{ policy: { activationStatus: string } }>().policy.activationStatus, "ACTIVE");

      const outsiderPolicyList = await app.inject({
        method: "GET",
        url: `/api/v1/rate-limits/policies?organizationId=${organizationId}`,
        headers: { cookie: outsiderCookie },
      });
      assert.equal(outsiderPolicyList.statusCode, 404);

      const firstRequest = await app.inject({
        method: "GET",
        url: "/api/v1/auth/me",
        headers: { cookie: ownerCookie },
      });
      assert.equal(firstRequest.statusCode, 200);
      const limitedRequest = await app.inject({
        method: "GET",
        url: "/api/v1/auth/me",
        headers: { cookie: ownerCookie },
      });
      assert.equal(limitedRequest.statusCode, 429);
      assert.equal(limitedRequest.headers["ratelimit-limit"], "1");
      assert.equal(limitedRequest.headers["ratelimit-remaining"], "0");
      assert.ok(Number(limitedRequest.headers["retry-after"]) >= 1);
      const persisted = await prisma.rateLimitEvent.findMany({
        where: { organizationId, policyId },
      });
      assert.equal(persisted.length, 1);
      assert.equal(persisted[0]?.action, "BLOCK");
      assert.equal(persisted[0]?.endpoint, "/api/v1/auth/me");
      const eventHistory = await app.inject({
        method: "GET",
        url: `/api/v1/rate-limits/events?organizationId=${organizationId}&action=BLOCK&endpoint=%2Fapi%2Fv1%2Fauth%2Fme&method=GET`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(eventHistory.statusCode, 200);
      assert.equal(eventHistory.json<{ events: unknown[] }>().events.length, 1);
      const outsiderEvents = await app.inject({
        method: "GET",
        url: `/api/v1/rate-limits/events?organizationId=${organizationId}`,
        headers: { cookie: outsiderCookie },
      });
      assert.equal(outsiderEvents.statusCode, 404);

      const viewerUpdate = await app.inject({
        method: "PATCH",
        url: `/api/v1/rate-limits/policies/${policyId}?organizationId=${organizationId}`,
        headers: { origin, cookie: viewerCookie },
        payload: { priority: 2 },
      });
      assert.equal(viewerUpdate.statusCode, 403);
      const ownerUpdate = await app.inject({
        method: "PATCH",
        url: `/api/v1/rate-limits/policies/${policyId}?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { priority: 2 },
      });
      assert.equal(ownerUpdate.statusCode, 200);
      assert.equal(ownerUpdate.json<{ policy: { version: number; priority: number } }>().policy.version, 2);
      assert.equal(ownerUpdate.json<{ policy: { priority: number } }>().policy.priority, 2);

      const createdApiKey = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/api-keys`,
        headers: { origin, cookie: ownerCookie },
        payload: { name: "Rate-limit API-key integration", scopes: ["projects:read"] },
      });
      assert.equal(createdApiKey.statusCode, 201);
      const apiKeySecret = createdApiKey.json<{ apiKey: { secret: string } }>().apiKey.secret;
      const apiKeyPolicy = await app.inject({
        method: "POST",
        url: `/api/v1/rate-limits/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: {
          scopeTypes: ["API_KEY"],
          algorithm: "SLIDING_WINDOW",
          action: "BLOCK",
          enabled: true,
          priority: 2,
          methods: ["GET"],
          requestLimit: 1,
          windowMs: 60_000,
          endpointPattern: "/api/v1/projects/:id",
        },
      });
      assert.equal(apiKeyPolicy.statusCode, 201);
      const apiKeyHeaders = { authorization: `Bearer ${apiKeySecret}` };
      const apiKeyFirst = await app.inject({
        method: "GET",
        url: `/api/v1/projects/${projectId}`,
        headers: apiKeyHeaders,
      });
      assert.equal(apiKeyFirst.statusCode, 200);
      const apiKeyLimited = await app.inject({
        method: "GET",
        url: `/api/v1/projects/${projectId}`,
        headers: apiKeyHeaders,
      });
      assert.equal(apiKeyLimited.statusCode, 429);

      const sourceIpPolicy = await app.inject({
        method: "POST",
        url: `/api/v1/rate-limits/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: {
          scopeTypes: ["SOURCE_IP"],
          algorithm: "SLIDING_WINDOW",
          action: "BLOCK",
          enabled: true,
          priority: 3,
          methods: ["GET"],
          requestLimit: 1,
          windowMs: 60_000,
          endpointPattern: "/api/v1/projects/:id",
        },
      });
      assert.equal(sourceIpPolicy.statusCode, 201);
      const sourceIpFirst = await app.inject({
        method: "GET",
        url: `/api/v1/projects/${projectId}`,
        headers: { cookie: ownerCookie, "x-forwarded-for": "198.51.100.11" },
      });
      assert.equal(sourceIpFirst.statusCode, 200);
      const sourceIpLimited = await app.inject({
        method: "GET",
        url: `/api/v1/projects/${projectId}`,
        headers: { cookie: ownerCookie, "x-forwarded-for": "203.0.113.99" },
      });
      assert.equal(sourceIpLimited.statusCode, 429);
      assert.equal(sourceIpLimited.headers["ratelimit-limit"], "1");
      assert.equal(sourceIpLimited.headers["ratelimit-remaining"], "0");
      assert.ok(Number(sourceIpLimited.headers["retry-after"]) >= 1);

      const organizationPolicy = await app.inject({
        method: "POST",
        url: `/api/v1/rate-limits/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: {
          scopeTypes: ["ORGANIZATION"],
          algorithm: "SLIDING_WINDOW",
          action: "BLOCK",
          enabled: true,
          priority: 4,
          methods: ["GET"],
          requestLimit: 1,
          windowMs: 60_000,
          endpointPattern: "/api/v1/organizations/:id/projects",
        },
      });
      assert.equal(organizationPolicy.statusCode, 201);
      const organizationFirst = await app.inject({
        method: "GET",
        url: `/api/v1/organizations/${organizationId}/projects`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(organizationFirst.statusCode, 200);
      const organizationLimited = await app.inject({
        method: "GET",
        url: `/api/v1/organizations/${organizationId}/projects`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(organizationLimited.statusCode, 429);

      const analytics = await app.inject({
        method: "GET",
        url: `/api/v1/rate-limits/analytics?organizationId=${organizationId}`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(analytics.statusCode, 200);
      assert.equal(analytics.json<{ totalDecisions: number; blockedRequests: number }>().totalDecisions, 4);
      assert.equal(analytics.json<{ totalDecisions: number; blockedRequests: number }>().blockedRequests, 4);
      const outsiderAnalytics = await app.inject({
        method: "GET",
        url: `/api/v1/rate-limits/analytics?organizationId=${organizationId}`,
        headers: { cookie: outsiderCookie },
      });
      assert.equal(outsiderAnalytics.statusCode, 404);

      // Stale expectedVersion is rejected without overwriting the newer policy.
      const currentPolicy = await prisma.rateLimitPolicy.findUniqueOrThrow({ where: { id: policyId } });
      const stalePatch = await app.inject({
        method: "PATCH",
        url: `/api/v1/rate-limits/policies/${policyId}?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { priority: 99, expectedVersion: currentPolicy.version + 99 },
      });
      assert.equal(stalePatch.statusCode, 409);
      assert.match(stalePatch.body, /stale_policy_version/);
      const afterStale = await prisma.rateLimitPolicy.findUniqueOrThrow({ where: { id: policyId } });
      assert.equal(afterStale.version, currentPolicy.version);
      assert.equal(afterStale.priority, currentPolicy.priority);

      // Matching expectedVersion succeeds and advances the version.
      const freshPatch = await app.inject({
        method: "PATCH",
        url: `/api/v1/rate-limits/policies/${policyId}?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { priority: 5, expectedVersion: currentPolicy.version },
      });
      assert.equal(freshPatch.statusCode, 200, freshPatch.body);
      assert.equal(freshPatch.json<{ policy: { version: number } }>().policy.version, currentPolicy.version + 1);

      // Proxy policies reject USER/API_KEY scopes; API policies accept them.
      const proxyApplicationForScope = await prisma.proxyApplication.create({
        data: { organizationId, name: "Rate-limit scope test", slug: `rl-scope-${randomUUID().slice(0, 8)}` },
      });
      try {
        const proxyUserScope = await app.inject({
          method: "POST",
          url: `/api/v1/rate-limits/policies?organizationId=${organizationId}`,
          headers: { origin, cookie: ownerCookie },
          payload: {
            proxyApplicationId: proxyApplicationForScope.id,
            scopeTypes: ["USER"],
            algorithm: "SLIDING_WINDOW",
            action: "BLOCK",
            enabled: true,
            priority: 1,
            methods: [],
            requestLimit: 10,
            windowMs: 60_000,
          },
        });
        assert.equal(proxyUserScope.statusCode, 400);
        assert.match(proxyUserScope.body, /proxy_identity_unsupported/);
        const proxyApiKeyScope = await app.inject({
          method: "POST",
          url: `/api/v1/rate-limits/policies?organizationId=${organizationId}`,
          headers: { origin, cookie: ownerCookie },
          payload: {
            proxyApplicationId: proxyApplicationForScope.id,
            scopeTypes: ["API_KEY"],
            algorithm: "TOKEN_BUCKET",
            action: "BLOCK",
            enabled: true,
            priority: 1,
            methods: [],
            bucketCapacity: 10,
            refillPerSecond: 1,
          },
        });
        assert.equal(proxyApiKeyScope.statusCode, 400);
        assert.match(proxyApiKeyScope.body, /proxy_identity_unsupported/);
        // Cross-tenant policy read/delete are denied.
        const crossTenantPatch = await app.inject({
          method: "PATCH",
          url: `/api/v1/rate-limits/policies/${policyId}?organizationId=${randomUUID()}`,
          headers: { origin, cookie: ownerCookie },
          payload: { priority: 7 },
        });
        assert.equal(crossTenantPatch.statusCode, 404);
        const viewerDelete = await app.inject({
          method: "DELETE",
          url: `/api/v1/rate-limits/policies/${policyId}?organizationId=${organizationId}`,
          headers: { origin, cookie: viewerCookie },
        });
        assert.equal(viewerDelete.statusCode, 403);
      } finally {
        await prisma.rateLimitPolicy.deleteMany({ where: { proxyApplicationId: proxyApplicationForScope.id } });
        await prisma.proxyApplication.delete({ where: { id: proxyApplicationForScope.id } });
      }
    });

    await organizationSuite.test("DDoS policy APIs enforce RBAC and tenant isolation", async (ddosSuite) => {
      let proxyApplicationId = "";
      ddosSuite.after(async () => {
        if (proxyApplicationId) {
          await prisma.ddosProtectionPolicy.deleteMany({
            where: { proxyApplicationId },
          });
          await prisma.proxyApplication.deleteMany({
            where: { id: proxyApplicationId },
          });
        }
      });
      const suffix = randomUUID();
      const proxyApplication = await prisma.proxyApplication.create({
        data: {
          organizationId,
          name: "DDoS API test",
          slug: `ddos-api-${suffix.slice(0, 8)}`,
        },
      });
      proxyApplicationId = proxyApplication.id;
      const hostname = `ddos-${suffix.slice(0, 8)}.example.test`;
      await prisma.proxyHostname.create({
        data: {
          organizationId,
          proxyApplicationId,
          hostname,
          status: "ENABLED",
          verificationStatus: "VERIFIED",
          enabled: true,
        },
      });
      const policy = {
        hostname,
        enabled: true,
        emergencyMode: false,
        sensitivity: "STANDARD",
        windowMs: 10_000,
        requestThreshold: 100,
        expensiveRequestThreshold: 20,
        expensiveEndpointPrefixes: ["/reports/export"],
        baselineMultiplier: 3,
        mitigationAction: "THROTTLE",
        mitigationDurationSeconds: 30,
        maxInflightOriginRequests: 20,
      };
      const endpoint = `/api/v1/proxy-applications/${proxyApplicationId}/ddos`;
      const anonymousRead = await app.inject({
        method: "GET",
        url: `${endpoint}?organizationId=${organizationId}`,
      });
      assert.equal(anonymousRead.statusCode, 401);
      const viewerWrite = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: viewerCookie },
        payload: policy,
      });
      assert.equal(viewerWrite.statusCode, 403);
      const invalidPolicy = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { ...policy, frequencyLimit: 10_001 },
      });
      assert.equal(invalidPolicy.statusCode, 400);
      const ownerWrite = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: policy,
      });
      assert.equal(ownerWrite.statusCode, 200);
      assert.equal(
        ownerWrite.json<{ policy: { status: string; enabled: boolean } }>().policy.status,
        "PENDING",
        "database intent must not report runtime activation",
      );
      const stored = await prisma.ddosProtectionPolicy.findFirstOrThrow({
        where: { proxyApplicationId },
      });
      assert.equal(stored.status, "PENDING");
      assert.equal(stored.enabled, true);

      const ownerRead = await app.inject({
        method: "GET",
        url: `${endpoint}?organizationId=${organizationId}`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(ownerRead.statusCode, 200);
      assert.equal(ownerRead.json<{ policies: unknown[] }>().policies.length, 1);
      const viewerRead = await app.inject({
        method: "GET",
        url: `${endpoint}?organizationId=${organizationId}`,
        headers: { cookie: viewerCookie },
      });
      assert.equal(viewerRead.statusCode, 200);
      const outsiderRead = await app.inject({
        method: "GET",
        url: `${endpoint}?organizationId=${organizationId}`,
        headers: { cookie: outsiderCookie },
      });
      assert.equal(outsiderRead.statusCode, 404);
      const crossTenantRead = await app.inject({
        method: "GET",
        url: `${endpoint}?organizationId=${randomUUID()}`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(crossTenantRead.statusCode, 404);
      await prisma.proxyHostname.updateMany({
        where: { proxyApplicationId },
        data: { verificationStatus: "PENDING" },
      });
      const activationWithoutEligibleHostname = await app.inject({
        method: "POST",
        url: `${endpoint}/activate?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(activationWithoutEligibleHostname.statusCode, 400);
      assert.match(activationWithoutEligibleHostname.body, /no_eligible_hostname/);
      const stillPending = await prisma.ddosProtectionPolicy.findFirstOrThrow({
        where: { proxyApplicationId },
      });
      assert.equal(stillPending.status, "PENDING");
      assert.equal(stillPending.runtimeHash, null);

      // Stale expectedVersion is rejected without overwriting the newer policy.
      const staleWrite = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { ...policy, requestThreshold: 999, expectedVersion: stillPending.version + 99 },
      });
      assert.equal(staleWrite.statusCode, 409);
      assert.match(staleWrite.body, /stale_policy_version/);
      const afterStale = await prisma.ddosProtectionPolicy.findFirstOrThrow({
        where: { proxyApplicationId },
      });
      assert.equal(afterStale.version, stillPending.version);
      assert.equal(afterStale.requestThreshold, stillPending.requestThreshold);

      // Matching expectedVersion succeeds and advances the version.
      const freshWrite = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { ...policy, requestThreshold: 150, expectedVersion: stillPending.version },
      });
      assert.equal(freshWrite.statusCode, 200, freshWrite.body);
      assert.equal(freshWrite.json<{ policy: { version: number } }>().policy.version, stillPending.version + 1);

      // Manual mitigation expiry is tenant-scoped and audited; cross-tenant is denied.
      const mitigation = await prisma.ddosMitigation.create({
        data: {
          organizationId,
          proxyApplicationId,
          policyId: afterStale.id,
          hostname,
          sourceKey: "a".repeat(64),
          action: "BLOCK",
          expiresAt: new Date(Date.now() + 60_000),
        },
      });
      const crossTenantExpire = await app.inject({
        method: "DELETE",
        url: `${endpoint}/mitigations/${mitigation.id}?organizationId=${randomUUID()}`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(crossTenantExpire.statusCode, 404);
      const viewerExpire = await app.inject({
        method: "DELETE",
        url: `${endpoint}/mitigations/${mitigation.id}?organizationId=${organizationId}`,
        headers: { origin, cookie: viewerCookie },
      });
      assert.equal(viewerExpire.statusCode, 403);
      const ownerExpire = await app.inject({
        method: "DELETE",
        url: `${endpoint}/mitigations/${mitigation.id}?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(ownerExpire.statusCode, 204);
      const expired = await prisma.ddosMitigation.findUniqueOrThrow({ where: { id: mitigation.id } });
      assert.ok(expired.expiresAt.getTime() <= Date.now());
    });

    await organizationSuite.test("bot management policy APIs enforce RBAC, tenant scope and pending activation", async (botSuite) => {
      let proxyApplicationId = "";
      botSuite.after(async () => {
        if (!proxyApplicationId) return;
        await prisma.botManagementEvent.deleteMany({ where: { proxyApplicationId } });
        await prisma.botMitigation.deleteMany({ where: { proxyApplicationId } });
        await prisma.botBehaviorBucket.deleteMany({
          where: { policy: { proxyApplicationId } },
        });
        await prisma.botManagementPolicyVersion.deleteMany({
          where: { policy: { proxyApplicationId } },
        });
        await prisma.botManagementPolicy.deleteMany({ where: { proxyApplicationId } });
        await prisma.proxyApplication.deleteMany({ where: { id: proxyApplicationId } });
      });
      const suffix = randomUUID();
      const proxyApplication = await prisma.proxyApplication.create({
        data: {
          organizationId,
          name: "Bot Management API test",
          slug: `bot-api-${suffix.slice(0, 8)}`,
        },
      });
      proxyApplicationId = proxyApplication.id;
      const hostname = `bot-${suffix.slice(0, 8)}.example.test`;
      await prisma.proxyHostname.create({
        data: {
          organizationId,
          proxyApplicationId,
          hostname,
          status: "PENDING",
          verificationStatus: "PENDING",
          enabled: false,
        },
      });
      const endpoint = `/api/v1/proxy-applications/${proxyApplicationId}/bots`;
      const policy = {
        hostname,
        enabled: true,
        defaultAction: "LOG",
        burstIntervalMs: 100,
        frequencyLimit: 120,
        mitigationSeconds: 30,
        rules: [{
          id: "verified-googlebot",
          priority: 10,
          classification: "VERIFIED_BOT",
          crawler: "googlebot",
          action: "ALLOW",
        }],
      };
      const anonymousRead = await app.inject({
        method: "GET",
        url: `${endpoint}?organizationId=${organizationId}`,
      });
      assert.equal(anonymousRead.statusCode, 401);
      const viewerWrite = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: viewerCookie },
        payload: policy,
      });
      assert.equal(viewerWrite.statusCode, 403);
      const ownerWrite = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: policy,
      });
      assert.equal(ownerWrite.statusCode, 200);
      const saved = ownerWrite.json<{ policy: { id: string; version: number; status: string } }>().policy;
      assert.equal(saved.version, 1);
      assert.equal(saved.status, "PENDING");
      assert.equal(
        await prisma.botManagementPolicyVersion.count({ where: { policyId: saved.id } }),
        1,
      );
      const ownerUpdate = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { ...policy, frequencyLimit: 240, rules: [] },
      });
      assert.equal(ownerUpdate.statusCode, 200);
      assert.equal(
        ownerUpdate.json<{ policy: { version: number } }>().policy.version,
        2,
      );
      const viewerRollback = await app.inject({
        method: "POST",
        url: `${endpoint}/policies/${saved.id}/rollback?organizationId=${organizationId}`,
        headers: { origin, cookie: viewerCookie },
        payload: { version: 1 },
      });
      assert.equal(viewerRollback.statusCode, 403);
      const ownerRollback = await app.inject({
        method: "POST",
        url: `${endpoint}/policies/${saved.id}/rollback?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { version: 1 },
      });
      assert.equal(ownerRollback.statusCode, 200, ownerRollback.body);
      const restored = ownerRollback.json<{
        policy: { version: number; frequencyLimit: number; status: string };
      }>().policy;
      assert.equal(restored.version, 3);
      assert.equal(restored.frequencyLimit, 120);
      assert.equal(restored.status, "PENDING");
      assert.equal(
        await prisma.botManagementPolicyVersion.count({ where: { policyId: saved.id } }),
        3,
      );
      const ownerRead = await app.inject({
        method: "GET",
        url: `${endpoint}?organizationId=${organizationId}`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(ownerRead.statusCode, 200);
      assert.equal(ownerRead.json<{ policies: unknown[] }>().policies.length, 1);
      const outsiderRead = await app.inject({
        method: "GET",
        url: `${endpoint}?organizationId=${organizationId}`,
        headers: { cookie: outsiderCookie },
      });
      assert.equal(outsiderRead.statusCode, 404);
      const crossTenantRead = await app.inject({
        method: "GET",
        url: `${endpoint}?organizationId=${randomUUID()}`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(crossTenantRead.statusCode, 404);
      const analytics = await app.inject({
        method: "GET",
        url: `${endpoint}/analytics?organizationId=${organizationId}`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(analytics.statusCode, 200);
      assert.equal(analytics.json<{ requests: number }>().requests, 0);
      const pendingActivation = await app.inject({
        method: "POST",
        url: `${endpoint}/activate?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(pendingActivation.statusCode, 400);
      assert.match(pendingActivation.body, /no_eligible_hostname/);
      assert.equal(
        (await prisma.botManagementPolicy.findUniqueOrThrow({ where: { id: saved.id } })).status,
        "PENDING",
      );

      // Stale expectedVersion is rejected without overwriting the newer policy.
      const currentBotPolicy = await prisma.botManagementPolicy.findUniqueOrThrow({ where: { id: saved.id } });
      const staleWrite = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { ...policy, frequencyLimit: 999, expectedVersion: currentBotPolicy.version + 99 },
      });
      assert.equal(staleWrite.statusCode, 409);
      assert.match(staleWrite.body, /stale_policy_version/);
      const afterStale = await prisma.botManagementPolicy.findUniqueOrThrow({ where: { id: saved.id } });
      assert.equal(afterStale.version, currentBotPolicy.version);
      assert.equal(afterStale.frequencyLimit, currentBotPolicy.frequencyLimit);

      // Matching expectedVersion succeeds and advances the version.
      const freshWrite = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { ...policy, frequencyLimit: 300, expectedVersion: currentBotPolicy.version },
      });
      assert.equal(freshWrite.statusCode, 200, freshWrite.body);
      assert.equal(freshWrite.json<{ policy: { version: number } }>().policy.version, currentBotPolicy.version + 1);

      // Cross-tenant rollback is denied.
      const crossTenantRollback = await app.inject({
        method: "POST",
        url: `${endpoint}/policies/${saved.id}/rollback?organizationId=${randomUUID()}`,
        headers: { origin, cookie: ownerCookie },
        payload: { version: 1 },
      });
      assert.equal(crossTenantRollback.statusCode, 404);
    });

    await organizationSuite.test("advanced firewall policies enforce tenant RBAC, normalization, history and acknowledgement state", async (firewallSuite) => {
      let proxyApplicationId = "";
      firewallSuite.after(async () => {
        if (!proxyApplicationId) return;
        await prisma.firewallSecurityEvent.deleteMany({ where: { proxyApplicationId } });
        await prisma.firewallPolicyVersion.deleteMany({
          where: { policy: { proxyApplicationId } },
        });
        await prisma.firewallPolicy.deleteMany({ where: { proxyApplicationId } });
        await prisma.proxyApplication.deleteMany({ where: { id: proxyApplicationId } });
      });
      const suffix = randomUUID();
      const proxyApplication = await prisma.proxyApplication.create({
        data: {
          organizationId,
          name: "Advanced Firewall API test",
          slug: `firewall-api-${suffix.slice(0, 8)}`,
        },
      });
      proxyApplicationId = proxyApplication.id;
      const hostname = `firewall-${suffix.slice(0, 8)}.example.test`;
      await prisma.proxyHostname.create({
        data: {
          organizationId,
          proxyApplicationId,
          hostname,
          status: "PENDING",
          verificationStatus: "PENDING",
          enabled: false,
        },
      });
      const endpoint = `/api/v1/proxy-applications/${proxyApplicationId}/firewall`;
      const policy = {
        hostname,
        enabled: true,
        defaultAction: "ALLOW",
        rules: [{
          id: randomUUID(),
          name: "Block documentation range",
          priority: 10,
          network: "192.0.2.129/24",
          action: "BLOCK",
          enabled: true,
          startsAt: null,
          expiresAt: null,
        }],
      };
      const anonymousRead = await app.inject({
        method: "GET",
        url: `${endpoint}?organizationId=${organizationId}`,
      });
      assert.equal(anonymousRead.statusCode, 401);
      const viewerWrite = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: viewerCookie },
        payload: policy,
      });
      assert.equal(viewerWrite.statusCode, 403);
      const invalidNetwork = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: {
          ...policy,
          rules: [{ ...policy.rules[0], network: "192.0.2.0/33" }],
        },
      });
      assert.equal(invalidNetwork.statusCode, 400);
      const ownerWrite = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: policy,
      });
      assert.equal(ownerWrite.statusCode, 200, ownerWrite.body);
      const saved = ownerWrite.json<{
        policy: {
          id: string;
          hostname: string;
          version: number;
          status: string;
          rules: Array<{ network: string }>;
        };
      }>().policy;
      assert.equal(saved.version, 1);
      assert.equal(saved.status, "PENDING");
      assert.equal(saved.hostname, hostname);
      assert.equal(saved.rules[0]?.network, "192.0.2.0/24");
      assert.equal(
        await prisma.firewallPolicyVersion.count({ where: { policyId: saved.id } }),
        1,
      );
      const duplicateNetwork = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: {
          ...policy,
          rules: [
            policy.rules[0],
            { ...policy.rules[0], id: randomUUID(), action: "ALLOW" },
          ],
        },
      });
      assert.equal(duplicateNetwork.statusCode, 400);
      const ownerUpdate = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { ...policy, defaultAction: "LOG", rules: [] },
      });
      assert.equal(ownerUpdate.statusCode, 200);
      assert.equal(ownerUpdate.json<{ policy: { version: number } }>().policy.version, 2);
      const viewerRollback = await app.inject({
        method: "POST",
        url: `/api/v1/firewall/policies/${saved.id}/rollback?organizationId=${organizationId}`,
        headers: { origin, cookie: viewerCookie },
        payload: { version: 1 },
      });
      assert.equal(viewerRollback.statusCode, 403);
      const ownerRollback = await app.inject({
        method: "POST",
        url: `/api/v1/firewall/policies/${saved.id}/rollback?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { version: 1 },
      });
      assert.equal(ownerRollback.statusCode, 200, ownerRollback.body);
      const restored = ownerRollback.json<{
        policy: { version: number; defaultAction: string; status: string };
      }>().policy;
      assert.equal(restored.version, 3);
      assert.equal(restored.defaultAction, "ALLOW");
      assert.equal(restored.status, "PENDING");
      const history = await app.inject({
        method: "GET",
        url: `/api/v1/firewall/policies/${saved.id}/history?organizationId=${organizationId}`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(history.statusCode, 200);
      assert.equal(history.json<{ versions: unknown[] }>().versions.length, 3);
      const ownerRead = await app.inject({
        method: "GET",
        url: `${endpoint}?organizationId=${organizationId}`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(ownerRead.statusCode, 200);
      const readData = ownerRead.json<{
        policies: Array<{ id: string }>;
        intelligence: { asn: { available: boolean }; geoip: { available: boolean } };
        pipeline: string[];
      }>();
      assert.equal(readData.policies.length, 1);
      assert.equal(readData.intelligence.asn.available, false);
      assert.equal(readData.intelligence.geoip.available, false);
      assert.deepEqual(readData.pipeline, [
        "DDOS",
        "BOT_MANAGEMENT",
        "RATE_LIMITING",
        "WAF",
        "ADVANCED_FIREWALL",
        "API_SECURITY",
        "CACHE",
        "ORIGIN",
      ]);
      const outsiderRead = await app.inject({
        method: "GET",
        url: `${endpoint}?organizationId=${organizationId}`,
        headers: { cookie: outsiderCookie },
      });
      assert.equal(outsiderRead.statusCode, 404);
      const crossTenantRead = await app.inject({
        method: "GET",
        url: `${endpoint}?organizationId=${randomUUID()}`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(crossTenantRead.statusCode, 404);
      const pendingActivation = await app.inject({
        method: "POST",
        url: `${endpoint}/activate?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(pendingActivation.statusCode, 400);
      assert.match(pendingActivation.body, /no_eligible_hostname/);
      const stillPending = await prisma.firewallPolicy.findUniqueOrThrow({
        where: { id: saved.id },
      });
      assert.equal(stillPending.status, "PENDING");
      assert.equal(stillPending.runtimeHash, null);

      // Stale expectedVersion is rejected without overwriting newer policy.
      const currentVersion = stillPending.version;
      const staleWrite = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { ...policy, defaultAction: "BLOCK", rules: [], expectedVersion: currentVersion + 99 },
      });
      assert.equal(staleWrite.statusCode, 409);
      assert.match(staleWrite.body, /stale_policy_version/);
      const afterStale = await prisma.firewallPolicy.findUniqueOrThrow({
        where: { id: saved.id },
      });
      assert.equal(afterStale.version, currentVersion);

      // Matching expectedVersion succeeds and advances the version.
      const freshWrite = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { ...policy, defaultAction: "LOG", rules: [], expectedVersion: currentVersion },
      });
      assert.equal(freshWrite.statusCode, 200, freshWrite.body);
      assert.equal(freshWrite.json<{ policy: { version: number } }>().policy.version, currentVersion + 1);

      // Invalid IPv6 CIDR and malformed networks are rejected at the API boundary.
      for (const network of ["2001:db8::/129", "192.0.2.01", "fe80::1%eth0", "not-an-ip"]) {
        const invalid = await app.inject({
          method: "PUT",
          url: `${endpoint}/policies?organizationId=${organizationId}`,
          headers: { origin, cookie: ownerCookie },
          payload: {
            ...policy,
            rules: [{ ...policy.rules[0], network }],
          },
        });
        assert.equal(invalid.statusCode, 400, network);
      }

      // Cross-tenant rollback and delete are denied; owner delete succeeds.
      const crossTenantRollback = await app.inject({
        method: "POST",
        url: `/api/v1/firewall/policies/${saved.id}/rollback?organizationId=${randomUUID()}`,
        headers: { origin, cookie: ownerCookie },
        payload: { version: 1 },
      });
      assert.equal(crossTenantRollback.statusCode, 404);
      const viewerDelete = await app.inject({
        method: "DELETE",
        url: `/api/v1/firewall/policies/${saved.id}?organizationId=${organizationId}`,
        headers: { origin, cookie: viewerCookie },
      });
      assert.equal(viewerDelete.statusCode, 403);
      const ownerDelete = await app.inject({
        method: "DELETE",
        url: `/api/v1/firewall/policies/${saved.id}?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(ownerDelete.statusCode, 200, ownerDelete.body);
      assert.equal(
        await prisma.firewallPolicy.findUnique({ where: { id: saved.id } }),
        null,
      );
    });

    await organizationSuite.test("API security schemas and policies enforce organization isolation and Editor/Admin/Viewer roles", async (apiSecuritySuite) => {
      let proxyApplicationId = "";
      apiSecuritySuite.after(async () => {
        if (!proxyApplicationId) return;
        await prisma.apiAbuseEvent.deleteMany({ where: { proxyApplicationId } });
        await prisma.apiDiscoveredEndpoint.deleteMany({ where: { proxyApplicationId } });
        await prisma.apiSchemaVersion.deleteMany({ where: { schema: { proxyApplicationId } } });
        await prisma.apiSecurityPolicyVersion.deleteMany({ where: { policy: { proxyApplicationId } } });
        await prisma.apiSchema.deleteMany({ where: { proxyApplicationId } });
        await prisma.apiSecurityPolicy.deleteMany({ where: { proxyApplicationId } });
        await prisma.proxyApplication.deleteMany({ where: { id: proxyApplicationId } });
      });
      const suffix = randomUUID();
      const proxyApplication = await prisma.proxyApplication.create({
        data: {
          organizationId,
          name: "API Security integration",
          slug: `api-security-${suffix.slice(0, 8)}`,
        },
      });
      proxyApplicationId = proxyApplication.id;
      const hostname = `api-${suffix.slice(0, 8)}.example.test`;
      await prisma.proxyHostname.create({
        data: {
          organizationId,
          proxyApplicationId,
          hostname,
          status: "ENABLED",
          verificationStatus: "VERIFIED",
          enabled: true,
        },
      });
      const endpoint = `/api/v1/proxy-applications/${proxyApplicationId}/api-security`;
      const source = JSON.stringify({
        openapi: "3.0.3",
        info: { title: "Integration API", version: "1.0.0" },
        paths: {
          "/v1/items/{itemId}": {
            get: {
              parameters: [{
                name: "itemId",
                in: "path",
                required: true,
                schema: { type: "integer", minimum: 1 },
              }],
              responses: { "200": { description: "OK" } },
            },
          },
        },
      });
      const importPayload = {
        hostname,
        name: "Integration API",
        format: "JSON",
        source,
        mode: "MONITOR",
        enabled: true,
      };
      const viewerImport = await app.inject({
        method: "POST",
        url: `${endpoint}/schemas/import?organizationId=${organizationId}`,
        headers: { origin, cookie: viewerCookie },
        payload: importPayload,
      });
      assert.equal(viewerImport.statusCode, 403);
      const ownerImport = await app.inject({
        method: "POST",
        url: `${endpoint}/schemas/import?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: importPayload,
      });
      assert.equal(ownerImport.statusCode, 201, ownerImport.body);
      const schemaId = ownerImport.json<{ schema: { id: string; version: number; status: string } }>().schema.id;
      assert.equal(ownerImport.json<{ schema: { version: number; status: string } }>().schema.version, 1);
      assert.equal(ownerImport.json<{ schema: { version: number; status: string } }>().schema.status, "PENDING");
      const developerImport = await app.inject({
        method: "POST",
        url: `${endpoint}/schemas/import?organizationId=${organizationId}`,
        headers: { origin, cookie: developerCookie },
        payload: {
          ...importPayload,
          name: "Editor API",
          source: source.replace("/v1/items", "/v1/editor-items"),
        },
      });
      assert.equal(developerImport.statusCode, 201, developerImport.body);
      const ownerSchemaUpdate = await app.inject({
        method: "POST",
        url: `${endpoint}/schemas/import?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { ...importPayload, source: source.replace("minimum\":1", "minimum\":2") },
      });
      assert.equal(ownerSchemaUpdate.statusCode, 201, ownerSchemaUpdate.body);
      assert.equal(ownerSchemaUpdate.json<{ schema: { id: string; version: number } }>().schema.id, schemaId);
      assert.equal(ownerSchemaUpdate.json<{ schema: { version: number } }>().schema.version, 2);
      const viewerSchemaRollback = await app.inject({
        method: "POST",
        url: `/api/v1/api-security/schemas/${schemaId}/rollback/1?organizationId=${organizationId}`,
        headers: { origin, cookie: viewerCookie },
        payload: {},
      });
      assert.equal(viewerSchemaRollback.statusCode, 403);
      const ownerSchemaRollback = await app.inject({
        method: "POST",
        url: `/api/v1/api-security/schemas/${schemaId}/rollback/1?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: {},
      });
      assert.equal(ownerSchemaRollback.statusCode, 200, ownerSchemaRollback.body);
      assert.equal(ownerSchemaRollback.json<{ version: number }>().version, 3);
      const outsiderHistory = await app.inject({
        method: "GET",
        url: `/api/v1/api-security/schemas/${schemaId}/history?organizationId=${organizationId}`,
        headers: { cookie: outsiderCookie },
      });
      assert.equal(outsiderHistory.statusCode, 404);
      const foreignOrganizationHistory = await app.inject({
        method: "GET",
        url: `/api/v1/api-security/schemas/${schemaId}/history?organizationId=${randomUUID()}`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(foreignOrganizationHistory.statusCode, 404);
      const policyPayload = {
        hostname,
        enabled: true,
        mode: "ENFORCE",
        maxRequestBodyBytes: 65_536,
        invalidRequestThreshold: 10,
        invalidRequestWindowMs: 60_000,
        endpointRequestThreshold: 100,
        endpointWindowMs: 60_000,
        authFailureThreshold: 10,
        authFailureWindowMs: 60_000,
        expensivePathPrefixes: ["/v1/reports"],
      };
      const developerPolicy = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: developerCookie },
        payload: policyPayload,
      });
      assert.equal(developerPolicy.statusCode, 200, developerPolicy.body);
      const savedPolicy = developerPolicy.json<{ policy: { id: string; status: string; version: number } }>().policy;
      assert.equal(savedPolicy.status, "PENDING");
      assert.equal(savedPolicy.version, 1);
      const ownerPolicyUpdate = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { ...policyPayload, mode: "MONITOR" },
      });
      assert.equal(ownerPolicyUpdate.statusCode, 200, ownerPolicyUpdate.body);
      assert.equal(ownerPolicyUpdate.json<{ policy: { version: number } }>().policy.version, 2);
      const viewerPolicyRollback = await app.inject({
        method: "POST",
        url: `/api/v1/api-security/policies/${savedPolicy.id}/rollback/1?organizationId=${organizationId}`,
        headers: { origin, cookie: viewerCookie },
        payload: {},
      });
      assert.equal(viewerPolicyRollback.statusCode, 403);
      const ownerPolicyRollback = await app.inject({
        method: "POST",
        url: `/api/v1/api-security/policies/${savedPolicy.id}/rollback/1?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: {},
      });
      assert.equal(ownerPolicyRollback.statusCode, 200, ownerPolicyRollback.body);
      assert.equal(ownerPolicyRollback.json<{ version: number }>().version, 3);
      const viewerPolicy = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: viewerCookie },
        payload: { ...policyPayload, enabled: false },
      });
      assert.equal(viewerPolicy.statusCode, 403);
      const ownerHistory = await app.inject({
        method: "GET",
        url: `/api/v1/api-security/policies/${savedPolicy.id}/history?organizationId=${organizationId}`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(ownerHistory.statusCode, 200);
      assert.equal(ownerHistory.json<{ versions: unknown[] }>().versions.length, 3);
      const crossTenantEvents = await app.inject({
        method: "GET",
        url: `${endpoint}/abuse-events?organizationId=${randomUUID()}`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(crossTenantEvents.statusCode, 404);
      const storedPolicy = await prisma.apiSecurityPolicy.findUniqueOrThrow({
        where: { id: savedPolicy.id },
      });
      assert.equal(storedPolicy.runtimeHash, null);
      assert.equal(storedPolicy.status, "PENDING");

      // Stale expectedVersion is rejected without overwriting the newer policy.
      const staleWrite = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { ...policyPayload, mode: "MONITOR", expectedVersion: storedPolicy.version + 99 },
      });
      assert.equal(staleWrite.statusCode, 409);
      assert.match(staleWrite.body, /stale_policy_version/);
      const afterStale = await prisma.apiSecurityPolicy.findUniqueOrThrow({
        where: { id: savedPolicy.id },
      });
      assert.equal(afterStale.version, storedPolicy.version);

      // Matching expectedVersion succeeds and advances the version.
      const freshWrite = await app.inject({
        method: "PUT",
        url: `${endpoint}/policies?organizationId=${organizationId}`,
        headers: { origin, cookie: ownerCookie },
        payload: { ...policyPayload, mode: "MONITOR", expectedVersion: storedPolicy.version },
      });
      assert.equal(freshWrite.statusCode, 200, freshWrite.body);
      assert.equal(freshWrite.json<{ policy: { version: number } }>().policy.version, storedPolicy.version + 1);

      // Cross-tenant policy rollback is denied.
      const crossTenantRollback = await app.inject({
        method: "POST",
        url: `/api/v1/api-security/policies/${savedPolicy.id}/rollback/1?organizationId=${randomUUID()}`,
        headers: { origin, cookie: ownerCookie },
        payload: {},
      });
      assert.equal(crossTenantRollback.statusCode, 404);
    });

    const createdKey = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/api-keys`,
      headers: { origin, cookie: ownerCookie },
      payload: { name: "Read-only integration", scopes: ["projects:read"] },
    });
    assert.equal(createdKey.statusCode, 201);
    const keyBody = createdKey.json<{
      apiKey: { id: string; secret: string };
    }>().apiKey;
    assert.match(keyBody.secret, /^nx_live_[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}$/);
    const persistedKey = await prisma.apiKey.findUniqueOrThrow({
      where: { id: keyBody.id },
    });
    assert.equal(persistedKey.keyHash, digestToken(keyBody.secret.split(".")[1] ?? ""));
    assert.equal(JSON.stringify(persistedKey).includes(keyBody.secret), false);

    const keyRead = await app.inject({
      method: "GET",
      url: `/api/v1/projects/${projectId}`,
      headers: { authorization: `Bearer ${keyBody.secret}` },
    });
    assert.equal(keyRead.statusCode, 200);

    const keyList = await app.inject({
      method: "GET",
      url: `/api/v1/organizations/${organizationId}/api-keys`,
      headers: { cookie: ownerCookie },
    });
    assert.equal(keyList.statusCode, 200);
    assert.equal(JSON.stringify(keyList.json()).includes(keyBody.secret), false);
    assert.equal(JSON.stringify(keyList.json()).includes(persistedKey.keyHash), false);

    const viewerKeyCreate = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/api-keys`,
      headers: { origin, cookie: viewerCookie },
      payload: { name: "Not allowed", scopes: ["projects:read"] },
    });
    assert.equal(viewerKeyCreate.statusCode, 403);

    const unsupportedScope = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/api-keys`,
      headers: { origin, cookie: ownerCookie },
      payload: { name: "Unsupported scope", scopes: ["projects:write"] },
    });
    assert.equal(unsupportedScope.statusCode, 400);

    const invalidExpiry = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/api-keys`,
      headers: { origin, cookie: ownerCookie },
      payload: {
        name: "Already expired",
        scopes: ["projects:read"],
        expiresAt: new Date(Date.now() - 1_000).toISOString(),
      },
    });
    assert.equal(invalidExpiry.statusCode, 400);

    const expiringKeyResponse = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/api-keys`,
      headers: { origin, cookie: ownerCookie },
      payload: {
        name: "Expiring read-only key",
        scopes: ["projects:read"],
        expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1_000).toISOString(),
      },
    });
    assert.equal(expiringKeyResponse.statusCode, 201);
    const expiringKey = expiringKeyResponse.json<{
      apiKey: { id: string; secret: string };
    }>().apiKey;
    await prisma.apiKey.update({
      where: { id: expiringKey.id },
      data: { expiresAt: new Date(Date.now() - 1_000) },
    });
    const expiredKeyUse = await app.inject({
      method: "GET",
      url: `/api/v1/projects/${projectId}`,
      headers: { authorization: `Bearer ${expiringKey.secret}` },
    });
    assert.equal(expiredKeyUse.statusCode, 401);

    const revoke = await app.inject({
      method: "DELETE",
      url: `/api/v1/api-keys/${keyBody.id}`,
      headers: { origin, cookie: ownerCookie },
    });
    assert.equal(revoke.statusCode, 204);
    const revokedKeyUse = await app.inject({
      method: "GET",
      url: `/api/v1/projects/${projectId}`,
      headers: { authorization: `Bearer ${keyBody.secret}` },
    });
    assert.equal(revokedKeyUse.statusCode, 401);

    const archived = await app.inject({
      method: "DELETE",
      url: `/api/v1/projects/${projectId}`,
      headers: { origin, cookie: ownerCookie },
    });
    assert.equal(archived.statusCode, 204);
    const archivedProjectRead = await app.inject({
      method: "GET",
      url: `/api/v1/projects/${projectId}`,
      headers: { cookie: ownerCookie },
    });
    assert.equal(archivedProjectRead.statusCode, 404);

    const auditRows = await prisma.auditLog.findMany();
    assert.ok(auditRows.length > 0);
    assert.equal(
      JSON.stringify(auditRows).includes(password),
      false,
    );
    assert.equal(
      JSON.stringify(auditRows).includes("tenant-owner@example.test"),
      false,
    );
    assert.equal(ownerUser.id.length, 36);
    await organizationSuite.test("DNS zone, record, import/export, history and tenant controls", async () => {
      const dnsProjectResponse = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/projects`,
        headers: { origin, cookie: ownerCookie },
        payload: { name: "DNS project", slug: "dns-project" },
      });
      assert.equal(dnsProjectResponse.statusCode, 201);
      const dnsProjectId = dnsProjectResponse.json<{
        project: { id: string };
      }>().project.id;

      const otherOrganizationResponse = await app.inject({
        method: "POST",
        url: "/api/v1/organizations",
        headers: { origin, cookie: ownerCookie },
        payload: { name: "Other workspace", slug: "other-workspace" },
      });
      assert.equal(otherOrganizationResponse.statusCode, 201);
      const otherOrganizationId = otherOrganizationResponse.json<{
        organization: { id: string };
      }>().organization.id;
      const otherProjectResponse = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${otherOrganizationId}/projects`,
        headers: { origin, cookie: ownerCookie },
        payload: { name: "Other project", slug: "other-project" },
      });
      assert.equal(otherProjectResponse.statusCode, 201);
      const otherProjectId = otherProjectResponse.json<{
        project: { id: string };
      }>().project.id;

      const crossOrganizationProject = await app.inject({
        method: "POST",
        url: "/api/v1/dns/zones",
        headers: { origin, cookie: ownerCookie },
        payload: {
          organizationId,
          projectId: otherProjectId,
          domain: "invalid-project.example.test",
        },
      });
      assert.equal(crossOrganizationProject.statusCode, 404);

      const createdZone = await app.inject({
        method: "POST",
        url: "/api/v1/dns/zones",
        headers: { origin, cookie: ownerCookie },
        payload: {
          organizationId,
          projectId: dnsProjectId,
          domain: "Example.Test.",
        },
      });
      assert.equal(createdZone.statusCode, 201, createdZone.body);
      const zone = createdZone.json<{
        zone: { id: string; domain: string; status: string };
      }>().zone;
      assert.equal(zone.domain, "example.test");
      assert.equal(zone.status, "PENDING");

      const duplicateZone = await app.inject({
        method: "POST",
        url: "/api/v1/dns/zones",
        headers: { origin, cookie: ownerCookie },
        payload: { organizationId, domain: "example.test" },
      });
      assert.equal(duplicateZone.statusCode, 409);

      const viewerZoneCreate = await app.inject({
        method: "POST",
        url: "/api/v1/dns/zones",
        headers: { origin, cookie: viewerCookie },
        payload: { organizationId, domain: "viewer.example.test" },
      });
      assert.equal(viewerZoneCreate.statusCode, 403);
      const developerZoneCreate = await app.inject({
        method: "POST",
        url: "/api/v1/dns/zones",
        headers: { origin, cookie: developerCookie },
        payload: { organizationId, domain: "developer.example.test" },
      });
      assert.equal(developerZoneCreate.statusCode, 403);

      const outsiderZoneRead = await app.inject({
        method: "GET",
        url: `/api/v1/dns/zones/${zone.id}`,
        headers: { cookie: outsiderCookie },
      });
      assert.equal(outsiderZoneRead.statusCode, 404);
      const outsiderZoneList = await app.inject({
        method: "GET",
        url: `/api/v1/dns/zones?organizationId=${organizationId}`,
        headers: { cookie: outsiderCookie },
      });
      assert.equal(outsiderZoneList.statusCode, 404);

      const changedZone = await app.inject({
        method: "PATCH",
        url: `/api/v1/dns/zones/${zone.id}`,
        headers: { origin, cookie: ownerCookie },
        payload: { defaultTtl: 600, projectId: dnsProjectId },
      });
      assert.equal(changedZone.statusCode, 200);
      const viewerZoneUpdate = await app.inject({
        method: "PATCH",
        url: `/api/v1/dns/zones/${zone.id}`,
        headers: { origin, cookie: viewerCookie },
        payload: { defaultTtl: 300 },
      });
      assert.equal(viewerZoneUpdate.statusCode, 403);

      const zoneList = await app.inject({
        method: "GET",
        url: `/api/v1/dns/zones?organizationId=${organizationId}&status=PENDING&search=example`,
        headers: { cookie: viewerCookie },
      });
      assert.equal(zoneList.statusCode, 200);
      assert.equal(zoneList.json<{ zones: unknown[] }>().zones.length, 1);
      const overview = await app.inject({
        method: "GET",
        url: `/api/v1/dns/overview?organizationId=${organizationId}`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(overview.statusCode, 200);

      const invalidA = await app.inject({
        method: "POST",
        url: `/api/v1/dns/zones/${zone.id}/records`,
        headers: { origin, cookie: ownerCookie },
        payload: { name: "@", type: "A", content: "999.1.1.1" },
      });
      assert.equal(invalidA.statusCode, 400);
      const invalidAaaa = await app.inject({
        method: "POST",
        url: `/api/v1/dns/zones/${zone.id}/records`,
        headers: { origin, cookie: ownerCookie },
        payload: { name: "bad-v6", type: "AAAA", content: "2001:db8::xyz" },
      });
      assert.equal(invalidAaaa.statusCode, 400);
      const invalidTtl = await app.inject({
        method: "POST",
        url: `/api/v1/dns/zones/${zone.id}/records`,
        headers: { origin, cookie: ownerCookie },
        payload: { name: "bad-ttl", type: "A", content: "192.0.2.1", ttl: -1 },
      });
      assert.equal(invalidTtl.statusCode, 400);
      const invalidMx = await app.inject({
        method: "POST",
        url: `/api/v1/dns/zones/${zone.id}/records`,
        headers: { origin, cookie: ownerCookie },
        payload: { name: "@", type: "MX", content: "mail.example.test" },
      });
      assert.equal(invalidMx.statusCode, 400);
      const apexCname = await app.inject({
        method: "POST",
        url: `/api/v1/dns/zones/${zone.id}/records`,
        headers: { origin, cookie: ownerCookie },
        payload: { name: "@", type: "CNAME", content: "edge.example.net" },
      });
      assert.equal(apexCname.statusCode, 400);

      const recordInputs = [
        { name: "@", type: "A", content: "192.0.2.1" },
        { name: "v6", type: "AAAA", content: "2001:db8::1" },
        { name: "alias", type: "CNAME", content: "edge.example.net." },
        { name: "@", type: "MX", content: "mail.example.net", priority: 10 },
        { name: "@", type: "TXT", content: "  preserve spaces  " },
        { name: "@", type: "NS", content: "ns1.example.net." },
        {
          name: "_sip._tcp",
          type: "SRV",
          content: "sip.example.net.",
          priority: 10,
          weight: 5,
          port: 5060,
        },
        {
          name: "@",
          type: "CAA",
          content: "letsencrypt.org",
          caaFlags: 0,
          caaTag: "issue",
        },
        { name: "4", type: "PTR", content: "host.example.net." },
        { name: "www", type: "A", content: "192.0.2.2" },
      ] as const;
      const createdRecords: Array<{ id: string; name: string; type: string }> = [];
      for (const payload of recordInputs) {
        const response = await app.inject({
          method: "POST",
          url: `/api/v1/dns/zones/${zone.id}/records`,
          headers: { origin, cookie: developerCookie },
          payload,
        });
        assert.equal(response.statusCode, 201, `${payload.type}: ${response.body}`);
        createdRecords.push(
          response.json<{
            record: { id: string; name: string; type: string };
          }>().record,
        );
      }
      const viewerRecordWrite = await app.inject({
        method: "POST",
        url: `/api/v1/dns/zones/${zone.id}/records`,
        headers: { origin, cookie: viewerCookie },
        payload: { name: "viewer", type: "A", content: "192.0.2.44" },
      });
      assert.equal(viewerRecordWrite.statusCode, 403);
      const duplicateRecord = await app.inject({
        method: "POST",
        url: `/api/v1/dns/zones/${zone.id}/records`,
        headers: { origin, cookie: ownerCookie },
        payload: { name: "@", type: "A", content: "192.0.2.1" },
      });
      assert.equal(duplicateRecord.statusCode, 409);
      const cnameConflict = await app.inject({
        method: "POST",
        url: `/api/v1/dns/zones/${zone.id}/records`,
        headers: { origin, cookie: ownerCookie },
        payload: { name: "www", type: "CNAME", content: "edge.example.net." },
      });
      assert.equal(cnameConflict.statusCode, 409);

      const updatedRecord = await app.inject({
        method: "PATCH",
        url: `/api/v1/dns/records/${createdRecords[0]?.id}`,
        headers: { origin, cookie: ownerCookie },
        payload: { content: "192.0.2.5" },
      });
      assert.equal(updatedRecord.statusCode, 200);
      const recordRead = await app.inject({
        method: "GET",
        url: `/api/v1/dns/records/${createdRecords[0]?.id}`,
        headers: { cookie: viewerCookie },
      });
      assert.equal(recordRead.statusCode, 200);
      const recordList = await app.inject({
        method: "GET",
        url: `/api/v1/dns/zones/${zone.id}/records?type=AAAA&search=v6`,
        headers: { cookie: viewerCookie },
      });
      assert.equal(recordList.statusCode, 200);
      assert.equal(recordList.json<{ records: unknown[] }>().records.length, 1);
      const deletedRecord = await app.inject({
        method: "DELETE",
        url: `/api/v1/dns/records/${createdRecords.at(-1)?.id}`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(deletedRecord.statusCode, 204);

      const importZoneResponse = await app.inject({
        method: "POST",
        url: "/api/v1/dns/zones",
        headers: { origin, cookie: ownerCookie },
        payload: { organizationId, domain: "import.example.test" },
      });
      assert.equal(importZoneResponse.statusCode, 201);
      const importZoneId = importZoneResponse.json<{
        zone: { id: string };
      }>().zone.id;
      const zoneFile = [
        "$ORIGIN import.example.test.",
        "$TTL 3600",
        "@ IN SOA ns1.import.example.test. hostmaster.import.example.test. (",
        "  2026010101",
        "  7200",
        "  3600",
        "  1209600",
        "  300",
        ")",
        "@ IN NS ns1.import.example.test.",
        "@ IN A 192.0.2.10",
        "_acme-challenge IN TXT \"hello \" \"world\"",
        "@ IN CAA 0 issue \"letsencrypt.org\"",
      ].join("\n");
      const importPreview = await app.inject({
        method: "POST",
        url: `/api/v1/dns/zones/${importZoneId}/import`,
        headers: { origin, cookie: ownerCookie },
        payload: { zoneFile },
      });
      assert.equal(importPreview.statusCode, 200, importPreview.body);
      assert.equal(importPreview.json<{ valid: boolean; applied: boolean }>().valid, true);
      assert.equal(importPreview.json<{ applied: boolean }>().applied, false);
      assert.equal(
        await prisma.dnsRecord.count({ where: { zoneId: importZoneId } }),
        0,
      );
      const importApplied = await app.inject({
        method: "POST",
        url: `/api/v1/dns/zones/${importZoneId}/import`,
        headers: { origin, cookie: ownerCookie },
        payload: { zoneFile, apply: true },
      });
      assert.equal(importApplied.statusCode, 201, importApplied.body);
      assert.equal(importApplied.json<{ importedRecords: number }>().importedRecords, 4);
      assert.equal(
        await prisma.dnsRecord.count({ where: { zoneId: importZoneId } }),
        4,
      );
      assert.equal(
        await prisma.dnsZoneSoa.count({ where: { zoneId: importZoneId } }),
        1,
      );
      const exportResponse = await app.inject({
        method: "GET",
        url: `/api/v1/dns/zones/${importZoneId}/export`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(exportResponse.statusCode, 200);
      assert.match(exportResponse.body, /\$ORIGIN import\.example\.test\./);
      assert.match(exportResponse.body, /"hello world"/);

      const invalidImport = await app.inject({
        method: "POST",
        url: `/api/v1/dns/zones/${importZoneId}/import`,
        headers: { origin, cookie: ownerCookie },
        payload: {
          apply: true,
          zoneFile: zoneFile.replace("@ IN A 192.0.2.10", "@ IN A 999.0.2.10"),
        },
      });
      assert.equal(invalidImport.statusCode, 422);
      assert.equal(invalidImport.json<{ applied: boolean }>().applied, false);
      assert.equal(
        await prisma.dnsRecord.count({ where: { zoneId: importZoneId } }),
        4,
      );

      const history = await app.inject({
        method: "GET",
        url: `/api/v1/dns/zones/${importZoneId}/history`,
        headers: { cookie: viewerCookie },
      });
      assert.equal(history.statusCode, 200);
      assert.ok(
        history.json<{ history: Array<{ operation: string }> }>().history.some(
          (entry) => entry.operation === "dns.records.imported",
        ),
      );
      const storedHistory = await prisma.dnsChangeLog.findMany({
        where: { zoneIdSnapshot: importZoneId },
      });
      assert.ok(storedHistory.some((entry) => entry.requestId === importApplied.headers["x-request-id"]));

      const activation = await app.inject({
        method: "POST",
        url: `/api/v1/dns/zones/${zone.id}/activate`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(activation.statusCode, 503);
      assert.equal(
        (await prisma.dnsZone.findUniqueOrThrow({ where: { id: zone.id } })).status,
        "PENDING",
      );
      const paused = await app.inject({
        method: "POST",
        url: `/api/v1/dns/zones/${zone.id}/pause`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(paused.statusCode, 200);
      assert.equal(
        paused.json<{ authoritativeDns: string }>().authoritativeDns,
        "not_configured",
      );
      const pausedState = await prisma.dnsZone.findUniqueOrThrow({
        where: { id: zone.id },
      });
      assert.equal(pausedState.status, "PAUSED");

      const deletedZone = await app.inject({
        method: "DELETE",
        url: `/api/v1/dns/zones/${zone.id}`,
        headers: { origin, cookie: viewerCookie },
      });
      assert.equal(deletedZone.statusCode, 403);
      const ownerDeletedZone = await app.inject({
        method: "DELETE",
        url: `/api/v1/dns/zones/${zone.id}`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(ownerDeletedZone.statusCode, 204);
      const retainedHistory = await app.inject({
        method: "GET",
        url: `/api/v1/dns/zones/${zone.id}/history`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(retainedHistory.statusCode, 200);
      assert.ok(
        retainedHistory.json<{ history: unknown[] }>().history.length > 0,
      );

      const ipLookup = await app.inject({
        method: "GET",
        url: "/api/v1/dns/diagnostics/lookup?domain=127.0.0.1&type=A",
        headers: { cookie: ownerCookie },
      });
      assert.equal(ipLookup.statusCode, 400);
      const resolverOverride = await app.inject({
        method: "GET",
        url: "/api/v1/dns/diagnostics/lookup?domain=example.test&type=A&resolver=127.0.0.1",
        headers: { cookie: ownerCookie },
      });
      assert.equal(resolverOverride.statusCode, 400);
      await prisma.rateLimitBucket.deleteMany();
      for (let attempt = 0; attempt < 20; attempt += 1) {
        const lookup = await app.inject({
          method: "GET",
          url: "/api/v1/dns/diagnostics/lookup?domain=example.test&type=A",
          headers: { cookie: ownerCookie },
        });
        assert.equal(lookup.statusCode, 200, lookup.body);
        assert.equal(
          lookup.json<{ lookup: { resolverUsed: string } }>().lookup.resolverUsed,
          "127.0.0.1",
        );
      }
      const lookupRateLimited = await app.inject({
        method: "GET",
        url: "/api/v1/dns/diagnostics/lookup?domain=example.test&type=A",
        headers: { cookie: ownerCookie },
      });
      assert.equal(lookupRateLimited.statusCode, 429);

      await prisma.dnsZone.update({
        where: { id: importZoneId },
        data: { status: "ACTIVE" },
      });
      const authoritativeReload = await app.inject({
        method: "POST",
        url: "/api/v1/authoritative/reload",
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(authoritativeReload.statusCode, 200);
      assert.ok(
        authoritativeReload.json<{ reload: { loaded: number } }>().reload.loaded >= 1,
      );
      const authoritativeStatus = await app.inject({
        method: "GET",
        url: "/api/v1/authoritative/status",
        headers: { cookie: ownerCookie },
      });
      assert.equal(authoritativeStatus.statusCode, 200);
      assert.equal(
        authoritativeStatus.json<{ authoritative: { publicOperational: boolean } }>()
          .authoritative.publicOperational,
        false,
      );
      const unauthorizedTransfer = await app.inject({
        method: "POST",
        url: "/api/v1/authoritative/transfers/simulate",
        headers: { origin, cookie: ownerCookie },
        payload: {
          type: "AXFR",
          primarySerial: 2026112701,
          secondarySerial: 2026112601,
          authorized: false,
        },
      });
      assert.equal(unauthorizedTransfer.statusCode, 200);
      assert.equal(
        unauthorizedTransfer.json<{ transfer: { allowed: boolean } }>().transfer.allowed,
        false,
      );
      const dnssecEnable = await app.inject({
        method: "POST",
        url: `/api/v1/dns/zones/${importZoneId}/dnssec/enable`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(dnssecEnable.statusCode, 200);
      const dnssecKeys = await app.inject({
        method: "POST",
        url: `/api/v1/dns/zones/${importZoneId}/dnssec/keys`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(dnssecKeys.statusCode, 201, dnssecKeys.body);
      assert.equal(
        dnssecKeys.json<{ privateKeysReturned: boolean }>().privateKeysReturned,
        false,
      );
      assert.equal(
        dnssecKeys.json<{ keys: unknown[] }>().keys.length,
        2,
      );
      const dnssecSign = await app.inject({
        method: "POST",
        url: `/api/v1/dns/zones/${importZoneId}/dnssec/sign`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(dnssecSign.statusCode, 200, dnssecSign.body);
      assert.equal(
        dnssecSign.json<{ signing: { status: string; publicOperational: boolean } }>()
          .signing.status,
        "VALID",
      );
      assert.equal(
        dnssecSign.json<{ signing: { active: boolean } }>().signing.active,
        true,
      );
      assert.equal(
        dnssecSign.json<{ signing: { publicOperational: boolean } }>()
          .signing.publicOperational,
        false,
      );
      const dnssecStatus = await app.inject({
        method: "GET",
        url: `/api/v1/dns/zones/${importZoneId}/dnssec`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(dnssecStatus.statusCode, 200);
      assert.ok(
        dnssecStatus.json<{ dnssec: { ds: unknown[] } }>().dnssec.ds.length >= 1,
      );
      const dnssecValidate = await app.inject({
        method: "GET",
        url: `/api/v1/dns/zones/${importZoneId}/dnssec/validate`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(dnssecValidate.statusCode, 200);
      assert.equal(
        dnssecValidate.json<{ validation: { publicOperational: boolean } }>()
          .validation.publicOperational,
        false,
      );
      const restoredSignedBaseline = await app.inject({
        method: "POST",
        url: `/api/v1/dns/zones/${importZoneId}/dnssec/sign`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(restoredSignedBaseline.statusCode, 200, restoredSignedBaseline.body);
      assert.equal(
        restoredSignedBaseline.json<{ signing: { active: boolean } }>()
          .signing.active,
        true,
      );
      const snapshotStateBeforeFailure =
        await prisma.dnssecState.findUniqueOrThrow({
          where: { zoneId: importZoneId },
        });
      const activeSnapshotRowsBeforeFailure =
        await prisma.dnssecSignature.findMany({
          where: {
            zoneId: importZoneId,
            sourceHash: snapshotStateBeforeFailure.signedSourceHash,
          },
          orderBy: [{ ownerName: "asc" }, { typeCovered: "asc" }, { keyTag: "asc" }],
        });
      const signingOwner = await prisma.user.findUniqueOrThrow({
        where: { email: "owner@example.test" },
        select: { id: true },
      });
      await prisma.dnssecSigningJob.upsert({
        where: { zoneId: importZoneId },
        create: {
          zoneId: importZoneId,
          requestedById: signingOwner.id,
          requestId: "m7.4-snapshot-construction",
          status: "PENDING",
          phase: "SIGN_CURRENT_KEYS",
        },
        update: {
          requestedById: signingOwner.id,
          requestId: "m7.4-snapshot-construction",
          status: "PENDING",
          phase: "SIGN_CURRENT_KEYS",
          attempts: 0,
          availableAt: new Date(),
          leaseUntil: null,
          lastError: null,
        },
      });
      const snapshotFailure = injectSnapshotConstructionFailure(app.prisma, 2);
      try {
        await runDnssecSigningJobs(app, 1, 4);
      } finally {
        snapshotFailure.restore();
      }
      const failedSnapshotJob = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.equal(snapshotFailure.writes(), 2);
      assert.equal(failedSnapshotJob.status, "RETRY_SCHEDULED");
      assert.equal(failedSnapshotJob.attempts, 1);
      assert.match(failedSnapshotJob.lastError ?? "", /internal server error/i);
      const snapshotStateAfterFailure =
        await prisma.dnssecState.findUniqueOrThrow({
          where: { zoneId: importZoneId },
        });
      assert.equal(snapshotStateAfterFailure.status, "VALID");
      assert.equal(
        snapshotStateAfterFailure.signedSourceHash,
        snapshotStateBeforeFailure.signedSourceHash,
      );
      assert.equal(
        snapshotStateAfterFailure.signedSerial,
        snapshotStateBeforeFailure.signedSerial,
      );
      assert.deepEqual(
        await prisma.dnssecSignature.findMany({
          where: {
            zoneId: importZoneId,
            sourceHash: snapshotStateBeforeFailure.signedSourceHash,
          },
          orderBy: [{ ownerName: "asc" }, { typeCovered: "asc" }, { keyTag: "asc" }],
        }),
        activeSnapshotRowsBeforeFailure,
      );
      assert.equal(
        app.authoritativeZoneManager.query(
          "import.example.test",
          "A",
          true,
        ).rcode,
        "NOERROR",
      );
      const snapshotFailureKsk = await prisma.dnssecKey.findFirstOrThrow({
        where: { zoneId: importZoneId, role: "KSK", status: "ACTIVE" },
      });
      const snapshotFailureZsk = await prisma.dnssecKey.findFirstOrThrow({
        where: { zoneId: importZoneId, role: "ZSK", status: "ACTIVE" },
      });
      const previousSnapshotValidation = await assertServedRolloverSnapshot({
        manager: app.authoritativeZoneManager,
        domain: "import.example.test",
        ksk: snapshotFailureKsk,
        expectedDnskeyCount: 2,
        expectedASignatureCount: 1,
        expectedASignatureKeyTags: [snapshotFailureZsk.keyTag],
      });
      assert.ok(previousSnapshotValidation, "BIND delv is required for snapshot failure evidence");
      await prisma.dnssecSigningJob.update({
        where: { zoneId: importZoneId },
        data: { availableAt: new Date(Date.now() - 1) },
      });
      await runDnssecSigningJobs(app, 1, 4);
      const recoveredSnapshotJob = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.equal(recoveredSnapshotJob.status, "SUCCEEDED");
      const recoveredSnapshotRows = await prisma.dnssecSignature.findMany({
        where: {
          zoneId: importZoneId,
          sourceHash: snapshotStateBeforeFailure.signedSourceHash,
        },
      });
      assert.equal(recoveredSnapshotRows.length, activeSnapshotRowsBeforeFailure.length);
      assert.equal(
        recoveredSnapshotRows.some((row) =>
          activeSnapshotRowsBeforeFailure.some((previous) => previous.id === row.id)
        ),
        false,
      );
      const recoveredSnapshotValidation = await assertServedRolloverSnapshot({
        manager: app.authoritativeZoneManager,
        domain: "import.example.test",
        ksk: snapshotFailureKsk,
        expectedDnskeyCount: 2,
        expectedASignatureCount: 1,
        expectedASignatureKeyTags: [snapshotFailureZsk.keyTag],
      });
      assert.ok(recoveredSnapshotValidation, "BIND delv is required for recovered snapshot evidence");
      const failureTestRecord = await prisma.dnsRecord.findFirstOrThrow({
        where: { zoneId: importZoneId, type: "A" },
      });
      const serialBeforeFailureTests = (
        await prisma.dnssecState.findUniqueOrThrow({
          where: { zoneId: importZoneId },
        })
      ).signedSerial;
      const failureTestMutation = await app.inject({
        method: "PATCH",
        url: `/api/v1/dns/records/${failureTestRecord.id}`,
        headers: { origin, cookie: ownerCookie },
        payload: { content: "192.0.2.14" },
      });
      assert.equal(failureTestMutation.statusCode, 200);
      const activeZsk = await prisma.dnssecKey.findFirstOrThrow({
        where: {
          zoneId: importZoneId,
          role: "ZSK",
          status: "ACTIVE",
        },
      });
      const originalEncryptedPrivateKey = activeZsk.privateKeyEncrypted;
      const originalKeyStatus = activeZsk.status;
      const restoreReloadAll =
        app.authoritativeZoneManager.reloadAll.bind(
          app.authoritativeZoneManager,
        );
      try {
        await prisma.dnssecKey.update({
          where: { id: activeZsk.id },
          data: { status: "RETIRED" },
        });
        await runDnssecSigningJobs(app, 2, 3);
        let failedSigning = await prisma.dnssecSigningJob.findUniqueOrThrow({
          where: { zoneId: importZoneId },
        });
        assert.equal(failedSigning.status, "RETRY_SCHEDULED");
        assert.equal(failedSigning.attempts, 1);
        assert.ok(failedSigning.lastError);

        await prisma.dnssecKey.update({
          where: { id: activeZsk.id },
          data: {
            status: originalKeyStatus,
            privateKeyEncrypted: Buffer.from("corrupted-key").toString("base64"),
          },
        });
        await prisma.dnssecSigningJob.update({
          where: { zoneId: importZoneId },
          data: { availableAt: new Date(Date.now() - 1) },
        });
        await runDnssecSigningJobs(app, 2, 3);
        failedSigning = await prisma.dnssecSigningJob.findUniqueOrThrow({
          where: { zoneId: importZoneId },
        });
        assert.equal(failedSigning.status, "RETRY_SCHEDULED");
        assert.equal(failedSigning.attempts, 2);
        assert.ok(failedSigning.lastError);

        await prisma.dnssecKey.update({
          where: { id: activeZsk.id },
          data: { privateKeyEncrypted: originalEncryptedPrivateKey },
        });
        app.authoritativeZoneManager.reloadAll = async () => ({
          loaded: 0,
          failed: 1,
          failedZones: [{
            domain: "import.example.test",
            reason: "Injected activation failure",
          }],
        });
        await prisma.dnssecSigningJob.update({
          where: { zoneId: importZoneId },
          data: { availableAt: new Date(Date.now() - 1) },
        });
        await runDnssecSigningJobs(app, 2, 3);
        failedSigning = await prisma.dnssecSigningJob.findUniqueOrThrow({
          where: { zoneId: importZoneId },
        });
        assert.equal(failedSigning.status, "FAILED");
        assert.equal(failedSigning.attempts, 3);
        assert.ok(failedSigning.lastError);
        assert.equal(
          app.authoritativeZoneManager.query(
            "import.example.test",
            "A",
            true,
          ).rcode,
          "SERVFAIL",
        );
      } finally {
        app.authoritativeZoneManager.reloadAll = restoreReloadAll;
        await prisma.dnssecKey.update({
          where: { id: activeZsk.id },
          data: {
            status: originalKeyStatus,
            privateKeyEncrypted: originalEncryptedPrivateKey,
          },
        });
      }
      const recoveredMutation = await app.inject({
        method: "PATCH",
        url: `/api/v1/dns/records/${failureTestRecord.id}`,
        headers: { origin, cookie: ownerCookie },
        payload: { content: "192.0.2.15" },
      });
      assert.equal(recoveredMutation.statusCode, 200);
      const requeuedAfterFailure = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.equal(requeuedAfterFailure.status, "PENDING");
      assert.equal(requeuedAfterFailure.attempts, 0);
      await runDnssecSigningJobs(app, 2, 3);
      const recoveredSigning = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.equal(recoveredSigning.status, "SUCCEEDED");
      assert.ok(
        (await prisma.dnssecState.findUniqueOrThrow({
          where: { zoneId: importZoneId },
        })).signedSerial > serialBeforeFailureTests,
      );
      assert.equal(
        app.authoritativeZoneManager.getZone("import.example.test")?.records
          .some((record) => record.type === "A" && record.content === "192.0.2.15"),
        true,
      );
      const dnssecRollover = await app.inject({
        method: "POST",
        url: `/api/v1/dns/zones/${importZoneId}/dnssec/rollover`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(dnssecRollover.statusCode, 200, dnssecRollover.body);
      assert.equal(
        dnssecRollover.json<{ rollover: { privateKeysReturned: boolean } }>()
          .rollover.privateKeysReturned,
        false,
      );
      const oldRolloverZsk = await prisma.dnssecKey.findFirstOrThrow({
        where: { zoneId: importZoneId, role: "ZSK", status: "ROLLOVER" },
      });
      const replacementZsk = await prisma.dnssecKey.findFirstOrThrow({
        where: { zoneId: importZoneId, role: "ZSK", status: "ACTIVE" },
      });
      const replacementEncryptedKey = replacementZsk.privateKeyEncrypted;
      await prisma.dnssecKey.update({
        where: { id: replacementZsk.id },
        data: { privateKeyEncrypted: Buffer.from("broken-rollover-key").toString("base64") },
      });
      await runDnssecSigningJobs(app, 2, 4);
      let rolloverJob = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.equal(rolloverJob.status, "RETRY_SCHEDULED");
      assert.ok(rolloverJob.lastError);
      assert.equal(
        app.authoritativeZoneManager.query("import.example.test", "A", true).rcode,
        "NOERROR",
      );
      const failedRolloverApiStatus = await app.inject({
        method: "GET",
        url: `/api/v1/dns/zones/${importZoneId}/dnssec`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(
        failedRolloverApiStatus.json<{
          dnssec: { signatureStatus: string };
        }>().dnssec.signatureStatus,
        "SIGNING_RETRY",
      );

      await prisma.dnssecKey.update({
        where: { id: replacementZsk.id },
        data: { privateKeyEncrypted: replacementEncryptedKey },
      });
      await prisma.dnssecSigningJob.update({
        where: { zoneId: importZoneId },
        data: { availableAt: new Date(Date.now() - 1) },
      });
      const localWorkerOptions = {
        databaseUrl: config.databaseUrl,
        jwtSecret: config.jwtSecret,
        dnssecMasterKey: testDnssecMasterKey,
      } as const;
      const workerBeforeCrash = await startLocalSigningWorker(prisma, {
        ...localWorkerOptions,
        pauseAtFirstSign: true,
      });
      try {
        await waitForSigningToStart(workerBeforeCrash);
        const signingBeforeCrash =
          await prisma.dnssecSigningJob.findUniqueOrThrow({
            where: { zoneId: importZoneId },
          });
        assert.equal(signingBeforeCrash.status, "RUNNING");
        assert.equal(signingBeforeCrash.phase, "SIGN_CURRENT_KEYS");
        assert.equal(signingBeforeCrash.attempts, 2);
        assert.ok(signingBeforeCrash.leaseUntil!.getTime() > Date.now());
        await killLocalSigningWorkerAbruptly(workerBeforeCrash.child);
      } finally {
        try {
          if (
            workerBeforeCrash.child.exitCode === null &&
            workerBeforeCrash.child.signalCode === null
          ) {
            await killLocalSigningWorkerAbruptly(workerBeforeCrash.child);
          }
        } finally {
          await revokeQueueWorkerIdentity(prisma, workerBeforeCrash.workerId);
        }
      }
      let interruptedSigning = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.equal(interruptedSigning.status, "RUNNING");
      assert.equal(interruptedSigning.attempts, 2);
      assert.ok(interruptedSigning.leaseUntil!.getTime() > Date.now());
      assert.equal(interruptedSigning.lastError, null);
      const unmodifiedSnapshotRows = await prisma.dnssecSignature.findMany({
        where: {
          zoneId: importZoneId,
          sourceHash: (
            await prisma.dnssecState.findUniqueOrThrow({
              where: { zoneId: importZoneId },
            })
          ).signedSourceHash,
        },
      });
      assert.ok(unmodifiedSnapshotRows.length > 0);
      const beforeCrashValidation = await assertServedRolloverSnapshot({
        manager: app.authoritativeZoneManager,
        domain: "import.example.test",
        ksk: await prisma.dnssecKey.findFirstOrThrow({
          where: { zoneId: importZoneId, role: "KSK", status: "ACTIVE" },
        }),
        expectedDnskeyCount: 2,
        expectedASignatureCount: 1,
        expectedASignatureKeyTags: [oldRolloverZsk.keyTag],
      });
      assert.ok(beforeCrashValidation, "BIND delv is required for crash-state evidence");
      await prisma.dnssecSigningJob.update({
        where: { zoneId: importZoneId },
        data: { leaseUntil: new Date(Date.now() - 1) },
      });
      const recoveryWorkers = await Promise.all([
        startLocalSigningWorker(prisma, localWorkerOptions),
        startLocalSigningWorker(prisma, localWorkerOptions),
      ]);
      const recoveryWorker = {
        child: recoveryWorkers[0]!.child,
        output: () => recoveryWorkers.map((worker) => worker.output()).join("\n"),
      };
      try {
        await waitForSigningJobStatus(
          prisma,
          importZoneId,
          "WAITING_ROLLOVER",
          recoveryWorker,
        );
      } finally {
        try {
          await Promise.all(
            recoveryWorkers.map((worker) =>
              stopLocalSigningWorker(worker.child)
            ),
          );
        } finally {
          await Promise.all(
            recoveryWorkers.map((worker) =>
              revokeQueueWorkerIdentity(prisma, worker.workerId)
            ),
          );
        }
      }
      interruptedSigning = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.equal(interruptedSigning.status, "WAITING_ROLLOVER");
      assert.equal(interruptedSigning.attempts, 3);
      const dualSnapshotReload = await app.authoritativeZoneManager.reloadAll();
      assert.equal(dualSnapshotReload.failed, 0);
      rolloverJob = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.equal(rolloverJob.status, "WAITING_ROLLOVER");
      assert.equal(rolloverJob.phase, "RETIRE_ROLLOVER_KEYS");
      const rolloverDnskeyResponse = app.authoritativeZoneManager.query(
        "import.example.test",
        "DNSKEY",
        true,
      );
      assert.equal(
        rolloverDnskeyResponse.answers.filter((answer) => answer.type === "DNSKEY").length,
        3,
      );
      const rolloverAResponse = app.authoritativeZoneManager.query(
        "import.example.test",
        "A",
        true,
      );
      assert.equal(
        rolloverAResponse.answers.filter(
          (answer) => answer.type === "RRSIG" && answer.data.typeCovered === "A",
        ).length,
        2,
      );
      const rolloverState = await prisma.dnssecState.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.ok(rolloverState.kskId);
      const rolloverKsk = await prisma.dnssecKey.findUniqueOrThrow({
        where: { id: rolloverState.kskId },
      });
      const dualRolloverValidation = await assertServedRolloverSnapshot({
        manager: app.authoritativeZoneManager,
        domain: "import.example.test",
        ksk: rolloverKsk,
        expectedDnskeyCount: 3,
        expectedASignatureCount: 2,
        expectedASignatureKeyTags: [oldRolloverZsk.keyTag, replacementZsk.keyTag],
      });
      assert.ok(
        dualRolloverValidation,
        "BIND delv is required to validate the recovered dual snapshot",
      );
      if (dualRolloverValidation) {
        suite.diagnostic(
          `DB-worker dual rollover snapshot: ${dualRolloverValidation.trim().slice(-1_200)}`,
        );
      } else {
        suite.diagnostic("DB-worker dual rollover BIND validation NOT RUN: delv unavailable");
      }
      const dualRolloverApiStatus = await app.inject({
        method: "GET",
        url: `/api/v1/dns/zones/${importZoneId}/dnssec`,
        headers: { cookie: ownerCookie },
      });
      const dualRolloverStatus = dualRolloverApiStatus.json<{
        dnssec: {
          signatureStatus: string;
          signedSnapshotActive: boolean;
          signingJob: { status: string } | null;
          keys: Array<{ id: string; status: string }>;
        };
      }>().dnssec;
      assert.equal(dualRolloverStatus.signatureStatus, "ROLLOVER_WAIT");
      assert.equal(dualRolloverStatus.signedSnapshotActive, true);
      assert.equal(dualRolloverStatus.signingJob?.status, "WAITING_ROLLOVER");
      assert.equal(
        dualRolloverStatus.keys.find((key) => key.id === oldRolloverZsk.id)?.status,
        "ROLLOVER",
      );
      assert.equal(
        dualRolloverStatus.keys.find((key) => key.id === replacementZsk.id)?.status,
        "ACTIVE",
      );
      const reloadedDnssecZone =
        app.authoritativeZoneManager.getZone(
          (await prisma.dnsZone.findUniqueOrThrow({
            where: { id: importZoneId },
          })).domain,
        );
      assert.equal(reloadedDnssecZone?.dnssecEnabled, true);
      const importedARecord = await prisma.dnsRecord.findFirstOrThrow({
        where: { zoneId: importZoneId, type: "A" },
      });
      const signedSerialBeforeRace = (
        await prisma.dnssecState.findUniqueOrThrow({
          where: { zoneId: importZoneId },
        })
      ).signedSerial;
      const startSigningMutation = await app.inject({
        method: "PATCH",
        url: `/api/v1/dns/records/${importedARecord.id}`,
        headers: { origin, cookie: ownerCookie },
        payload: { content: "192.0.2.11" },
      });
      assert.equal(startSigningMutation.statusCode, 200);
      assert.equal(
        (await prisma.dnssecSigningJob.findUniqueOrThrow({
          where: { zoneId: importZoneId },
        })).status,
        "PENDING",
      );
      await prisma.dnssecSigningJob.update({
        where: { zoneId: importZoneId },
        data: {
          status: "RUNNING",
          leaseUntil: new Date(Date.now() - 1),
        },
      });
      const originalReloadAll =
        app.authoritativeZoneManager.reloadAll.bind(
          app.authoritativeZoneManager,
        );
      let signalActivationReady!: () => void;
      let releaseActivation!: () => void;
      const activationReady = new Promise<void>((resolve) => {
        signalActivationReady = resolve;
      });
      const activationGate = new Promise<void>((resolve) => {
        releaseActivation = resolve;
      });
      let pauseNextActivation = true;
      app.authoritativeZoneManager.reloadAll = async () => {
        if (pauseNextActivation) {
          pauseNextActivation = false;
          signalActivationReady();
          await activationGate;
        }
        return originalReloadAll();
      };
      const staleSigningWorker = runDnssecSigningJobs(app, 2, 4);
      const reachedActivation = await Promise.race([
        activationReady.then(() => true),
        staleSigningWorker.then(() => false),
      ]);
      assert.equal(
        reachedActivation,
        true,
        `Signing worker finished before activation: ${
          (await prisma.dnssecSigningJob.findUniqueOrThrow({
            where: { zoneId: importZoneId },
          })).status
        }`,
      );
      const claimedSigning = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.equal(claimedSigning.status, "RUNNING");
      assert.equal(claimedSigning.attempts, 1);
      const expiringLease = new Date(Date.now() + 100);
      await prisma.dnssecSigningJob.update({
        where: { zoneId: importZoneId },
        data: { leaseUntil: expiringLease },
      });
      const stopLeaseRenewal = startDnssecSigningLeaseRenewal(
        app,
        claimedSigning.id,
        claimedSigning.attempts,
        3_000,
      );
      await new Promise((resolve) => setTimeout(resolve, 1_100));
      stopLeaseRenewal();
      const renewedSigning = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.ok(renewedSigning.leaseUntil!.getTime() > expiringLease.getTime() + 1_000);
      const simultaneousMutations = await Promise.all([
        app.inject({
          method: "PATCH",
          url: `/api/v1/dns/records/${importedARecord.id}`,
          headers: { origin, cookie: ownerCookie },
          payload: { content: "192.0.2.12" },
        }),
        app.inject({
          method: "PATCH",
          url: `/api/v1/dns/records/${importedARecord.id}`,
          headers: { origin, cookie: ownerCookie },
          payload: { content: "192.0.2.13" },
        }),
      ]).finally(releaseActivation);
      assert.deepEqual(
        simultaneousMutations.map((response) => response.statusCode),
        [200, 200],
      );
      assert.equal(
        app.authoritativeZoneManager.query(
          "import.example.test",
          "A",
          true,
        ).rcode,
        "SERVFAIL",
      );
      await staleSigningWorker;
      app.authoritativeZoneManager.reloadAll = originalReloadAll;
      const supersededSigning = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.equal(supersededSigning.status, "PENDING");
      assert.equal(supersededSigning.attempts, 0);
      const queuedSigning = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.equal(queuedSigning.status, "PENDING");
      const latestRecord = await prisma.dnsRecord.findUniqueOrThrow({
        where: { id: importedARecord.id },
      });
      assert.ok(["192.0.2.12", "192.0.2.13"].includes(latestRecord.content));
      await Promise.all([
        runDnssecSigningJobs(app, 2, 4),
        runDnssecSigningJobs(app, 2, 4),
      ]);
      const completedSigning = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.equal(completedSigning.status, "WAITING_ROLLOVER");
      assert.equal(completedSigning.attempts, 1);
      assert.equal(completedSigning.phase, "RETIRE_ROLLOVER_KEYS");
      const renewalFailureJob = await prisma.dnssecSigningJob.update({
        where: { zoneId: importZoneId },
        data: {
          status: "RUNNING",
          leaseUntil: new Date(Date.now() + 30_000),
        },
      });
      const originalSigningJobUpdateMany =
        app.prisma.dnssecSigningJob.updateMany.bind(
          app.prisma.dnssecSigningJob,
        );
      let signalRenewalAttempt!: () => void;
      const renewalAttempted = new Promise<void>((resolve) => {
        signalRenewalAttempt = resolve;
      });
      let renewalFailureCalls = 0;
      let renewalTimeout: NodeJS.Timeout | undefined;
      Object.defineProperty(app.prisma.dnssecSigningJob, "updateMany", {
        configurable: true,
        value: async () => {
          renewalFailureCalls += 1;
          signalRenewalAttempt();
          throw new Error("Injected lease renewal database interruption");
        },
      });
      const stopFailedLeaseRenewal = startDnssecSigningLeaseRenewal(
        app,
        renewalFailureJob.id,
        renewalFailureJob.attempts,
        3_000,
      );
      try {
        const renewalFailureObserved = await Promise.race([
          renewalAttempted.then(() => true),
          new Promise<false>((resolve) => {
            renewalTimeout = setTimeout(() => resolve(false), 5_000);
          }),
        ]);
        if (renewalTimeout) clearTimeout(renewalTimeout);
        assert.equal(renewalFailureObserved, true);
        await new Promise((resolve) => setTimeout(resolve, 0));
      } finally {
        if (renewalTimeout) clearTimeout(renewalTimeout);
        stopFailedLeaseRenewal();
        Object.defineProperty(app.prisma.dnssecSigningJob, "updateMany", {
          configurable: true,
          value: originalSigningJobUpdateMany,
        });
      }
      const afterRenewalFailure = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.equal(renewalFailureCalls, 1);
      assert.equal(afterRenewalFailure.status, "RUNNING");
      assert.equal(
        afterRenewalFailure.leaseUntil?.getTime(),
        renewalFailureJob.leaseUntil?.getTime(),
      );
      await prisma.dnssecSigningJob.update({
        where: { zoneId: importZoneId },
        data: {
          status: "RUNNING",
          leaseUntil: new Date(Date.now() - 1),
        },
      });
      const originalKeyUpdateMany = app.prisma.dnssecKey.updateMany.bind(
        app.prisma.dnssecKey,
      );
      Object.defineProperty(app.prisma.dnssecKey, "updateMany", {
        configurable: true,
        value: async () => {
          throw new Error("Injected database interruption during ZSK retirement");
        },
      });
      try {
        await runDnssecSigningJobs(app, 2, 4);
      } finally {
        Object.defineProperty(app.prisma.dnssecKey, "updateMany", {
          configurable: true,
          value: originalKeyUpdateMany,
        });
      }
      let interruptedRollover = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.equal(interruptedRollover.status, "RETRY_SCHEDULED");
      assert.equal(interruptedRollover.phase, "RETIRE_ROLLOVER_KEYS");
      assert.match(interruptedRollover.lastError ?? "", /database interruption/i);
      assert.equal(
        await prisma.dnssecKey.count({
          where: { zoneId: importZoneId, role: "ZSK", status: "ROLLOVER" },
        }),
        1,
      );
      assert.equal(
        app.authoritativeZoneManager.query("import.example.test", "A", true).rcode,
        "NOERROR",
      );
      const recoveredLeaseValidation = await assertServedRolloverSnapshot({
        manager: app.authoritativeZoneManager,
        domain: "import.example.test",
        ksk: rolloverKsk,
        expectedDnskeyCount: 3,
        expectedASignatureCount: 2,
        expectedASignatureKeyTags: [oldRolloverZsk.keyTag, replacementZsk.keyTag],
      });
      if (recoveredLeaseValidation) {
        suite.diagnostic(
          `Expired-lease rollover recovery snapshot: ${recoveredLeaseValidation.trim().slice(-1_200)}`,
        );
      }
      const interruptedApiStatus = await app.inject({
        method: "GET",
        url: `/api/v1/dns/zones/${importZoneId}/dnssec`,
        headers: { cookie: ownerCookie },
      });
      const interruptedStatus = interruptedApiStatus.json<{
        dnssec: { signatureStatus: string; signedSnapshotActive: boolean };
      }>().dnssec;
      assert.equal(interruptedStatus.signatureStatus, "SIGNING_RETRY");
      assert.equal(interruptedStatus.signedSnapshotActive, true);

      await prisma.dnssecSigningJob.update({
        where: { zoneId: importZoneId },
        data: { availableAt: new Date(Date.now() - 1) },
      });
      app.authoritativeZoneManager.reloadAll = async () => ({
        loaded: 0,
        failed: 1,
        failedZones: [{
          domain: "import.example.test",
          reason: "Injected rollover snapshot activation failure",
        }],
      });
      await runDnssecSigningJobs(app, 2, 4);
      app.authoritativeZoneManager.reloadAll = originalReloadAll;
      interruptedRollover = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.equal(interruptedRollover.status, "RETRY_SCHEDULED");
      assert.equal(interruptedRollover.phase, "RETIRE_ROLLOVER_KEYS");
      assert.match(interruptedRollover.lastError ?? "", /activation/i);
      assert.equal(
        await prisma.dnssecKey.count({
          where: { zoneId: importZoneId, role: "ZSK", status: "RETIRED" },
        }),
        1,
      );
      const failedActivationApiStatus = await app.inject({
        method: "GET",
        url: `/api/v1/dns/zones/${importZoneId}/dnssec`,
        headers: { cookie: ownerCookie },
      });
      const failedActivationStatus = failedActivationApiStatus.json<{
        dnssec: { signatureStatus: string; signedSnapshotActive: boolean };
      }>().dnssec;
      assert.equal(failedActivationStatus.signatureStatus, "SIGNING_RETRY");
      assert.equal(failedActivationStatus.signedSnapshotActive, false);
      assert.equal(
        app.authoritativeZoneManager.query("import.example.test", "A", true).rcode,
        "NOERROR",
      );
      const activationRecoveryValidation = await assertServedRolloverSnapshot({
        manager: app.authoritativeZoneManager,
        domain: "import.example.test",
        ksk: rolloverKsk,
        expectedDnskeyCount: 3,
        expectedASignatureCount: 2,
        expectedASignatureKeyTags: [oldRolloverZsk.keyTag, replacementZsk.keyTag],
      });
      if (activationRecoveryValidation) {
        suite.diagnostic(
          `Activation-failure prior snapshot: ${activationRecoveryValidation.trim().slice(-1_200)}`,
        );
      }

      const retriesBeforePersistenceOutage = interruptedRollover.attempts;
      await prisma.dnssecSigningJob.update({
        where: { zoneId: importZoneId },
        data: { availableAt: new Date(Date.now() - 1) },
      });
      const originalJobUpdateMany =
        app.prisma.dnssecSigningJob.updateMany.bind(
          app.prisma.dnssecSigningJob,
        );
      const originalRetirementUpdateMany =
        app.prisma.dnssecKey.updateMany.bind(app.prisma.dnssecKey);
      let jobUpdateManyCalls = 0;
      Object.defineProperty(app.prisma.dnssecSigningJob, "updateMany", {
        configurable: true,
        value: async (
          args: Parameters<typeof app.prisma.dnssecSigningJob.updateMany>[0],
        ) => {
          jobUpdateManyCalls += 1;
          if (jobUpdateManyCalls === 2) {
            throw new Error("Injected retry scheduling database outage");
          }
          return await originalJobUpdateMany(args);
        },
      });
      Object.defineProperty(app.prisma.dnssecKey, "updateMany", {
        configurable: true,
        value: async () => {
          throw new Error("Injected rollover operation failure before retry persistence");
        },
      });
      try {
        await assert.rejects(
          runDnssecSigningJobs(app, 1, 6),
          /retry scheduling database outage/i,
        );
      } finally {
        Object.defineProperty(app.prisma.dnssecSigningJob, "updateMany", {
          configurable: true,
          value: originalJobUpdateMany,
        });
        Object.defineProperty(app.prisma.dnssecKey, "updateMany", {
          configurable: true,
          value: originalRetirementUpdateMany,
        });
      }
      assert.equal(jobUpdateManyCalls, 2);
      let persistenceOutageJob = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.equal(persistenceOutageJob.status, "RUNNING");
      assert.equal(
        persistenceOutageJob.attempts,
        retriesBeforePersistenceOutage + 1,
      );
      assert.equal(persistenceOutageJob.lastError, null);
      assert.ok(persistenceOutageJob.leaseUntil!.getTime() > Date.now());
      assert.equal(
        app.authoritativeZoneManager.query(
          "import.example.test",
          "A",
          true,
        ).rcode,
        "NOERROR",
      );
      const persistedFailureSnapshotValidation =
        await assertServedRolloverSnapshot({
          manager: app.authoritativeZoneManager,
          domain: "import.example.test",
          ksk: rolloverKsk,
          expectedDnskeyCount: 3,
          expectedASignatureCount: 2,
          expectedASignatureKeyTags: [oldRolloverZsk.keyTag, replacementZsk.keyTag],
        });
      assert.ok(
        persistedFailureSnapshotValidation,
        "BIND delv is required to verify the retained snapshot during retry persistence failure",
      );
      await runDnssecSigningJobs(app, 1, 6);
      persistenceOutageJob = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.equal(persistenceOutageJob.status, "RUNNING");
      assert.equal(
        persistenceOutageJob.attempts,
        retriesBeforePersistenceOutage + 1,
      );
      await prisma.dnssecSigningJob.update({
        where: { zoneId: importZoneId },
        data: { leaseUntil: new Date(Date.now() - 1) },
      });
      await runLocalSigningWorkerUntil(prisma, importZoneId, "SUCCEEDED", {
        databaseUrl: config.databaseUrl,
        jwtSecret: config.jwtSecret,
        dnssecMasterKey: testDnssecMasterKey,
        maxRetries: 6,
      });
      const finalSnapshotReload = await app.authoritativeZoneManager.reloadAll();
      assert.equal(finalSnapshotReload.failed, 0);
      const retiredSigning = await prisma.dnssecSigningJob.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.equal(retiredSigning.status, "SUCCEEDED");
      assert.equal(
        retiredSigning.attempts,
        retriesBeforePersistenceOutage + 2,
      );
      assert.ok(retiredSigning.attempts <= 6);
      assert.equal(retiredSigning.phase, "SIGN_CURRENT_KEYS");
      const signedStateAfterRace = await prisma.dnssecState.findUniqueOrThrow({
        where: { zoneId: importZoneId },
      });
      assert.ok(signedStateAfterRace.signedSerial > signedSerialBeforeRace);
      assert.equal(
        await prisma.dnssecKey.count({
          where: { zoneId: importZoneId, role: "ZSK", status: "ROLLOVER" },
        }),
        0,
      );
      assert.equal(
        await prisma.dnssecKey.count({
          where: { zoneId: importZoneId, role: "ZSK", status: "ACTIVE" },
        }),
        1,
      );
      const finalRolloverValidation = await assertServedRolloverSnapshot({
        manager: app.authoritativeZoneManager,
        domain: "import.example.test",
        ksk: rolloverKsk,
        expectedDnskeyCount: 2,
        expectedASignatureCount: 1,
        expectedASignatureKeyTags: [replacementZsk.keyTag],
        forbiddenPublishedDnskeys: [oldRolloverZsk.publicKey],
      });
      assert.ok(
        finalRolloverValidation,
        "BIND delv is required to validate the recovered final snapshot",
      );
      if (finalRolloverValidation) {
        suite.diagnostic(
          `DB-worker final rollover snapshot: ${finalRolloverValidation.trim().slice(-1_200)}`,
        );
      }
      const finalRolloverApiStatus = await app.inject({
        method: "GET",
        url: `/api/v1/dns/zones/${importZoneId}/dnssec`,
        headers: { cookie: ownerCookie },
      });
      const finalRolloverStatus = finalRolloverApiStatus.json<{
        dnssec: {
          signatureStatus: string;
          signedSnapshotActive: boolean;
          signingJob: { status: string } | null;
          keys: Array<{ id: string; status: string }>;
        };
      }>().dnssec;
      assert.equal(finalRolloverStatus.signatureStatus, "LOCAL_VALIDATED");
      assert.equal(finalRolloverStatus.signedSnapshotActive, true);
      assert.equal(finalRolloverStatus.signingJob?.status, "SUCCEEDED");
      assert.equal(
        finalRolloverStatus.keys.find((key) => key.id === oldRolloverZsk.id)?.status,
        "RETIRED",
      );
      assert.equal(
        finalRolloverStatus.keys.find((key) => key.id === replacementZsk.id)?.status,
        "ACTIVE",
      );
      const reloadedUpdatedZone = app.authoritativeZoneManager.getZone(
        "import.example.test",
      );
      assert.equal(reloadedUpdatedZone?.records.some(
        (record) => record.type === "A" && record.content === latestRecord.content,
      ), true);
    });

    await organizationSuite.test("M4 domain lifecycle, verification and tenant isolation", async () => {
      const domainProjectResponse = await app.inject({
        method: "POST",
        url: `/api/v1/organizations/${organizationId}/projects`,
        headers: { origin, cookie: ownerCookie },
        payload: { name: "Domain project", slug: "domain-project" },
      });
      assert.equal(domainProjectResponse.statusCode, 201);
      const domainProjectId = domainProjectResponse.json<{
        project: { id: string };
      }>().project.id;

      const createdDomainResponse = await app.inject({
        method: "POST",
        url: "/api/v1/domains",
        headers: { origin, cookie: ownerCookie },
        payload: {
          organizationId,
          projectId: domainProjectId,
          domain: " API.Example.Test. ",
        },
      });
      assert.equal(createdDomainResponse.statusCode, 201, createdDomainResponse.body);
      const domain = createdDomainResponse.json<{
        domain: { id: string; domain: string; status: string };
        registrationStatus: string;
      }>();
      assert.equal(domain.domain.domain, "api.example.test");
      assert.equal(domain.domain.status, "PENDING_VERIFICATION");
      assert.equal(domain.registrationStatus, "NOT_REGISTERED_BY_NOVAEDGE");

      const duplicateDomain = await app.inject({
        method: "POST",
        url: "/api/v1/domains",
        headers: { origin, cookie: ownerCookie },
        payload: { organizationId, domain: "api.example.test" },
      });
      assert.equal(duplicateDomain.statusCode, 409);

      const invalidDomain = await app.inject({
        method: "POST",
        url: "/api/v1/domains",
        headers: { origin, cookie: ownerCookie },
        payload: { organizationId, domain: "localhost" },
      });
      assert.equal(invalidDomain.statusCode, 400);

      const idnDomain = await app.inject({
        method: "POST",
        url: "/api/v1/domains",
        headers: { origin, cookie: ownerCookie },
        payload: { organizationId, domain: "BÜCHER.example" },
      });
      assert.equal(idnDomain.statusCode, 201, idnDomain.body);
      assert.equal(
        idnDomain.json<{ domain: { domain: string } }>().domain.domain,
        "xn--bcher-kva.example",
      );

      const viewerCreate = await app.inject({
        method: "POST",
        url: "/api/v1/domains",
        headers: { origin, cookie: viewerCookie },
        payload: { organizationId, domain: "viewer.example.test" },
      });
      assert.equal(viewerCreate.statusCode, 403);

      const list = await app.inject({
        method: "GET",
        url: `/api/v1/domains?organizationId=${organizationId}`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(list.statusCode, 200);
      assert.ok(list.json<{ domains: unknown[] }>().domains.length >= 2);

      const updatedSettings = await app.inject({
        method: "PATCH",
        url: `/api/v1/domains/${domain.domain.id}`,
        headers: { origin, cookie: ownerCookie },
        payload: {
          label: "Production web",
          notes: "Managed domain test",
          expectedNameservers: ["NS1.Example.NET.", "ns2.example.net"],
        },
      });
      assert.equal(updatedSettings.statusCode, 200, updatedSettings.body);
      assert.deepEqual(
        updatedSettings.json<{
          domain: { nameservers: Array<{ hostname: string; kind: string }> };
        }>().domain.nameservers,
        [
          { hostname: "ns1.example.net", kind: "EXPECTED", lastCheckedAt: null },
          { hostname: "ns2.example.net", kind: "EXPECTED", lastCheckedAt: null },
        ],
      );
      const invalidNameserver = await app.inject({
        method: "PATCH",
        url: `/api/v1/domains/${domain.domain.id}`,
        headers: { origin, cookie: ownerCookie },
        payload: { expectedNameservers: ["127.0.0.1"] },
      });
      assert.equal(invalidNameserver.statusCode, 400);

      const started = await app.inject({
        method: "POST",
        url: `/api/v1/domains/${domain.domain.id}/verify`,
        headers: { origin, cookie: ownerCookie },
        payload: { method: "TXT" },
      });
      assert.equal(started.statusCode, 202, started.body);
      const challenge = started.json<{
        verification: { id: string; status: string };
        instructions: { recordValue: string };
      }>();
      assert.equal(challenge.verification.status, "PENDING");
      assert.match(challenge.instructions.recordValue, /^[a-f0-9]{64}$/);
      const storedVerification = await prisma.domainVerification.findUniqueOrThrow({
        where: { id: challenge.verification.id },
      });
      assert.notEqual(storedVerification.tokenHash, challenge.instructions.recordValue);
      assert.equal(JSON.stringify(started.json()).includes("tokenHash"), false);

      await prisma.domainVerification.update({
        where: { id: challenge.verification.id },
        data: { expiresAt: new Date(Date.now() - 1_000) },
      });
      const expiredStatus = await app.inject({
        method: "GET",
        url: `/api/v1/domains/${domain.domain.id}/verification`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(
        expiredStatus.json<{ verification: { status: string } }>().verification.status,
        "EXPIRED",
      );
      const renewedChallenge = await app.inject({
        method: "POST",
        url: `/api/v1/domains/${domain.domain.id}/verify`,
        headers: { origin, cookie: ownerCookie },
        payload: { method: "TXT" },
      });
      assert.equal(renewedChallenge.statusCode, 202);
      const activeVerificationId = renewedChallenge.json<{
        verification: { id: string };
      }>().verification.id;
      assert.equal(
        (
          await prisma.domainVerification.findUniqueOrThrow({
            where: { id: challenge.verification.id },
          })
        ).status,
        "EXPIRED",
      );

      const zoneResponse = await app.inject({
        method: "POST",
        url: "/api/v1/dns/zones",
        headers: { origin, cookie: ownerCookie },
        payload: { organizationId, domain: "example.test" },
      });
      assert.equal(zoneResponse.statusCode, 201, zoneResponse.body);
      const zoneId = zoneResponse.json<{ zone: { id: string } }>().zone.id;

      const unverifiedAssociation = await app.inject({
        method: "POST",
        url: `/api/v1/domains/${domain.domain.id}/dns/associate`,
        headers: { origin, cookie: ownerCookie },
        payload: { zoneId },
      });
      assert.equal(unverifiedAssociation.statusCode, 409);

      await prisma.domainVerification.update({
        where: { id: activeVerificationId },
        data: { status: "VERIFIED", verifiedAt: new Date() },
      });
      const associated = await app.inject({
        method: "POST",
        url: `/api/v1/domains/${domain.domain.id}/dns/associate`,
        headers: { origin, cookie: ownerCookie },
        payload: { zoneId },
      });
      assert.equal(associated.statusCode, 200, associated.body);
      const dnsIntegration = await app.inject({
        method: "GET",
        url: `/api/v1/domains/${domain.domain.id}/dns`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(
        dnsIntegration.json<{ dns: { status: string; activationAvailable: boolean } }>().dns.status,
        "PENDING",
      );
      assert.equal(
        dnsIntegration.json<{ dns: { activationAvailable: boolean } }>().dns.activationAvailable,
        false,
      );
      const derivedStatus = await app.inject({
        method: "GET",
        url: `/api/v1/domains/${domain.domain.id}/status`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(
        derivedStatus.json<{ status: { status: string; dnsStatus: string } }>().status.status,
        "DNS_PENDING_ACTIVATION",
      );
      assert.equal(
        derivedStatus.json<{ status: { dnsStatus: string } }>().status.dnsStatus,
        "PENDING",
      );

      const nameserverCheck = await app.inject({
        method: "POST",
        url: `/api/v1/domains/${domain.domain.id}/nameservers/check`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(nameserverCheck.statusCode, 200, nameserverCheck.body);
      assert.ok(
        ["MATCH", "MISMATCH", "NOT_FOUND", "UNAVAILABLE"].includes(
          nameserverCheck.json<{
            check: { delegationStatus: string };
          }>().check.delegationStatus,
        ),
      );

      const otherOrganizationResponse = await app.inject({
        method: "POST",
        url: "/api/v1/organizations",
        headers: { origin, cookie: ownerCookie },
        payload: { name: "Domain isolation", slug: "domain-isolation" },
      });
      assert.equal(otherOrganizationResponse.statusCode, 201);
      const otherOrganizationId = otherOrganizationResponse.json<{
        organization: { id: string };
      }>().organization.id;
      const otherDomainResponse = await app.inject({
        method: "POST",
        url: "/api/v1/domains",
        headers: { origin, cookie: ownerCookie },
        payload: { organizationId: otherOrganizationId, domain: "private.example.net" },
      });
      assert.equal(otherDomainResponse.statusCode, 201);
      const otherDomainId = otherDomainResponse.json<{
        domain: { id: string };
      }>().domain.id;
      const crossOrganizationRead = await app.inject({
        method: "GET",
        url: `/api/v1/domains/${otherDomainId}`,
        headers: { cookie: viewerCookie },
      });
      assert.equal(crossOrganizationRead.statusCode, 404);
      const crossOrganizationList = await app.inject({
        method: "GET",
        url: `/api/v1/domains?organizationId=${otherOrganizationId}`,
        headers: { cookie: viewerCookie },
      });
      assert.equal(crossOrganizationList.statusCode, 404);

      const beforeRemovalHistory = await app.inject({
        method: "GET",
        url: `/api/v1/domains/${domain.domain.id}/history`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(beforeRemovalHistory.statusCode, 200);
      assert.ok(
        beforeRemovalHistory.json<{ history: unknown[] }>().history.length >= 4,
      );
      const removed = await app.inject({
        method: "DELETE",
        url: `/api/v1/domains/${domain.domain.id}`,
        headers: { origin, cookie: ownerCookie },
      });
      assert.equal(removed.statusCode, 204);
      const retainedDomainHistory = await app.inject({
        method: "GET",
        url: `/api/v1/domains/${domain.domain.id}/history`,
        headers: { cookie: ownerCookie },
      });
      assert.equal(retainedDomainHistory.statusCode, 200);
      const viewerDelete = await app.inject({
        method: "DELETE",
        url: `/api/v1/domains/${otherDomainId}`,
        headers: { origin, cookie: viewerCookie },
      });
      assert.equal(viewerDelete.statusCode, 404);
    });
  });

  await suite.test("M8.2.1 proxy application database foundation", async () => {
    const foundationOrganization = await prisma.organization.create({
      data: {
        name: "Proxy Foundation Organization",
        slug: "proxy-foundation-organization",
      },
    });
    const foundationProject = await prisma.project.create({
      data: {
        organizationId: foundationOrganization.id,
        name: "Proxy Foundation Project",
        slug: "proxy-foundation-project",
      },
    });
    const otherOrganization = await prisma.organization.create({
      data: {
        name: "Other Proxy Organization",
        slug: "other-proxy-organization",
      },
    });
    const otherProject = await prisma.project.create({
      data: {
        organizationId: otherOrganization.id,
        name: "Other Proxy Project",
        slug: "other-proxy-project",
      },
    });

    const application = await prisma.proxyApplication.create({
      data: {
        organizationId: foundationOrganization.id,
        projectId: foundationProject.id,
        name: "Foundation Application",
        slug: "foundation-app",
        status: "DRAFT",
      },
    });
    assert.equal(application.status, "DRAFT");
    assert.equal(application.archivedAt, null);

    await assert.rejects(
      prisma.proxyApplication.create({
        data: {
          organizationId: foundationOrganization.id,
          projectId: otherProject.id,
          name: "Cross Tenant Application",
          slug: "cross-tenant-app",
        },
      }),
      /Foreign key constraint|violates foreign key constraint/,
    );

    await assert.rejects(
      prisma.proxyApplication.create({
        data: {
          organizationId: foundationOrganization.id,
          projectId: foundationProject.id,
          name: "Duplicate Application",
          slug: "foundation-app",
        },
      }),
      /Unique constraint|unique constraint/,
    );

    const hostname = await prisma.proxyHostname.create({
      data: {
        organizationId: foundationOrganization.id,
        proxyApplicationId: application.id,
        hostname: "proxy-foundation.example.test",
        status: "PENDING",
        verificationStatus: "PENDING",
      },
    });
    assert.equal(hostname.enabled, false);
    assert.equal(hostname.removedAt, null);

    await assert.rejects(
      prisma.proxyHostname.create({
        data: {
          organizationId: foundationOrganization.id,
          proxyApplicationId: application.id,
          hostname: "proxy-foundation.example.test",
        },
      }),
      /Unique constraint|unique constraint/,
    );
    await assert.rejects(
      prisma.proxyHostname.create({
        data: {
          organizationId: foundationOrganization.id,
          proxyApplicationId: application.id,
          hostname: "Proxy-Foundation.example.test",
        },
      }),
      /check constraint|violates check constraint/,
    );
    await assert.rejects(
      prisma.proxyHostname.create({
        data: {
          organizationId: foundationOrganization.id,
          proxyApplicationId: application.id,
          hostname: "different.example.test",
          status: "ENABLED",
          enabled: false,
        },
      }),
      /check constraint|violates check constraint/,
    );

    const origin = await prisma.proxyOrigin.create({
      data: {
        organizationId: foundationOrganization.id,
        proxyApplicationId: application.id,
        originHostname: "origin.example.test",
        originPort: 443,
        protocol: "HTTPS",
      },
    });
    assert.equal(origin.tlsVerification, true);
    assert.equal(origin.enabled, true);
    assert.equal(origin.connectTimeoutMs, 5000);
    assert.equal(origin.responseTimeoutMs, 30000);
    assert.equal(origin.requestTimeoutMs, 60000);
    assert.equal(origin.originBasePath, "");
    assert.equal(origin.secretReference, null);

    await assert.rejects(
      prisma.proxyOrigin.create({
        data: {
          organizationId: foundationOrganization.id,
          proxyApplicationId: application.id,
          originHostname: "bad-port.example.test",
          originPort: 70000,
        },
      }),
      /check constraint|violates check constraint/,
    );
    await assert.rejects(
      prisma.proxyOrigin.create({
        data: {
          organizationId: foundationOrganization.id,
          proxyApplicationId: application.id,
          originHostname: "bad-tls.example.test",
          originPort: 80,
          protocol: "HTTPS",
          tlsVerification: false,
        },
      }),
      /check constraint|violates check constraint/,
    );
    await assert.rejects(
      prisma.proxyOrigin.create({
        data: {
          organizationId: foundationOrganization.id,
          proxyApplicationId: application.id,
          originHostname: "secret.example.test",
          originPort: 443,
          secretReference: "plaintext-password",
        },
      }),
      /check constraint|violates check constraint/,
    );

    const removedHostname = await prisma.proxyHostname.update({
      where: { id: hostname.id },
      data: { status: "REMOVED", enabled: false, removedAt: new Date() },
    });
    assert.equal(removedHostname.status, "REMOVED");

    await prisma.proxyApplication.delete({
      where: { id: application.id },
    });
    assert.equal(
      await prisma.proxyHostname.count({
        where: { proxyApplicationId: application.id },
      }),
      0,
    );
    assert.equal(
      await prisma.proxyOrigin.count({
        where: { proxyApplicationId: application.id },
      }),
      0,
    );
  });

  await suite.test("M8.2.3 activation queues and reports runtime synchronization", async () => {
    const actor = await prisma.user.create({
      data: {
        email: "m822-actor@example.test",
        passwordHash: "test-only-password-hash",
      },
    });
    const organization = await prisma.organization.create({
      data: {
        name: "Proxy Version Organization",
        slug: "proxy-version-organization",
      },
    });
    const authenticatedOwner = await prisma.user.findUniqueOrThrow({
      where: { email: "owner@example.test" },
      select: { id: true },
    });
    await prisma.organizationMember.create({
      data: {
        organizationId: organization.id,
        userId: authenticatedOwner.id,
        role: "OWNER",
      },
    });
    const project = await prisma.project.create({
      data: {
        organizationId: organization.id,
        name: "Proxy Version Project",
        slug: "proxy-version-project",
      },
    });
    const application = await prisma.proxyApplication.create({
      data: {
        organizationId: organization.id,
        projectId: project.id,
        name: "Versioned Proxy",
        slug: "versioned-proxy",
        status: "DRAFT",
      },
    });
    await prisma.proxyHostname.create({
      data: {
        organizationId: organization.id,
        proxyApplicationId: application.id,
        hostname: "versioned.example.test",
        status: "ENABLED",
        verificationStatus: "VERIFIED",
        enabled: true,
      },
    });
    const ddosPolicy = await prisma.ddosProtectionPolicy.create({
      data: {
        organizationId: organization.id,
        proxyApplicationId: application.id,
        hostname: "versioned.example.test",
        enabled: true,
        status: "PENDING",
      },
    });
    const botPolicy = await prisma.botManagementPolicy.create({
      data: {
        organizationId: organization.id,
        proxyApplicationId: application.id,
        hostname: "versioned.example.test",
        enabled: true,
        defaultAction: "LOG",
        rules: [{
          id: "verified-crawler",
          priority: 10,
          classification: "VERIFIED_BOT",
          action: "ALLOW",
        }],
        status: "PENDING",
      },
    });
    const apiSpecificationSource = JSON.stringify({
      openapi: "3.0.3",
      info: { title: "Runtime acknowledgement API", version: "1.0.0" },
      paths: {
        "/v1/items/{itemId}": {
          get: {
            parameters: [{
              name: "itemId",
              in: "path",
              required: true,
              schema: { type: "integer", minimum: 1 },
            }],
            responses: { "200": { description: "OK" } },
          },
        },
      },
    });
    const parsedApiSpecification = parseOpenApiSpec(apiSpecificationSource, "JSON");
    const apiSchema = await prisma.apiSchema.create({
      data: {
        organizationId: organization.id,
        proxyApplicationId: application.id,
        hostname: "versioned.example.test",
        name: "Runtime acknowledgement API",
        sourceFormat: "JSON",
        specification: parsedApiSpecification.document as Prisma.InputJsonObject,
        specificationHash: parsedApiSpecification.hash,
        status: "PENDING",
        mode: "ENFORCE",
        enabled: true,
      },
    });
    const apiSecurityPolicy = await prisma.apiSecurityPolicy.create({
      data: {
        organizationId: organization.id,
        proxyApplicationId: application.id,
        hostname: "versioned.example.test",
        enabled: true,
        mode: "ENFORCE",
        status: "PENDING",
      },
    });
    const cacheSettingsUpdate = await app.inject({
      method: "PATCH",
      url: `/api/v1/proxy-applications/${application.id}`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: {
        cacheEnabled: true,
        cacheDefaultTtlSeconds: 30,
        cacheMaxTtlSeconds: 300,
        cacheBypassPathPrefixes: ["/private"],
        cacheBypassQueryKeys: ["preview"],
      },
    });
    assert.equal(cacheSettingsUpdate.statusCode, 200, cacheSettingsUpdate.body);
    const persistedCacheSettings = await prisma.proxyApplication.findUniqueOrThrow({
      where: { id: application.id },
      select: {
        cacheEnabled: true,
        cacheDefaultTtlSeconds: true,
        cacheMaxTtlSeconds: true,
        cacheBypassPathPrefixes: true,
        cacheBypassQueryKeys: true,
      },
    });
    assert.deepEqual(persistedCacheSettings, {
      cacheEnabled: true,
      cacheDefaultTtlSeconds: 30,
      cacheMaxTtlSeconds: 300,
      cacheBypassPathPrefixes: ["/private"],
      cacheBypassQueryKeys: ["preview"],
    });
    const versionOrigin = await prisma.proxyOrigin.create({
      data: {
        organizationId: organization.id,
        proxyApplicationId: application.id,
        originHostname: "8.8.8.8",
        originPort: 443,
        protocol: "HTTPS",
        tlsVerification: true,
        requestTimeoutMs: 60000,
      },
    });

    const created = await Promise.all(
      [1, 2, 3].map(() =>
        prisma.$transaction((transaction) =>
          createProxyConfigurationVersion(
            transaction,
            organization.id,
            application.id,
            actor.id,
          ),
        ),
      ),
    );
    const versions = [...created].sort((left, right) => left.version - right.version);
    assert.deepEqual(versions.map((entry) => entry.version), [1, 2, 3]);
    const firstVersion = versions[0];
    const thirdVersion = versions[2];
    assert.ok(firstVersion);
    assert.ok(thirdVersion);
    assert.equal(new Set(versions.map((entry) => entry.snapshotHash)).size, 1);
    assert.equal(
      await prisma.proxyConfigurationVersion.count({
        where: { organizationId: organization.id, proxyApplicationId: application.id },
      }),
      3,
    );

    await assert.rejects(
      prisma.proxyConfigurationVersion.update({
        where: { id: firstVersion.id },
        data: { snapshotHash: "0".repeat(64) },
      }),
      /immutable/,
    );
    await assert.rejects(
      prisma.proxyConfigurationVersion.delete({
        where: { id: firstVersion.id },
      }),
      /immutable/,
    );

    const firstActivated = await prisma.$transaction((transaction) =>
      activateProxyConfigurationVersion(
        transaction,
        organization.id,
        application.id,
        firstVersion.id,
        actor.id,
        "m822-activation-test",
      ),
    );
    assert.equal(firstActivated.status, "SUCCEEDED");
    const queuedSync = await prisma.proxySynchronization.findUniqueOrThrow({
      where: { proxyApplicationId: application.id },
    });
    assert.equal(queuedSync.desiredVersionId, firstVersion.id);
    assert.equal(queuedSync.desiredVersion, firstVersion.version);
    assert.equal(queuedSync.desiredHash, firstVersion.snapshotHash);
    assert.equal(queuedSync.status, "PENDING");

    const activeApplication = await prisma.proxyApplication.findUniqueOrThrow({
      where: { id: application.id },
    });
    assert.equal(activeApplication.status, "ACTIVE");
    assert.equal(activeApplication.activeConfigurationVersionId, firstVersion.id);
    const synchronizationResponse = await app.inject({
      method: "GET",
      url: `/api/v1/proxy-applications/${application.id}/config/synchronization`,
      headers: { cookie: ownerCookieForCsrf },
    });
    assert.equal(synchronizationResponse.statusCode, 200);
    assert.equal(
      synchronizationResponse.json<{
        synchronization: { desired: { version: number }; status: string };
      }>().synchronization.desired.version,
      firstVersion.version,
    );
    assert.equal(
      synchronizationResponse.json<{ synchronization: { status: string } }>()
        .synchronization.status,
      "PENDING",
    );
    const applicationDetail = await app.inject({
      method: "GET",
      url: `/api/v1/proxy-applications/${application.id}`,
      headers: { cookie: ownerCookieForCsrf },
    });
    assert.equal(applicationDetail.statusCode, 200, applicationDetail.body);
    const detail = applicationDetail.json<{
      application: {
        activeConfigurationVersion: {
          version: number;
          snapshotHash: string;
        };
        activeRoutingSettings?: unknown;
      };
      activeRoutingSettings: {
        loadBalancingPolicy: string;
        healthAwareRouting: boolean;
        failoverEnabled: boolean;
        originIds: string[];
        hostnames: string[];
      } | null;
    }>();
    assert.equal(detail.application.activeConfigurationVersion.version, firstVersion.version);
    assert.equal(detail.application.activeConfigurationVersion.snapshotHash, firstVersion.snapshotHash);
    assert.equal("snapshotJson" in detail.application.activeConfigurationVersion, false);
    assert.equal(detail.activeRoutingSettings?.loadBalancingPolicy, "ROUND_ROBIN");
    assert.equal(detail.activeRoutingSettings?.healthAwareRouting, true);
    assert.equal(detail.activeRoutingSettings?.failoverEnabled, true);
    assert.deepEqual(detail.activeRoutingSettings?.originIds, [versionOrigin.id]);
    assert.deepEqual(detail.activeRoutingSettings?.hostnames, ["versioned.example.test"]);
    const retryResponse = await app.inject({
      method: "POST",
      url: `/api/v1/proxy-applications/${application.id}/config/synchronization/retry`,
      headers: { origin, cookie: ownerCookieForCsrf },
    });
    assert.equal(retryResponse.statusCode, 202);
    assert.equal(
      retryResponse.json<{ synchronization: { status: string } }>()
        .synchronization.status,
      "PENDING",
    );
    assert.ok(
      await prisma.auditLog.findFirst({
        where: {
          action: "proxy_configuration.synchronization_retried",
          resourceId: application.id,
        },
      }),
    );

    const syncDirectory = await mkdtemp(join(tmpdir(), "novaedge-proxy-worker-test-"));
    let latestManifestGeneration = 1;
    const worker = startProxySynchronizationWorker(app, syncDirectory, 50, 3);
    const duplicateWorker = startProxySynchronizationWorker(app, syncDirectory, 50, 3);
    try {
      const firstManifest = await waitForProxyManifestHash(
        syncDirectory,
        firstVersion.snapshotHash,
        firstVersion.id,
      );
      assert.equal(firstManifest.applications.length, 1);
      assert.equal(firstManifest.applications[0]?.versionId, firstVersion.id);
      assert.equal(firstManifest.applications[0]?.configuration.routes[0]?.cache?.enabled, true);
      assert.equal(firstManifest.applications[0]?.configuration.routes[0]?.apiSecurity?.enabled, true);
      assert.equal(firstManifest.applications[0]?.configuration.routes[0]?.apiSecurity?.mode, "ENFORCE");
      assert.deepEqual(
        firstManifest.applications[0]?.configuration.routes[0]?.apiSchemaOperations?.map(({ path }) => path),
        ["/v1/items/{itemId}"],
      );
      await waitForProxySyncStatus(prisma, application.id, "RUNTIME_UNAVAILABLE");

      const unauthorizedCachePurge = await app.inject({
        method: "POST",
        url: `/api/v1/proxy-applications/${application.id}/cache/purges`,
        payload: { scope: "APPLICATION" },
      });
      assert.equal(unauthorizedCachePurge.statusCode, 401);
      const cachePurgeResponse = await app.inject({
        method: "POST",
        url: `/api/v1/proxy-applications/${application.id}/cache/purges`,
        headers: { origin, cookie: ownerCookieForCsrf },
        payload: {
          scope: "URL",
          url: "https://versioned.example.test/assets/app.js?lang=en",
        },
      });
      assert.equal(cachePurgeResponse.statusCode, 202, cachePurgeResponse.body);
      const requestedPurge = cachePurgeResponse.json<{
        purge: { id: string; status: string };
      }>().purge;
      assert.equal(requestedPurge.status, "PENDING");
      await waitForCondition(async () => {
        const raw = await readProxySyncFile(syncDirectory, "cache-purges.json");
        if (raw === null) return false;
        const batch = parseProxyCachePurgeBatch(raw);
        const command = batch.requests.find((entry) => entry.id === requestedPurge.id);
        return command?.scope === "URL" &&
          command.hostname === "versioned.example.test" &&
          command.requestTarget === "/assets/app.js?lang=en";
      }, "Proxy worker did not publish the authorized cache purge");

      const rollbackResponse = await app.inject({
        method: "POST",
        url: `/api/v1/proxy-applications/${application.id}/config/rollback`,
        headers: { origin, cookie: ownerCookieForCsrf },
        payload: { configurationVersionId: thirdVersion.id },
      });
      assert.equal(rollbackResponse.statusCode, 200, rollbackResponse.body);
      const rolledBack = rollbackResponse.json<{
        activation: { status: string };
      }>().activation;
      assert.equal(rolledBack.status, "SUCCEEDED");
      const rolledBackSync = await prisma.proxySynchronization.findUniqueOrThrow({
        where: { proxyApplicationId: application.id },
      });
      assert.equal(rolledBackSync.desiredVersionId, thirdVersion.id);
      assert.equal(rolledBackSync.desiredHash, thirdVersion.snapshotHash);

      const latestManifest = await waitForProxyManifestHash(
        syncDirectory,
        thirdVersion.snapshotHash,
        thirdVersion.id,
      );
      latestManifestGeneration = latestManifest.generation;
      assert.equal(latestManifest.applications[0]?.versionId, thirdVersion.id);
      await prisma.ddosProtectionPolicy.update({
        where: { id: ddosPolicy.id },
        data: {
          status: "PENDING",
          desiredHash: thirdVersion.snapshotHash,
          failureCode: null,
        },
      });
      await prisma.botManagementPolicy.update({
        where: { id: botPolicy.id },
        data: {
          status: "PENDING",
          desiredHash: thirdVersion.snapshotHash,
          failureCode: null,
        },
      });
      await prisma.apiSecurityPolicy.update({
        where: { id: apiSecurityPolicy.id },
        data: {
          status: "PENDING",
          desiredHash: thirdVersion.snapshotHash,
          failureCode: null,
        },
      });
      await prisma.apiSchema.update({
        where: { id: apiSchema.id },
        data: {
          status: "PENDING",
          desiredHash: thirdVersion.snapshotHash,
          failureCode: null,
        },
      });
      const applicationMetadata = latestManifest.applications.map(
        ({ applicationId, organizationId, versionId, version, hash }) => ({
          applicationId,
          organizationId,
          versionId,
          version,
          hash,
        }),
      );
      await writeProxySyncFile(syncDirectory, "acknowledgement.json", {
        schemaVersion: 1,
        observedGeneration: firstManifest.generation,
        observedHash: firstManifest.hash,
        activeGeneration: firstManifest.generation,
        activeHash: firstManifest.hash,
        applications: firstManifest.applications.map(
          ({ applicationId, organizationId, versionId, version, hash }) => ({
            applicationId,
            organizationId,
            versionId,
            version,
            hash,
          }),
        ),
        errorCode: null,
        updatedAt: new Date().toISOString(),
      });
      await new Promise((resolve) => setTimeout(resolve, 100));
      const staleStatus = await prisma.proxySynchronization.findUniqueOrThrow({
        where: { proxyApplicationId: application.id },
        select: {
          status: true,
          runtimeVersion: true,
          runtimeHash: true,
          runtimeGeneration: true,
        },
      });
      assert.notEqual(staleStatus.status, "SYNCHRONIZED");
      assert.ok(
        staleStatus.runtimeVersion === null ||
        staleStatus.runtimeVersion === firstVersion.version ||
        staleStatus.runtimeVersion === thirdVersion.version,
      );
      assert.ok(
        staleStatus.runtimeHash === null ||
        staleStatus.runtimeHash === firstVersion.snapshotHash ||
        staleStatus.runtimeHash === thirdVersion.snapshotHash,
      );
      assert.equal(
        (await prisma.ddosProtectionPolicy.findUniqueOrThrow({
          where: { id: ddosPolicy.id },
        })).status,
        "PENDING",
        "a stale application acknowledgement must not activate a DDoS policy",
      );
      assert.equal(
        (await prisma.botManagementPolicy.findUniqueOrThrow({
          where: { id: botPolicy.id },
        })).status,
        "PENDING",
        "a stale application acknowledgement must not activate a bot policy",
      );
      assert.equal(
        (await prisma.apiSecurityPolicy.findUniqueOrThrow({
          where: { id: apiSecurityPolicy.id },
        })).status,
        "PENDING",
        "a stale application acknowledgement must not activate an API policy",
      );
      assert.equal(
        (await prisma.apiSchema.findUniqueOrThrow({ where: { id: apiSchema.id } })).status,
        "PENDING",
        "a stale application acknowledgement must not activate an API schema",
      );

      await writeProxySyncFile(syncDirectory, "acknowledgement.json", {
        schemaVersion: 1,
        observedGeneration: latestManifest.generation,
        observedHash: latestManifest.hash,
        activeGeneration: latestManifest.generation,
        activeHash: latestManifest.hash,
        applications: [],
        errorCode: null,
        updatedAt: new Date().toISOString(),
      });
      await new Promise((resolve) => setTimeout(resolve, 100));
      assert.equal(
        (await prisma.ddosProtectionPolicy.findUniqueOrThrow({
          where: { id: ddosPolicy.id },
        })).status,
        "PENDING",
        "an empty application acknowledgement must not activate a DDoS policy",
      );
      assert.equal(
        (await prisma.botManagementPolicy.findUniqueOrThrow({
          where: { id: botPolicy.id },
        })).status,
        "PENDING",
        "an empty application acknowledgement must not activate a bot policy",
      );
      assert.equal(
        (await prisma.apiSecurityPolicy.findUniqueOrThrow({
          where: { id: apiSecurityPolicy.id },
        })).status,
        "PENDING",
        "an empty application acknowledgement must not activate an API policy",
      );
      assert.equal(
        (await prisma.apiSchema.findUniqueOrThrow({ where: { id: apiSchema.id } })).status,
        "PENDING",
        "an empty application acknowledgement must not activate an API schema",
      );

      await writeProxySyncFile(syncDirectory, "acknowledgement.json", {
        schemaVersion: 1,
        observedGeneration: latestManifest.generation,
        observedHash: latestManifest.hash,
        activeGeneration: latestManifest.generation,
        activeHash: latestManifest.hash,
        applications: applicationMetadata,
        errorCode: null,
        updatedAt: new Date().toISOString(),
      });
      await waitForProxySyncStatus(prisma, application.id, "SYNCHRONIZED");
      await waitForCondition(async () =>
        (await prisma.ddosProtectionPolicy.findUnique({
          where: { id: ddosPolicy.id },
          select: { status: true },
        }))?.status === "ACTIVE",
      "matching runtime acknowledgement did not activate the enabled DDoS policy");
      await waitForCondition(async () =>
        (await prisma.botManagementPolicy.findUnique({
          where: { id: botPolicy.id },
          select: { status: true },
        }))?.status === "ACTIVE",
      "matching runtime acknowledgement did not activate the enabled bot policy");
      await waitForCondition(async () =>
        (await prisma.apiSecurityPolicy.findUnique({
          where: { id: apiSecurityPolicy.id },
          select: { status: true },
        }))?.status === "ACTIVE",
      "matching runtime acknowledgement did not activate the API policy");
      await waitForCondition(async () =>
        (await prisma.apiSchema.findUnique({
          where: { id: apiSchema.id },
          select: { status: true },
        }))?.status === "ACTIVE",
      "matching runtime acknowledgement did not activate the API schema");
      const acknowledgedApiPolicy = await prisma.apiSecurityPolicy.findUniqueOrThrow({
        where: { id: apiSecurityPolicy.id },
      });
      const acknowledgedApiSchema = await prisma.apiSchema.findUniqueOrThrow({
        where: { id: apiSchema.id },
      });
      for (const acknowledged of [acknowledgedApiPolicy, acknowledgedApiSchema]) {
        assert.equal(acknowledged.runtimeHash, thirdVersion.snapshotHash);
        assert.equal(acknowledged.runtimeGeneration, latestManifest.generation);
      }
      const synchronized = await prisma.proxySynchronization.findUniqueOrThrow({
        where: { proxyApplicationId: application.id },
      });
      assert.equal(synchronized.runtimeVersion, thirdVersion.version);
      assert.equal(synchronized.runtimeHash, thirdVersion.snapshotHash);
      assert.equal(synchronized.runtimeGeneration, latestManifest.generation);
      assert.ok(synchronized.lastSuccessAt);
    } finally {
      await Promise.all([worker.stop(), duplicateWorker.stop()]);
    }

    const restartedWorker = startProxySynchronizationWorker(
      app,
      syncDirectory,
      50,
      3,
    );
    try {
      await new Promise((resolve) => setTimeout(resolve, 100));
      const recovered = await prisma.proxyRuntimeSyncState.findUniqueOrThrow({
        where: { id: 1 },
      });
      assert.equal(recovered.status, "SYNCHRONIZED");
      assert.equal(recovered.desiredGeneration, latestManifestGeneration);
      assert.equal(recovered.runtimeGeneration, latestManifestGeneration);
      assert.equal(
        (await prisma.botManagementPolicy.findUniqueOrThrow({
          where: { id: botPolicy.id },
          select: { status: true },
        })).status,
        "ACTIVE",
        "worker restart must preserve acknowledgement-backed bot activation",
      );
      assert.equal(
        (await prisma.apiSecurityPolicy.findUniqueOrThrow({
          where: { id: apiSecurityPolicy.id },
          select: { status: true, runtimeHash: true, runtimeGeneration: true },
        })).runtimeHash,
        thirdVersion.snapshotHash,
      );
      assert.equal(
        (await prisma.apiSchema.findUniqueOrThrow({
          where: { id: apiSchema.id },
          select: { runtimeGeneration: true },
        })).runtimeGeneration,
        latestManifestGeneration,
      );
    } finally {
      await restartedWorker.stop();
      await rm(syncDirectory, { recursive: true, force: true });
    }
    assert.equal(
      await prisma.proxyActivation.count({
        where: { organizationId: organization.id, proxyApplicationId: application.id },
      }),
      2,
    );

    const invalidVersion = await prisma.proxyConfigurationVersion.create({
      data: {
        organizationId: organization.id,
        proxyApplicationId: application.id,
        projectId: project.id,
        version: 4,
        snapshotJson: { invalid: true },
        snapshotHash: configurationHash({ invalid: true }),
        validationStatus: "INVALID",
        createdById: actor.id,
      },
    });
    const failedActivation = await prisma.$transaction((transaction) =>
      activateProxyConfigurationVersion(
        transaction,
        organization.id,
        application.id,
        invalidVersion.id,
        actor.id,
        "m822-invalid-test",
      ),
    );
    assert.equal(failedActivation.status, "FAILED");
    const retainedApplication = await prisma.proxyApplication.findUniqueOrThrow({
      where: { id: application.id },
    });
    assert.equal(retainedApplication.activeConfigurationVersionId, thirdVersion.id);
    const failedActivationSync = await prisma.proxySynchronization.findUniqueOrThrow({
      where: { proxyApplicationId: application.id },
    });
    assert.equal(failedActivationSync.desiredVersionId, thirdVersion.id);
    assert.equal(
      await prisma.proxyActivation.count({
        where: {
          organizationId: organization.id,
          proxyApplicationId: application.id,
          status: "FAILED",
        },
      }),
      1,
    );

    const deactivated = await prisma.$transaction((transaction) =>
      deactivateProxyApplication(
        transaction,
        organization.id,
        application.id,
        actor.id,
        "m822-deactivate-test",
      ),
    );
    assert.equal(deactivated.status, "SUCCEEDED");
    const deactivatedApplication = await prisma.proxyApplication.findUniqueOrThrow({
      where: { id: application.id },
    });
    assert.equal(deactivatedApplication.status, "DISABLED");
    assert.equal(deactivatedApplication.activeConfigurationVersionId, null);
    const deactivatedSync = await prisma.proxySynchronization.findUniqueOrThrow({
      where: { proxyApplicationId: application.id },
    });
    assert.equal(deactivatedSync.desiredVersionId, null);
    assert.equal(deactivatedSync.desiredHash, null);
  });

  await suite.test("M8.2.4 proxy dashboard management APIs", async () => {
      // Registration/auth rate-limit buckets are per-IP; the long suite
      // exhausts them. Reset (same pattern as the DNS subtest above).
      await prisma.rateLimitBucket.deleteMany();
    const organizationResponse = await app.inject({
      method: "POST",
      url: "/api/v1/organizations",
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: { name: "M824 Dashboard Workspace", slug: "m824-dashboard-workspace" },
    });
    assert.equal(organizationResponse.statusCode, 201, organizationResponse.body);
    const organizationId = organizationResponse.json<{
      organization: { id: string };
    }>().organization.id;
    const projectResponse = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/projects`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: { name: "M824 Dashboard Project", slug: "m824-dashboard-project" },
    });
    assert.equal(projectResponse.statusCode, 201, projectResponse.body);
    const projectId = projectResponse.json<{
      project: { id: string };
    }>().project.id;
    const viewer = await app.inject({
      method: "POST",
      url: "/api/v1/auth/register",
      headers: { origin },
      payload: { email: "m824-viewer@example.test", password },
    });
    assert.equal(viewer.statusCode, 201);
    const viewerUserId = viewer.json<{ user: { id: string } }>().user.id;
    await prisma.organizationMember.create({
      data: { organizationId, userId: viewerUserId, role: "VIEWER" },
    });
    const viewerCookie = cookieHeader(
      responseCookie(viewer.headers, "novaedge_access"),
      responseCookie(viewer.headers, "novaedge_refresh"),
    );
    const outsider = await app.inject({
      method: "POST",
      url: "/api/v1/auth/register",
      headers: { origin },
      payload: { email: "m825-outsider@example.test", password },
    });
    assert.equal(outsider.statusCode, 201);
    const outsiderCookie = cookieHeader(
      responseCookie(outsider.headers, "novaedge_access"),
      responseCookie(outsider.headers, "novaedge_refresh"),
    );

    const createResponse = await app.inject({
      method: "POST",
      url: "/api/v1/proxy-applications",
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: {
        organizationId,
        projectId,
        name: "Dashboard Proxy",
        slug: "dashboard-proxy",
        description: "Local dashboard integration fixture",
      },
    });
    assert.equal(createResponse.statusCode, 201, createResponse.body);
    const application = createResponse.json<{
      application: { id: string; organizationId: string; status: string };
    }>().application;

    const applicationEdit = await app.inject({
      method: "PATCH",
      url: `/api/v1/proxy-applications/${application.id}`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: {
        name: "Dashboard Proxy Edited",
        slug: "dashboard-proxy-edited",
        description: "Updated through the M8.2.6 dashboard edit API",
        loadBalancingPolicy: "WEIGHTED_ROUND_ROBIN",
        healthAwareRouting: false,
        failoverEnabled: true,
        maxFailoverAttempts: 2,
      },
    });
    assert.equal(applicationEdit.statusCode, 200, applicationEdit.body);
    const updatedApplication = applicationEdit.json<{
      application: {
        name: string;
        slug: string;
        loadBalancingPolicy: string;
        healthAwareRouting: boolean;
        maxFailoverAttempts: number;
      };
    }>().application;
    assert.equal(updatedApplication.name, "Dashboard Proxy Edited");
    assert.equal(updatedApplication.slug, "dashboard-proxy-edited");
    assert.equal(updatedApplication.loadBalancingPolicy, "WEIGHTED_ROUND_ROBIN");
    assert.equal(updatedApplication.healthAwareRouting, false);
    assert.equal(updatedApplication.maxFailoverAttempts, 2);
    const invalidRoutingSettings = await app.inject({
      method: "PATCH",
      url: `/api/v1/proxy-applications/${application.id}`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: { maxFailoverAttempts: 6 },
    });
    assert.equal(invalidRoutingSettings.statusCode, 400);

    const viewerApplicationEdit = await app.inject({
      method: "PATCH",
      url: `/api/v1/proxy-applications/${application.id}`,
      headers: { origin, cookie: viewerCookie },
      payload: { name: "Forbidden Application Edit", failoverEnabled: false },
    });
    assert.equal(viewerApplicationEdit.statusCode, 403);
    const outsiderApplicationEdit = await app.inject({
      method: "PATCH",
      url: `/api/v1/proxy-applications/${application.id}`,
      headers: { origin, cookie: outsiderCookie },
      payload: { name: "Cross-Tenant Application Edit" },
    });
    assert.equal(outsiderApplicationEdit.statusCode, 404);

    const viewerCreate = await app.inject({
      method: "POST",
      url: "/api/v1/proxy-applications",
      headers: { origin, cookie: viewerCookie },
      payload: {
        organizationId,
        projectId,
        name: "Forbidden Proxy",
        slug: "forbidden-proxy",
      },
    });
    assert.equal(viewerCreate.statusCode, 403);

    const listResponse = await app.inject({
      method: "GET",
      url: `/api/v1/proxy-applications?organizationId=${encodeURIComponent(organizationId)}&projectId=${encodeURIComponent(projectId)}`,
      headers: { cookie: ownerCookieForCsrf },
    });
    assert.equal(listResponse.statusCode, 200);
    assert.ok(
      listResponse.json<{ applications: Array<{ id: string }> }>()
        .applications.some((entry) => entry.id === application.id),
    );

    const outsiderDetail = await app.inject({
      method: "GET",
      url: `/api/v1/proxy-applications/${application.id}`,
      headers: { cookie: outsiderCookie },
    });
    assert.equal(outsiderDetail.statusCode, 404);
    const outsiderHostnameCreate = await app.inject({
      method: "POST",
      url: `/api/v1/proxy-applications/${application.id}/hostnames`,
      headers: { origin, cookie: outsiderCookie },
      payload: { hostname: "cross-tenant.example.test" },
    });
    assert.equal(outsiderHostnameCreate.statusCode, 404);
    const outsiderRetry = await app.inject({
      method: "POST",
      url: `/api/v1/proxy-applications/${application.id}/config/synchronization/retry`,
      headers: { origin, cookie: outsiderCookie },
    });
    assert.equal(outsiderRetry.statusCode, 404);

    const hostnameResponse = await app.inject({
      method: "POST",
      url: `/api/v1/proxy-applications/${application.id}/hostnames`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: { hostname: "Dashboard.Example.Test." },
    });
    assert.equal(hostnameResponse.statusCode, 201, hostnameResponse.body);
    const hostname = hostnameResponse.json<{
      hostname: { id: string; hostname: string; status: string; verificationStatus: string; enabled: boolean };
    }>().hostname;
    assert.equal(hostname.hostname, "dashboard.example.test");
    assert.equal(hostname.status, "PENDING");
    assert.equal(hostname.verificationStatus, "PENDING");
    assert.equal(hostname.enabled, false);

    const hostnameList = await app.inject({
      method: "GET",
      url: `/api/v1/proxy-applications/${application.id}/hostnames`,
      headers: { cookie: ownerCookieForCsrf },
    });
    assert.equal(hostnameList.statusCode, 200);

    const hostnameEdit = await app.inject({
      method: "PATCH",
      url: `/api/v1/proxy-applications/${application.id}/hostnames/${hostname.id}`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: { hostname: "Edited-Dashboard.Example.Test." },
    });
    assert.equal(hostnameEdit.statusCode, 200, hostnameEdit.body);
    assert.equal(
      hostnameEdit.json<{ hostname: { hostname: string } }>().hostname.hostname,
      "edited-dashboard.example.test",
    );
    assert.equal(
      hostnameEdit.json<{ hostname: { verificationStatus: string; enabled: boolean } }>()
        .hostname.verificationStatus,
      "PENDING",
    );
    const enableChangedHostname = await app.inject({
      method: "PATCH",
      url: `/api/v1/proxy-applications/${application.id}/hostnames/${hostname.id}`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: { hostname: "new-pending.example.test", enabled: true },
    });
    assert.equal(enableChangedHostname.statusCode, 409);
    const invalidHostnameEdit = await app.inject({
      method: "PATCH",
      url: `/api/v1/proxy-applications/${application.id}/hostnames/${hostname.id}`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: { hostname: "bad host/name" },
    });
    assert.equal(invalidHostnameEdit.statusCode, 400);
    const viewerHostnameEdit = await app.inject({
      method: "PATCH",
      url: `/api/v1/proxy-applications/${application.id}/hostnames/${hostname.id}`,
      headers: { origin, cookie: viewerCookie },
      payload: { enabled: false },
    });
    assert.equal(viewerHostnameEdit.statusCode, 403);
    const outsiderHostnameEdit = await app.inject({
      method: "PATCH",
      url: `/api/v1/proxy-applications/${application.id}/hostnames/${hostname.id}`,
      headers: { origin, cookie: outsiderCookie },
      payload: { enabled: false },
    });
    assert.equal(outsiderHostnameEdit.statusCode, 404);

    const enablingUnverified = await app.inject({
      method: "PATCH",
      url: `/api/v1/proxy-applications/${application.id}/hostnames/${hostname.id}`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: { enabled: true },
    });
    assert.equal(enablingUnverified.statusCode, 409);

    const originResponse = await app.inject({
      method: "POST",
      url: `/api/v1/proxy-applications/${application.id}/origins`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: {
        originHostname: "8.8.8.8",
        originPort: 443,
        protocol: "HTTPS",
        priority: 100,
        weight: 100,
        enabled: true,
        tlsVerification: true,
        connectTimeoutMs: 5000,
        responseTimeoutMs: 30000,
        requestTimeoutMs: 60000,
        originBasePath: "",
        secretReference: "vault://approved/dashboard-origin",
      },
    });
    assert.equal(originResponse.statusCode, 201, originResponse.body);
    const createdOrigin = originResponse.json<{
      origin: { id: string; secretReferenceConfigured: boolean };
    }>().origin;
    assert.equal(createdOrigin.secretReferenceConfigured, true);
    assert.equal(
      JSON.stringify(originResponse.json()).includes("vault://approved/dashboard-origin"),
      false,
    );

    const originEdit = await app.inject({
      method: "PATCH",
      url: `/api/v1/proxy-applications/${application.id}/origins/${createdOrigin.id}`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: {
        originHostname: "1.1.1.1",
        originPort: 8443,
        protocol: "HTTPS",
        tlsVerification: true,
        connectTimeoutMs: 6000,
        responseTimeoutMs: 45000,
        requestTimeoutMs: 70000,
        originBasePath: "/updated",
        priority: 12,
        weight: 250,
        enabled: false,
      },
    });
    assert.equal(originEdit.statusCode, 200, originEdit.body);
    const updatedOrigin = originEdit.json<{
      origin: { priority: number; weight: number; enabled: boolean };
    }>().origin;
    assert.equal(updatedOrigin.priority, 12);
    assert.equal(updatedOrigin.weight, 250);
    assert.equal(updatedOrigin.enabled, false);
    const invalidPrivateOriginEdit = await app.inject({
      method: "PATCH",
      url: `/api/v1/proxy-applications/${application.id}/origins/${createdOrigin.id}`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: { originHostname: "127.0.0.1" },
    });
    assert.equal(invalidPrivateOriginEdit.statusCode, 400);
    const invalidTlsOriginEdit = await app.inject({
      method: "PATCH",
      url: `/api/v1/proxy-applications/${application.id}/origins/${createdOrigin.id}`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: { protocol: "HTTPS", tlsVerification: false },
    });
    assert.equal(invalidTlsOriginEdit.statusCode, 400);
    const viewerOriginEdit = await app.inject({
      method: "PATCH",
      url: `/api/v1/proxy-applications/${application.id}/origins/${createdOrigin.id}`,
      headers: { origin, cookie: viewerCookie },
      payload: { originPort: 9443 },
    });
    assert.equal(viewerOriginEdit.statusCode, 403);
    const outsiderOriginEdit = await app.inject({
      method: "PATCH",
      url: `/api/v1/proxy-applications/${application.id}/origins/${createdOrigin.id}`,
      headers: { origin, cookie: outsiderCookie },
      payload: { originPort: 9443 },
    });
    assert.equal(outsiderOriginEdit.statusCode, 404);

    const originList = await app.inject({
      method: "GET",
      url: `/api/v1/proxy-applications/${application.id}/origins`,
      headers: { cookie: ownerCookieForCsrf },
    });
    assert.equal(originList.statusCode, 200);
    const listedOrigin = originList.json<{
      origins: Array<{ id: string; secretReferenceConfigured: boolean; secretReference?: unknown }>;
    }>().origins.find((entry) => entry.id === createdOrigin.id);
    assert.equal(listedOrigin?.secretReferenceConfigured, true);
    assert.equal(listedOrigin && "secretReference" in listedOrigin, false);

    const privateOrigin = await app.inject({
      method: "POST",
      url: `/api/v1/proxy-applications/${application.id}/origins`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: {
        originHostname: "127.0.0.1",
        originPort: 8080,
        protocol: "HTTP",
        tlsVerification: true,
      },
    });
    assert.equal(privateOrigin.statusCode, 400);

    const removeHostname = await app.inject({
      method: "DELETE",
      url: `/api/v1/proxy-applications/${application.id}/hostnames/${hostname.id}`,
      headers: { origin, cookie: ownerCookieForCsrf },
    });
    assert.equal(removeHostname.statusCode, 204);
    const removedHostnameList = await app.inject({
      method: "GET",
      url: `/api/v1/proxy-applications/${application.id}/hostnames`,
      headers: { cookie: ownerCookieForCsrf },
    });
    assert.equal(removedHostnameList.statusCode, 200);
    assert.equal(
      removedHostnameList.json<{ hostnames: Array<{ id: string }> }>()
        .hostnames.some((entry) => entry.id === hostname.id),
      false,
    );

    const removeOrigin = await app.inject({
      method: "DELETE",
      url: `/api/v1/proxy-applications/${application.id}/origins/${createdOrigin.id}`,
      headers: { origin, cookie: ownerCookieForCsrf },
    });
    assert.equal(removeOrigin.statusCode, 204);
    const removedOriginList = await app.inject({
      method: "GET",
      url: `/api/v1/proxy-applications/${application.id}/origins`,
      headers: { cookie: ownerCookieForCsrf },
    });
    assert.equal(removedOriginList.statusCode, 200);
    assert.equal(
      removedOriginList.json<{ origins: Array<{ id: string }> }>()
        .origins.some((entry) => entry.id === createdOrigin.id),
      false,
    );

    const archive = await app.inject({
      method: "DELETE",
      url: `/api/v1/proxy-applications/${application.id}`,
      headers: { origin, cookie: ownerCookieForCsrf },
    });
    assert.equal(archive.statusCode, 204);
    const editArchived = await app.inject({
      method: "PATCH",
      url: `/api/v1/proxy-applications/${application.id}`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: { name: "Archived Edit Must Fail" },
    });
    assert.equal(editArchived.statusCode, 404);
  });

  await suite.test("M8.3 origin health API, worker lifecycle and tenant isolation", async () => {
      // Registration/auth rate-limit buckets are per-IP; the long suite
      // exhausts them. Reset (same pattern as the DNS subtest above).
      await prisma.rateLimitBucket.deleteMany();
    const organizationResponse = await app.inject({
      method: "POST",
      url: "/api/v1/organizations",
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: { name: "M83 Health Workspace", slug: "m83-health-workspace" },
    });
    assert.equal(organizationResponse.statusCode, 201, organizationResponse.body);
    const organizationId = organizationResponse.json<{
      organization: { id: string };
    }>().organization.id;
    const viewerResponse = await app.inject({
      method: "POST",
      url: "/api/v1/auth/register",
      headers: { origin },
      payload: { email: "m83-health-viewer@example.test", password },
    });
    assert.equal(viewerResponse.statusCode, 201);
    const viewerUserId = viewerResponse.json<{ user: { id: string } }>().user.id;
    await prisma.organizationMember.create({
      data: { organizationId, userId: viewerUserId, role: "VIEWER" },
    });
    const viewerCookie = cookieHeader(
      responseCookie(viewerResponse.headers, "novaedge_access"),
      responseCookie(viewerResponse.headers, "novaedge_refresh"),
    );
    const outsiderResponse = await app.inject({
      method: "POST",
      url: "/api/v1/auth/register",
      headers: { origin },
      payload: { email: "m83-health-outsider@example.test", password },
    });
    assert.equal(outsiderResponse.statusCode, 201);
    const outsiderCookie = cookieHeader(
      responseCookie(outsiderResponse.headers, "novaedge_access"),
      responseCookie(outsiderResponse.headers, "novaedge_refresh"),
    );

    const applicationResponse = await app.inject({
      method: "POST",
      url: "/api/v1/proxy-applications",
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: {
        organizationId,
        name: "Origin Health Fixture",
        slug: "origin-health-fixture",
      },
    });
    assert.equal(applicationResponse.statusCode, 201, applicationResponse.body);
    const applicationId = applicationResponse.json<{
      application: { id: string };
    }>().application.id;
    const originResponse = await app.inject({
      method: "POST",
      url: `/api/v1/proxy-applications/${applicationId}/origins`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: {
        originHostname: "8.8.8.8",
        originPort: 8080,
        protocol: "HTTP",
        tlsVerification: true,
        secretReference: "vault://approved/health-fixture",
      },
    });
    assert.equal(originResponse.statusCode, 201, originResponse.body);
    const originId = originResponse.json<{ origin: { id: string } }>().origin.id;
    const basePath = `/api/v1/proxy-applications/${applicationId}/origins/${originId}/health`;

    const anonymousSummary = await app.inject({
      method: "GET",
      url: `/api/v1/proxy-applications/${applicationId}/origin-health`,
    });
    assert.equal(anonymousSummary.statusCode, 401);
    const viewerSummary = await app.inject({
      method: "GET",
      url: `/api/v1/proxy-applications/${applicationId}/origin-health`,
      headers: { cookie: viewerCookie },
    });
    assert.equal(viewerSummary.statusCode, 200, viewerSummary.body);
    assert.equal(
      viewerSummary.json<{ summary: { disabled: number } }>().summary.disabled,
      1,
    );
    const outsiderSummary = await app.inject({
      method: "GET",
      url: `/api/v1/proxy-applications/${applicationId}/origin-health`,
      headers: { cookie: outsiderCookie },
    });
    assert.equal(outsiderSummary.statusCode, 404);
    const viewerConfigUpdate = await app.inject({
      method: "PATCH",
      url: basePath,
      headers: { origin, cookie: viewerCookie },
      payload: { monitoringEnabled: true },
    });
    assert.equal(viewerConfigUpdate.statusCode, 403);
    const invalidConfig = await app.inject({
      method: "PATCH",
      url: basePath,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: { healthCheckPath: "/../admin" },
    });
    assert.equal(invalidConfig.statusCode, 400);
    const enabled = await app.inject({
      method: "PATCH",
      url: basePath,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: {
        monitoringEnabled: true,
        monitorIntervalMs: 30_000,
        monitorTimeoutMs: 1000,
        healthCheckPath: "/health",
        expectedStatusCodes: [200, 204],
        failureThreshold: 3,
        recoveryThreshold: 2,
      },
    });
    assert.equal(enabled.statusCode, 200, enabled.body);
    assert.equal(enabled.json<{ health: { healthStatus: string } }>().health.healthStatus, "UNKNOWN");
    assert.equal(
      JSON.stringify(enabled.json()).includes("vault://approved/health-fixture"),
      false,
    );
    const unsupportedManualOrigin = await prisma.proxyOrigin.create({
      data: {
        organizationId,
        proxyApplicationId: applicationId,
        originHostname: "9.9.9.9",
        originPort: 9443,
        protocol: "HTTPS",
        tlsVerification: true,
      },
    });
    const unsupportedPort = await app.inject({
      method: "PATCH",
      url: `/api/v1/proxy-applications/${applicationId}/origins/${unsupportedManualOrigin.id}/health`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: { monitoringEnabled: true },
    });
    assert.equal(unsupportedPort.statusCode, 400);
    const manualRequest = await app.inject({
      method: "POST",
      url: `${basePath}/check`,
      headers: { origin, cookie: ownerCookieForCsrf },
    });
    assert.equal(manualRequest.statusCode, 202, manualRequest.body);
    const duplicateManualRequest = await app.inject({
      method: "POST",
      url: `${basePath}/check`,
      headers: { origin, cookie: ownerCookieForCsrf },
    });
    assert.equal(duplicateManualRequest.statusCode, 409);
    const disabledManualRequest = await app.inject({
      method: "POST",
      url: `/api/v1/proxy-applications/${applicationId}/origins/${unsupportedManualOrigin.id}/health/check`,
      headers: { origin, cookie: ownerCookieForCsrf },
    });
    assert.equal(disabledManualRequest.statusCode, 409);
    const outsiderManualRequest = await app.inject({
      method: "POST",
      url: `${basePath}/check`,
      headers: { origin, cookie: outsiderCookie },
    });
    assert.equal(outsiderManualRequest.statusCode, 404);
    const manualResponses: number[] = [];
    for (let attempt = 0; attempt < 4; attempt += 1) {
      const response = await app.inject({
        method: "POST",
        url: `${basePath}/check`,
        headers: { origin, cookie: ownerCookieForCsrf },
      });
      manualResponses.push(response.statusCode);
    }
    assert.deepEqual(manualResponses, [409, 409, 429, 429]);
    const queuedJobBeforeConfigChange = await prisma.proxyOriginHealthJob.findUniqueOrThrow({
      where: { proxyOriginId: originId },
    });
    const changedWhileQueued = await app.inject({
      method: "PATCH",
      url: basePath,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: { healthCheckPath: "/ready" },
    });
    assert.equal(changedWhileQueued.statusCode, 200, changedWhileQueued.body);
    const queuedJobAfterConfigChange = await prisma.proxyOriginHealthJob.findUniqueOrThrow({
      where: { proxyOriginId: originId },
    });
    assert.ok(
      queuedJobAfterConfigChange.configurationVersion >
        queuedJobBeforeConfigChange.configurationVersion,
    );
    const emptyHistory = await app.inject({
      method: "GET",
      url: `${basePath}/history?limit=1`,
      headers: { cookie: viewerCookie },
    });
    assert.equal(emptyHistory.statusCode, 200, emptyHistory.body);
    assert.equal(emptyHistory.json<{ attempts: unknown[] }>().attempts.length, 0);

    let responseStatus = 200;
    let requestCount = 0;
    const requestedPaths: string[] = [];
    const fixture = http.createServer((_request, response) => {
      requestCount += 1;
      requestedPaths.push(_request.url ?? "");
      response.writeHead(responseStatus, { "content-length": "0" }).end();
    });
    fixture.listen(0, "127.0.0.1");
    await once(fixture, "listening");
    const fixtureAddress = fixture.address();
    if (!fixtureAddress || typeof fixtureAddress === "string") {
      throw new Error("Origin health fixture did not bind to a TCP address");
    }
    const fixturePort = fixtureAddress.port;
    const existingOrigin = await prisma.proxyOrigin.findUniqueOrThrow({
      where: { id: originId },
    });
    const testConfigurationVersion = existingOrigin.healthConfigVersion + 1;
    await prisma.proxyOrigin.update({
      where: { id: originId },
      data: {
        originHostname: "127.0.0.1",
        originPort: fixturePort,
        protocol: "HTTP",
        originBasePath: "",
        monitorIntervalMs: 30_000,
        healthConfigVersion: testConfigurationVersion,
        healthStatus: "UNKNOWN",
        consecutiveFailures: 0,
        consecutiveSuccesses: 0,
        lastCheckAt: null,
        lastSuccessAt: null,
        lastFailureAt: null,
        failureReason: null,
        responseTimeMs: null,
      },
    });
    await prisma.proxyOriginHealthJob.upsert({
      where: { proxyOriginId: originId },
      create: {
        organizationId,
        proxyOriginId: originId,
        status: "ENABLED",
        nextCheckAt: new Date(),
        configurationVersion: testConfigurationVersion,
      },
      update: {
        status: "ENABLED",
        nextCheckAt: new Date(),
        retryCount: 0,
        attemptType: "SCHEDULED",
        configurationVersion: testConfigurationVersion,
        runningAt: null,
        leaseUntil: null,
      },
    });

    const testOnlyCheckOptions = {
      resolver: async (hostname: string) => {
        assert.equal(hostname, "127.0.0.1");
        return [{ address: "127.0.0.1", family: 4 as const }];
      },
      testOnlyLocalAddresses: ["127.0.0.1"],
      testOnlyAllowedPorts: [fixturePort],
    };
    const workerOne = startProxyOriginHealthWorker(
      app,
      50,
      1,
      1,
      testOnlyCheckOptions,
    );
    let workerTwo: ReturnType<typeof startProxyOriginHealthWorker> | null = null;
    let workerThree: ReturnType<typeof startProxyOriginHealthWorker> | null = null;
    try {
      await waitForCondition(async () => {
        const row = await prisma.proxyOrigin.findUniqueOrThrow({
          where: { id: originId },
          select: { healthStatus: true, lastCheckAt: true },
        });
        return row.healthStatus === "HEALTHY" && row.lastCheckAt !== null;
      }, "Origin health worker did not record its first successful check");
      assert.equal(requestedPaths.at(-1), "/ready");

      const forceCheck = async (): Promise<void> => {
        await prisma.proxyOriginHealthJob.update({
          where: { proxyOriginId: originId },
          data: { nextCheckAt: new Date(), leaseUntil: null, runningAt: null },
        });
      };
      responseStatus = 503;
      await forceCheck();
      await waitForCondition(async () => (
        (await prisma.proxyOrigin.findUniqueOrThrow({ where: { id: originId } }))
          .consecutiveFailures === 1
      ), "A transient origin failure was not recorded");
      assert.equal(
        (await prisma.proxyOrigin.findUniqueOrThrow({ where: { id: originId } })).healthStatus,
        "DEGRADED",
      );
      await forceCheck();
      await waitForCondition(async () => (
        (await prisma.proxyOrigin.findUniqueOrThrow({ where: { id: originId } }))
          .consecutiveFailures === 2
      ), "Origin retry was not recorded");
      assert.equal(
        (await prisma.proxyOriginHealthJob.findUniqueOrThrow({
          where: { proxyOriginId: originId },
        })).retryCount,
        0,
        "Immediate retry limit should reset after exhaustion",
      );
      await forceCheck();
      await waitForCondition(async () => (
        (await prisma.proxyOrigin.findUniqueOrThrow({ where: { id: originId } }))
          .healthStatus === "UNHEALTHY"
      ), "Failure threshold did not transition the origin to unhealthy");

      responseStatus = 200;
      await forceCheck();
      await waitForCondition(async () => (
        (await prisma.proxyOrigin.findUniqueOrThrow({ where: { id: originId } }))
          .consecutiveSuccesses === 1
      ), "Recovery check one was not recorded");
      assert.equal(
        (await prisma.proxyOrigin.findUniqueOrThrow({ where: { id: originId } })).healthStatus,
        "UNHEALTHY",
      );
      await forceCheck();
      await waitForCondition(async () => (
        (await prisma.proxyOrigin.findUniqueOrThrow({ where: { id: originId } }))
          .healthStatus === "HEALTHY"
      ), "Recovery threshold did not restore healthy status");

      workerTwo = startProxyOriginHealthWorker(
        app,
        50,
        1,
        1,
        testOnlyCheckOptions,
      );
      const beforeConcurrentCheck = requestCount;
      await forceCheck();
      await waitForCondition(
        async () => requestCount === beforeConcurrentCheck + 1,
        "Concurrent workers did not execute one claimed check",
      );
      await new Promise((resolve) => setTimeout(resolve, 200));
      assert.equal(requestCount, beforeConcurrentCheck + 1);

      await Promise.all([workerOne.stop(), workerTwo.stop()]);
      workerTwo = null;
      const beforeRestart = requestCount;
      const lastCheckBeforeRestart = (
        await prisma.proxyOrigin.findUniqueOrThrow({
          where: { id: originId },
          select: { lastCheckAt: true },
        })
      ).lastCheckAt;
      await prisma.proxyOriginHealthJob.update({
        where: { proxyOriginId: originId },
        data: {
          nextCheckAt: new Date(),
          runningAt: new Date(Date.now() - 60_000),
          leaseUntil: new Date(Date.now() - 30_000),
        },
      });
      workerThree = startProxyOriginHealthWorker(
        app,
        50,
        1,
        1,
        testOnlyCheckOptions,
      );
      await waitForCondition(
        async () => requestCount === beforeRestart + 1,
        "Restarted worker did not recover an expired job lease",
      );
      await waitForCondition(async () => {
        const row = await prisma.proxyOrigin.findUniqueOrThrow({
          where: { id: originId },
          select: { lastCheckAt: true },
        });
        return row.lastCheckAt !== null &&
          (lastCheckBeforeRestart === null ||
            row.lastCheckAt.getTime() > lastCheckBeforeRestart.getTime());
      }, "Restarted worker did not persist the recovered attempt");

      const disabled = await app.inject({
        method: "PATCH",
        url: basePath,
        headers: { origin, cookie: ownerCookieForCsrf },
        payload: { monitoringEnabled: false },
      });
      assert.equal(disabled.statusCode, 200, disabled.body);
      assert.equal(disabled.json<{ health: { healthStatus: string } }>().health.healthStatus, "DISABLED");
      const jobAfterDisable = await prisma.proxyOriginHealthJob.findUniqueOrThrow({
        where: { proxyOriginId: originId },
      });
      assert.equal(jobAfterDisable.status, "DISABLED");
      assert.equal(jobAfterDisable.nextCheckAt, null);
      const checksBeforeDisabledWait = requestCount;
      await new Promise((resolve) => setTimeout(resolve, 150));
      assert.equal(requestCount, checksBeforeDisabledWait);
    } finally {
      await workerOne.stop();
      await workerTwo?.stop();
      await workerThree?.stop();
      await new Promise<void>((resolve, reject) => {
        fixture.close((error) => error ? reject(error) : resolve());
        fixture.closeAllConnections();
      });
    }

    const pagedHistory = await app.inject({
      method: "GET",
      url: `${basePath}/history?limit=1`,
      headers: { cookie: viewerCookie },
    });
    assert.equal(pagedHistory.statusCode, 200, pagedHistory.body);
    const firstPage = pagedHistory.json<{
      attempts: Array<{ id: string; outcome: string; configurationVersion: number }>;
      pagination: { nextCursor: string | null };
    }>();
    assert.equal(firstPage.attempts.length, 1);
    assert.ok(firstPage.pagination.nextCursor);
    assert.ok(firstPage.attempts[0]?.configurationVersion);
    const nextPage = await app.inject({
      method: "GET",
      url: `${basePath}/history?limit=1&cursor=${firstPage.pagination.nextCursor}`,
      headers: { cookie: viewerCookie },
    });
    assert.equal(nextPage.statusCode, 200, nextPage.body);
    assert.equal(nextPage.json<{ attempts: Array<{ id: string }> }>().attempts.length, 1);

    const attemptCountBeforeRemoval = await prisma.proxyOriginHealthAttempt.count({
      where: { proxyOriginId: originId },
    });
    assert.ok(attemptCountBeforeRemoval >= 8);
    const removeMonitoredOrigin = await app.inject({
      method: "DELETE",
      url: `/api/v1/proxy-applications/${applicationId}/origins/${originId}`,
      headers: { origin, cookie: ownerCookieForCsrf },
    });
    assert.equal(removeMonitoredOrigin.statusCode, 204);
    assert.equal(
      await prisma.proxyOriginHealthAttempt.count({ where: { proxyOriginId: originId } }),
      attemptCountBeforeRemoval,
      "Soft-removal must retain bounded monitoring history",
    );
    const archived = await app.inject({
      method: "DELETE",
      url: `/api/v1/proxy-applications/${applicationId}`,
      headers: { origin, cookie: ownerCookieForCsrf },
    });
    assert.equal(archived.statusCode, 204);
    const archivedSummary = await app.inject({
      method: "GET",
      url: `/api/v1/proxy-applications/${applicationId}/origin-health`,
      headers: { cookie: ownerCookieForCsrf },
    });
    assert.equal(archivedSummary.statusCode, 404);
    assert.ok(await prisma.auditLog.count({
      where: {
        organizationId,
        action: "proxy_origin.health_monitoring_updated",
        resourceType: "proxy_origin",
        resourceId: originId,
      },
    }) > 0);
  });

  await suite.test("M8.6 real proxy traffic persists and tenant analytics are bounded", async () => {
      // Registration/auth rate-limit buckets are per-IP; the long suite
      // exhausts them. Reset (same pattern as the DNS subtest above).
      await prisma.rateLimitBucket.deleteMany();
    const suffix = Date.now().toString();
    const owner = await prisma.user.findUniqueOrThrow({
      where: { email: "owner@example.test" },
      select: { id: true },
    });
    const organization = await prisma.organization.create({
      data: {
        name: `Analytics ${suffix}`,
        slug: `m86-analytics-${suffix}`,
      },
    });
    await prisma.organizationMember.create({
      data: {
        organizationId: organization.id,
        userId: owner.id,
        role: "OWNER",
      },
    });
    const project = await prisma.project.create({
      data: {
        organizationId: organization.id,
        name: "Analytics project",
        slug: `analytics-${suffix}`,
      },
    });
    const application = await prisma.proxyApplication.create({
      data: {
        organizationId: organization.id,
        projectId: project.id,
        name: "Analytics application",
        slug: `analytics-app-${suffix}`,
        status: "ACTIVE",
      },
    });
    const cacheDirectory = await mkdtemp(join(tmpdir(), "novaedge-m86-cache-"));
    const cacheStorage = new ProxyCacheStorage({
      directory: join(cacheDirectory, "cache"),
    });
    const originServer = http.createServer((request, response) => {
      const chunks: Buffer[] = [];
      request.on("data", (chunk: Buffer) => chunks.push(Buffer.from(chunk)));
      request.on("end", () => {
        const requestBody = Buffer.concat(chunks).toString();
        const responseBody = `origin:${requestBody}`;
        response.writeHead(request.method === "POST" ? 201 : 200, {
          "cache-control": "public, max-age=60",
          "content-length": String(Buffer.byteLength(responseBody)),
        });
        response.end(responseBody);
      });
    });
    let proxyServer: http.Server | undefined;
    const analyticsPrisma = createPrismaClient(config.databaseUrl);
    const writer = new ProxyAnalyticsWriter(
      new PrismaProxyAnalyticsStorage(analyticsPrisma),
      {
        info: () => undefined,
        error: () => undefined,
      },
      { flushIntervalMs: 60_000, retentionCleanupIntervalMs: 60_000 },
    );
    let writerClosed = false;

    try {
      originServer.listen(0, "127.0.0.1");
      await once(originServer, "listening");
      const originAddress = originServer.address();
      assert.ok(originAddress && typeof originAddress !== "string");
      const hostname = `analytics-${suffix}.example.test`;
      const proxyConfiguration = parseProxyConfiguration({
        mode: "local-development",
        allowedLocalOriginAddresses: ["127.0.0.1"],
        routes: [{
          applicationId: application.id,
          organizationId: organization.id,
          hostname,
          originProtocol: "http",
          originHostname: "127.0.0.1",
          originPort: originAddress.port,
          enabled: true,
          requestTimeoutMs: 2_000,
          cache: {
            enabled: true,
            defaultTtlSeconds: 60,
            maxTtlSeconds: 60,
            bypassPathPrefixes: [],
            bypassQueryKeys: [],
          },
        }],
      });
      proxyServer = await createProxyHttpServer(proxyConfiguration, {
        analytics: writer,
        cacheStorage,
      });
      proxyServer.listen(0, "127.0.0.1");
      await once(proxyServer, "listening");
      const proxyAddress = proxyServer.address();
      assert.ok(proxyAddress && typeof proxyAddress !== "string");

      const requestViaProxy = async (
        method: string,
        requestBody = "",
      ): Promise<{ statusCode: number; body: string; cacheStatus: string | undefined }> =>
        new Promise((resolve, reject) => {
          const request = http.request({
            hostname: "127.0.0.1",
            port: proxyAddress.port,
            path: "/analytics?secret=not-stored",
            method,
            headers: {
              host: hostname,
              ...(requestBody
                ? { "content-length": String(Buffer.byteLength(requestBody)) }
                : {}),
            },
          }, (response) => {
            const chunks: Buffer[] = [];
            response.on("data", (chunk: Buffer) => chunks.push(Buffer.from(chunk)));
            response.on("end", () => resolve({
              statusCode: response.statusCode ?? 0,
              body: Buffer.concat(chunks).toString(),
              cacheStatus: Array.isArray(response.headers["x-cache"])
                ? response.headers["x-cache"][0]
                : response.headers["x-cache"],
            }));
          });
          request.once("error", reject);
          if (requestBody) request.write(requestBody);
          request.end();
        });

      const getResponse = await requestViaProxy("GET");
      const cachedResponse = await requestViaProxy("GET");
      const postResponse = await requestViaProxy("POST", "data");
      assert.equal(getResponse.statusCode, 200);
      assert.equal(getResponse.body, "origin:");
      assert.equal(getResponse.cacheStatus, "MISS");
      assert.equal(cachedResponse.statusCode, 200);
      assert.equal(cachedResponse.body, "origin:");
      assert.equal(cachedResponse.cacheStatus, "HIT");
      assert.equal(postResponse.statusCode, 201);
      assert.equal(postResponse.body, "origin:data");
      assert.equal(postResponse.cacheStatus, "BYPASS");
      assert.equal(await writer.flush(), true);
      await writer.close();
      writerClosed = true;

      const outsider = await app.inject({
        method: "POST",
        url: "/api/v1/auth/register",
        headers: { origin },
        payload: {
          email: `analytics-outsider-${suffix}@example.test`,
          password,
        },
      });
      assert.equal(outsider.statusCode, 201);
      const outsiderCookie = cookieHeader(
        responseCookie(outsider.headers, "novaedge_access"),
        responseCookie(outsider.headers, "novaedge_refresh"),
      );
      const from = new Date(Date.now() - 3 * 60_000).toISOString();
      const to = new Date(Date.now()).toISOString();
      const analyticsPath =
        `/api/v1/proxy-applications/${application.id}/analytics` +
        `?range=custom&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`;

      const anonymous = await app.inject({
        method: "GET",
        url: analyticsPath,
      });
      assert.equal(anonymous.statusCode, 401);
      const crossTenant = await app.inject({
        method: "GET",
        url: analyticsPath,
        headers: { cookie: outsiderCookie },
      });
      assert.equal(crossTenant.statusCode, 404);
      const invalidRange = await app.inject({
        method: "GET",
        url: `/api/v1/proxy-applications/${application.id}/analytics?range=30d&from=${encodeURIComponent(from)}`,
        headers: { cookie: ownerCookieForCsrf },
      });
      assert.equal(invalidRange.statusCode, 400);

      const analyticsResponse = await app.inject({
        method: "GET",
        url: analyticsPath,
        headers: { cookie: ownerCookieForCsrf },
      });
      assert.equal(analyticsResponse.statusCode, 200, analyticsResponse.body);
      const result = analyticsResponse.json<{
        overview: {
          totalRequests: string;
          incomingBytes: string;
          outgoingBytes: string;
          originResponseTimeMs: number | null;
        };
        series: Array<{ requests: string }>;
        cache: { counts: Record<string, string>; hitRatio: number | null };
        statusDistribution: Array<{ statusCode: number; requests: string }>;
        hostnames: {
          hasMore: boolean;
          items: Array<{ hostname: string; requests: string }>;
        };
      }>();
      assert.equal(result.overview.totalRequests, "3");
      assert.equal(result.overview.incomingBytes, "4");
      assert.equal(
        result.overview.outgoingBytes,
        String(2 * Buffer.byteLength("origin:") + Buffer.byteLength("origin:data")),
      );
      assert.ok((result.overview.originResponseTimeMs ?? -1) >= 0);
      assert.equal(
        result.series.reduce((total, point) => total + BigInt(point.requests), 0n),
        3n,
      );
      assert.equal(result.cache.counts.MISS, "1");
      assert.equal(result.cache.counts.HIT, "1");
      assert.equal(result.cache.counts.BYPASS, "1");
      assert.equal(result.cache.hitRatio, 1 / 3);
      assert.deepEqual(result.statusDistribution, [
        { statusCode: 200, requests: "2" },
        { statusCode: 201, requests: "1" },
      ]);
      assert.equal(result.hostnames.items.length, 1);
      assert.equal(result.hostnames.items[0]?.hostname, hostname);
      assert.equal(result.hostnames.items[0]?.requests, "3");
      assert.equal(result.hostnames.hasMore, false);
      assert.equal(
        JSON.stringify(result).includes("not-stored"),
        false,
        "analytics responses must not contain request paths or query values",
      );

      for (let attempt = 0; attempt < 29; attempt += 1) {
        const repeated = await app.inject({
          method: "GET",
          url: analyticsPath,
          headers: { cookie: ownerCookieForCsrf },
        });
        assert.equal(repeated.statusCode, 200, repeated.body);
      }
      const limited = await app.inject({
        method: "GET",
        url: analyticsPath,
        headers: { cookie: ownerCookieForCsrf },
      });
      assert.equal(limited.statusCode, 429);
    } finally {
      if (proxyServer?.listening) {
        proxyServer.closeIdleConnections();
        await new Promise<void>((resolve, reject) => {
          proxyServer?.close((error) => {
            if (error) reject(error);
            else resolve();
          });
        });
      }
      if (!writerClosed) await writer.close();
      if (originServer.listening) {
        originServer.closeIdleConnections();
        await new Promise<void>((resolve, reject) => {
          originServer.close((error) => {
            if (error) reject(error);
            else resolve();
          });
        });
      }
      await rm(cacheDirectory, { recursive: true, force: true });
    }
  });

  await suite.test("M9 TLS account and certificate authorization, lifecycle and confidentiality", async () => {
    const suffix = Date.now().toString();
    const owner = await prisma.user.findUniqueOrThrow({
      where: { email: "owner@example.test" },
      select: { id: true },
    });
    const organization = await prisma.organization.create({
      data: { name: `TLS ${suffix}`, slug: `tls-${suffix}` },
    });
    await prisma.organizationMember.create({
      data: { organizationId: organization.id, userId: owner.id, role: "OWNER" },
    });
    const ownerPasswordHash = (await prisma.user.findUniqueOrThrow({
      where: { id: owner.id },
      select: { passwordHash: true },
    })).passwordHash;
    const createSession = async (email: string): Promise<{
      readonly userId: string;
      readonly cookie: string;
    }> => {
      const user = await prisma.user.create({
        data: { email, passwordHash: ownerPasswordHash },
        select: { id: true },
      });
      const familyId = randomUUID();
      await prisma.refreshToken.create({
        data: {
          userId: user.id,
          familyId,
          tokenHash: digestToken(randomUUID()),
          expiresAt: new Date(Date.now() + 60 * 60 * 1_000),
        },
      });
      const accessToken = app.jwt.sign(
        { sub: user.id, sid: familyId, tokenType: "access" },
        { expiresIn: 60 * 60 },
      );
      return {
        userId: user.id,
        cookie: cookieHeader(`${ACCESS_COOKIE}=${accessToken}`),
      };
    };
    const viewer = await createSession(`m9-viewer-${suffix}@example.test`);
    await prisma.organizationMember.create({
      data: { organizationId: organization.id, userId: viewer.userId, role: "VIEWER" },
    });
    const outsider = await createSession(`m9-outsider-${suffix}@example.test`);

    const account = await prisma.acmeAccount.create({
      data: {
        organizationId: organization.id,
        createdById: owner.id,
        directoryUrl: "https://acme-staging-v02.api.letsencrypt.org/directory",
        email: `m9-${suffix}@example.test`,
        tosAccepted: true,
        accountKeyEncrypted: Buffer.from("PRIVATE_KEY_SENTINEL"),
        accountKeyIv: Buffer.alloc(12, 1),
        accountKeyTag: Buffer.alloc(16, 2),
        status: "REGISTERED",
        accountUrl: "https://acme-staging-v02.api.letsencrypt.org/acct/1",
      },
    });
    const certificate = await prisma.tlsCertificate.create({
      data: {
        organizationId: organization.id,
        acmeAccountId: account.id,
        createdById: owner.id,
        primaryHostname: "tls.example.test",
        status: "ISSUED",
        certificatePemCiphertext: Buffer.from("CERTIFICATE_SENTINEL"),
        certificatePemIv: Buffer.alloc(12, 3),
        certificatePemTag: Buffer.alloc(16, 4),
        privateKeyCiphertext: Buffer.from("PRIVATE_KEY_SENTINEL"),
        privateKeyIv: Buffer.alloc(12, 5),
        privateKeyTag: Buffer.alloc(16, 6),
        renewalDaysBefore: 30,
        hostnames: {
          create: {
            hostname: "tls.example.test",
            verificationStatus: "VERIFIED",
          },
        },
        renewalJobs: {
          create: { createdById: owner.id },
        },
      },
    });
    const order = await prisma.tlsCertificateOrder.create({
      data: {
        organizationId: organization.id,
        certificateId: certificate.id,
        acmeOrderUrl: "https://acme-staging-v02.api.letsencrypt.org/order/1",
        status: "PENDING",
      },
    });
    const challengeToken = "A".repeat(20);
    const httpChallengeContent = config.tlsEncryptionKeyProvider!.encrypt(
      Buffer.from("tls-challenge-key-authorization"),
    );
    const httpChallenge = await prisma.tlsCertificateChallenge.create({
      data: {
        organizationId: organization.id,
        certificateId: certificate.id,
        orderId: order.id,
        hostname: "tls.example.test",
        challengeType: "HTTP_01",
        status: "PENDING",
        acmeUrl: "https://acme-staging-v02.api.letsencrypt.org/chall/1",
        tokenHash: "a".repeat(64),
        keyAuthorizationHash: "b".repeat(64),
        expiresAt: new Date(Date.now() + 60_000),
        httpPath: `/.well-known/acme-challenge/${challengeToken}`,
        httpContentCiphertext: new Uint8Array(httpChallengeContent.ciphertext),
        httpContentIv: new Uint8Array(httpChallengeContent.iv),
        httpContentTag: new Uint8Array(httpChallengeContent.tag),
        keyVersion: httpChallengeContent.keyVersion,
      },
    });
    await prisma.tlsCertificateHistory.create({
      data: {
        organizationId: organization.id,
        certificateId: certificate.id,
        action: "test_issued",
        status: "ISSUED",
        requestId: "m9-test-history",
      },
    });

    const accounts = await app.inject({
      method: "GET",
      url: `/api/v1/tls/acme/accounts?organizationId=${organization.id}`,
      headers: { cookie: ownerCookieForCsrf },
    });
    assert.equal(accounts.statusCode, 200, accounts.body);
    assert.ok(accounts.json<{ items: Array<{ id: string }> }>().items.some(
      (entry) => entry.id === account.id,
    ));
    assert.equal(accounts.body.includes("PRIVATE_KEY_SENTINEL"), false);
    const tlsOperations = await app.inject({
      method: "GET",
      url: `/api/v1/tls/operations?organizationId=${organization.id}`,
      headers: { cookie: viewer.cookie },
    });
    assert.equal(tlsOperations.statusCode, 200, tlsOperations.body);
    assert.equal(tlsOperations.body.includes("PRIVATE_KEY_SENTINEL"), false);
    assert.equal(
      tlsOperations.json<{ acme: { connectionStatus: string } }>().acme.connectionStatus,
      "NOT_VERIFIED",
    );
    const foreignTlsOperations = await app.inject({
      method: "GET",
      url: `/api/v1/tls/operations?organizationId=${organization.id}`,
      headers: { cookie: outsider.cookie },
    });
    assert.equal(foreignTlsOperations.statusCode, 404);
    const accountCreationDenied = await app.inject({
      method: "POST",
      url: "/api/v1/tls/acme/accounts",
      headers: { origin, cookie: viewer.cookie },
      payload: {
        organizationId: organization.id,
        email: `denied-${suffix}@example.test`,
      },
    });
    assert.equal(accountCreationDenied.statusCode, 403);
    const createdAccount = await app.inject({
      method: "POST",
      url: "/api/v1/tls/acme/accounts",
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: {
        organizationId: organization.id,
        email: `created-${suffix}@example.test`,
      },
    });
    assert.equal(createdAccount.statusCode, 201, createdAccount.body);
    assert.equal(
      createdAccount.json<{ account: { status: string } }>().account.status,
      "PENDING",
    );
    assert.equal(createdAccount.body.includes("accountKey"), false);
    await prisma.acmeAccount.update({
      where: { id: createdAccount.json<{ account: { id: string } }>().account.id },
      data: { status: "FAILED" },
    });
    const accountStatus = await app.inject({
      method: "GET",
      url: `/api/v1/tls/acme/accounts/${account.id}`,
      headers: { cookie: viewer.cookie },
    });
    assert.equal(accountStatus.statusCode, 200, accountStatus.body);
    const foreignAccount = await app.inject({
      method: "GET",
      url: `/api/v1/tls/acme/accounts/${account.id}`,
      headers: { cookie: outsider.cookie },
    });
    assert.equal(foreignAccount.statusCode, 404);
    const foreignList = await app.inject({
      method: "GET",
      url: `/api/v1/tls/acme/accounts?organizationId=${organization.id}`,
      headers: { cookie: outsider.cookie },
    });
    assert.equal(foreignList.statusCode, 404);

    const detail = await app.inject({
      method: "GET",
      url: `/api/v1/tls/certificates/${certificate.id}`,
      headers: { cookie: viewer.cookie },
    });
    assert.equal(detail.statusCode, 200, detail.body);
    assert.equal(detail.body.includes("PRIVATE_KEY_SENTINEL"), false);
    assert.equal(detail.body.includes("CERTIFICATE_SENTINEL"), false);
    assert.equal(detail.json<{ certificate: { keyVersion: number } }>()
      .certificate.keyVersion, 1);
    assert.equal(
      detail.json<{ certificate: { challenges: Array<{ status: string }> } }>()
        .certificate.challenges[0]?.status,
      "PENDING",
    );
    const revokeDenied = await app.inject({
      method: "POST",
      url: `/api/v1/tls/certificates/${certificate.id}/revoke`,
      headers: { origin, cookie: viewer.cookie },
      payload: {},
    });
    assert.equal(revokeDenied.statusCode, 403);
    const revokeForeign = await app.inject({
      method: "POST",
      url: `/api/v1/tls/certificates/${certificate.id}/revoke`,
      headers: { origin, cookie: outsider.cookie },
      payload: {},
    });
    assert.equal(revokeForeign.statusCode, 404);
    const revokeUnverified = await app.inject({
      method: "POST",
      url: `/api/v1/tls/certificates/${certificate.id}/revoke`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: {},
    });
    assert.equal(revokeUnverified.statusCode, 502);
    assert.equal(
      (await prisma.tlsCertificate.findUniqueOrThrow({
        where: { id: certificate.id },
        select: { status: true },
      })).status,
      "ISSUED",
      "Revocation must not be persisted without Certificate Authority confirmation",
    );
    const challengeResponse = await app.inject({
      method: "GET",
      url: `/.well-known/acme-challenge/${challengeToken}`,
    });
    assert.equal(challengeResponse.statusCode, 200);
    assert.equal(challengeResponse.body, "tls-challenge-key-authorization");
    await prisma.tlsCertificateChallenge.update({
      where: { id: httpChallenge.id },
      data: { expiresAt: new Date(Date.now() - 1_000) },
    });
    const expiredChallengeResponse = await app.inject({
      method: "GET",
      url: `/.well-known/acme-challenge/${challengeToken}`,
    });
    assert.equal(expiredChallengeResponse.statusCode, 404);

    const zone = await prisma.dnsZone.create({
      data: {
        organizationId: organization.id,
        domain: `m9-${suffix}.example.test`,
        status: "ACTIVE",
      },
    });
    const dnsRecord = await prisma.dnsRecord.create({
      data: {
        zoneId: zone.id,
        name: "_acme-challenge",
        type: "TXT",
        content: "expired-challenge-value",
        ttl: 60,
      },
    });
    const expiredDnsChallenge = await prisma.tlsCertificateChallenge.create({
      data: {
        organizationId: organization.id,
        certificateId: certificate.id,
        orderId: order.id,
        dnsRecordId: dnsRecord.id,
        hostname: "tls.example.test",
        challengeType: "DNS_01",
        status: "PENDING",
        acmeUrl: `https://acme-staging-v02.api.letsencrypt.org/chall/${suffix}`,
        tokenHash: "c".repeat(64),
        keyAuthorizationHash: "d".repeat(64),
        expiresAt: new Date(Date.now() - 1_000),
      },
    });
    const tlsWorker = startTlsCertificateWorker(app, 60_000);
    try {
      await waitForCondition(async () => {
        const [expiredHttp, expiredDns, remainingRecord] = await Promise.all([
          prisma.tlsCertificateChallenge.findUnique({
            where: { id: httpChallenge.id },
            select: { status: true },
          }),
          prisma.tlsCertificateChallenge.findUnique({
            where: { id: expiredDnsChallenge.id },
            select: { status: true },
          }),
          prisma.dnsRecord.findUnique({
            where: { id: dnsRecord.id },
            select: { id: true },
          }),
        ]);
        return expiredHttp?.status === "EXPIRED" &&
          expiredDns?.status === "EXPIRED" &&
          remainingRecord === null;
      }, "Expired HTTP-01/DNS-01 challenges were not cleaned up");
    } finally {
      await tlsWorker.stop();
    }
    const concurrentCertificate = await prisma.tlsCertificate.create({
      data: {
        organizationId: organization.id,
        acmeAccountId: account.id,
        createdById: owner.id,
        primaryHostname: "concurrent.example.test",
        status: "PENDING",
        hostnames: {
          create: {
            hostname: "concurrent.example.test",
            verificationStatus: "VERIFIED",
          },
        },
        renewalJobs: { create: { createdById: owner.id, status: "PENDING" } },
      },
    });
    const recoveryCertificate = await prisma.tlsCertificate.create({
      data: {
        organizationId: organization.id,
        acmeAccountId: account.id,
        createdById: owner.id,
        primaryHostname: "recovery.example.test",
        status: "ISSUING",
        hostnames: {
          create: {
            hostname: "recovery.example.test",
            verificationStatus: "VERIFIED",
          },
        },
        renewalJobs: {
          create: {
            createdById: owner.id,
            status: "RUNNING",
            attemptCount: 1,
            runningAt: new Date(Date.now() - 120_000),
            leaseUntil: new Date(Date.now() - 60_000),
            nextAttemptAt: new Date(Date.now() - 60_000),
          },
        },
      },
    });
    const renewalSource = await prisma.tlsCertificate.create({
      data: {
        organizationId: organization.id,
        acmeAccountId: account.id,
        createdById: owner.id,
        primaryHostname: "renewal.example.test",
        status: "ACTIVE",
        certificatePemCiphertext: Buffer.from("ACTIVE_CERTIFICATE_CIPHERTEXT"),
        certificatePemIv: Buffer.alloc(12, 7),
        certificatePemTag: Buffer.alloc(16, 8),
        privateKeyCiphertext: Buffer.from("ACTIVE_PRIVATE_KEY_CIPHERTEXT"),
        privateKeyIv: Buffer.alloc(12, 9),
        privateKeyTag: Buffer.alloc(16, 10),
        notBefore: new Date(Date.now() - 60_000),
        notAfter: new Date(Date.now() + 30 * 24 * 60 * 60 * 1_000),
        renewAt: new Date(Date.now() - 1_000),
        hostnames: {
          create: {
            hostname: "renewal.example.test",
            verificationStatus: "VERIFIED",
          },
        },
        renewalJobs: {
          create: {
            createdById: owner.id,
            status: "SUCCEEDED",
            nextAttemptAt: new Date(Date.now() - 1_000),
          },
        },
      },
    });
    const workerOne = startTlsCertificateWorker(app, 60_000);
    const workerTwo = startTlsCertificateWorker(app, 60_000);
    try {
      await waitForCondition(async () => {
        const [concurrentJob, recoveryJob, replacement, preservedSource] = await Promise.all([
          prisma.tlsRenewalJob.findFirstOrThrow({
            where: { certificateId: concurrentCertificate.id },
          }),
          prisma.tlsRenewalJob.findFirstOrThrow({
            where: { certificateId: recoveryCertificate.id },
          }),
          prisma.tlsCertificate.findFirst({
            where: { organizationId: organization.id, replacementOfId: renewalSource.id },
            select: { id: true },
          }),
          prisma.tlsCertificate.findUnique({
            where: { id: renewalSource.id },
            select: { status: true, privateKeyCiphertext: true },
          }),
        ]);
        return concurrentJob.status === "RETRY_SCHEDULED" &&
          concurrentJob.attemptCount === 1 &&
          recoveryJob.status === "RETRY_SCHEDULED" &&
          recoveryJob.attemptCount === 2 &&
          replacement !== null &&
          preservedSource?.status === "ACTIVE" &&
          Buffer.from(preservedSource.privateKeyCiphertext ?? []).toString() ===
            "ACTIVE_PRIVATE_KEY_CIPHERTEXT";
      }, "TLS renewal claims, restart recovery, or old-certificate preservation failed");
    } finally {
      await Promise.all([workerOne.stop(), workerTwo.stop()]);
    }
    let lastChallengeStatus = 0;
    for (let attempt = 0; attempt < 29; attempt += 1) {
      lastChallengeStatus = (await app.inject({
        method: "GET",
        url: `/.well-known/acme-challenge/${challengeToken}`,
      })).statusCode;
    }
    assert.equal(lastChallengeStatus, 429);

    const foreignDetail = await app.inject({
      method: "GET",
      url: `/api/v1/tls/certificates/${certificate.id}`,
      headers: { cookie: outsider.cookie },
    });
    assert.equal(foreignDetail.statusCode, 404);
    const history = await app.inject({
      method: "GET",
      url: `/api/v1/tls/certificates/${certificate.id}/history`,
      headers: { cookie: viewer.cookie },
    });
    assert.equal(history.statusCode, 200, history.body);
    assert.ok(history.json<{ items: Array<{ action: string }> }>().items.some(
      (entry) => entry.action === "test_issued",
    ));

    const unauthorizedRenewal = await app.inject({
      method: "PATCH",
      url: `/api/v1/tls/certificates/${certificate.id}/renewal`,
      headers: { origin, cookie: viewer.cookie },
      payload: { renewalDaysBefore: 14 },
    });
    assert.equal(unauthorizedRenewal.statusCode, 403);
    const invalidRenewal = await app.inject({
      method: "PATCH",
      url: `/api/v1/tls/certificates/${certificate.id}/renewal`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: { renewalDaysBefore: 2 },
    });
    assert.equal(invalidRenewal.statusCode, 400);
    const renewal = await app.inject({
      method: "PATCH",
      url: `/api/v1/tls/certificates/${certificate.id}/renewal`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: { renewalDaysBefore: 14 },
    });
    assert.equal(renewal.statusCode, 200, renewal.body);
    assert.equal(
      renewal.json<{ renewal: { renewalDaysBefore: number } }>().renewal.renewalDaysBefore,
      14,
    );
    const replacementDenied = await app.inject({
      method: "POST",
      url: `/api/v1/tls/certificates/${certificate.id}/replace`,
      headers: { origin, cookie: viewer.cookie },
      payload: {},
    });
    assert.equal(replacementDenied.statusCode, 403);
    const replacement = await app.inject({
      method: "POST",
      url: `/api/v1/tls/certificates/${certificate.id}/replace`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: {},
    });
    assert.equal(replacement.statusCode, 202, replacement.body);
    const replacementId = replacement.json<{ certificate: { id: string } }>()
      .certificate.id;
    assert.notEqual(replacementId, certificate.id);
    const list = await app.inject({
      method: "GET",
      url: `/api/v1/tls/certificates?organizationId=${organization.id}`,
      headers: { cookie: viewer.cookie },
    });
    assert.equal(list.statusCode, 200, list.body);
    assert.ok(list.json<{ items: Array<{ id: string }> }>().items.some(
      (entry) => entry.id === replacementId,
    ));

    // Stale expectedUpdatedAt is rejected without overwriting renewal settings.
    const currentCert = await prisma.tlsCertificate.findUniqueOrThrow({
      where: { id: certificate.id },
      select: { renewalDaysBefore: true, updatedAt: true },
    });
    const staleRenewal = await app.inject({
      method: "PATCH",
      url: `/api/v1/tls/certificates/${certificate.id}/renewal`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: {
        renewalDaysBefore: 21,
        expectedUpdatedAt: new Date(currentCert.updatedAt.getTime() + 60_000).toISOString(),
      },
    });
    assert.equal(staleRenewal.statusCode, 409);
    assert.match(staleRenewal.body, /stale_certificate_version/);
    const afterStale = await prisma.tlsCertificate.findUniqueOrThrow({
      where: { id: certificate.id },
      select: { renewalDaysBefore: true },
    });
    assert.equal(afterStale.renewalDaysBefore, currentCert.renewalDaysBefore);

    // Matching expectedUpdatedAt succeeds.
    const freshRenewal = await app.inject({
      method: "PATCH",
      url: `/api/v1/tls/certificates/${certificate.id}/renewal`,
      headers: { origin, cookie: ownerCookieForCsrf },
      payload: {
        renewalDaysBefore: 21,
        expectedUpdatedAt: currentCert.updatedAt.toISOString(),
      },
    });
    assert.equal(freshRenewal.statusCode, 200, freshRenewal.body);
    assert.equal(
      freshRenewal.json<{ renewal: { renewalDaysBefore: number } }>().renewal.renewalDaysBefore,
      21,
    );
  });

  await suite.test("authentication throttling, CORS/CSRF checks and OpenAPI", async () => {
    await prisma.rateLimitBucket.deleteMany();
    const legacyNotFound = await app.inject({
      method: "GET",
      url: "/not-a-route",
    });
    assert.equal(legacyNotFound.statusCode, 404);
    assert.deepEqual(legacyNotFound.json(), { error: "Not found" });
    const apiNotFound = await app.inject({
      method: "GET",
      url: "/api/v1/not-a-route",
    });
    assert.equal(apiNotFound.statusCode, 404);
    assert.equal(
      apiNotFound.json<{ error: { code: string } }>().error.code,
      "not_found",
    );

    const csrfRejected = await app.inject({
      method: "POST",
      url: "/api/v1/auth/logout",
      headers: {
        origin: "https://attacker.example",
        cookie: ownerCookieForCsrf,
      },
    });
    assert.equal(csrfRejected.statusCode, 403);

    for (let attempt = 1; attempt <= 10; attempt += 1) {
      const result = await app.inject({
        method: "POST",
        url: "/api/v1/auth/login",
        headers: { origin },
        payload: { email: "missing@example.test", password: "invalid-password" },
      });
      assert.equal(result.statusCode, 401);
    }
    const limited = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      headers: { origin },
      payload: { email: "missing@example.test", password: "invalid-password" },
    });
    assert.equal(limited.statusCode, 429);
    assert.ok(limited.headers["retry-after"]);

    const live = await app.inject({ method: "GET", url: "/health/live" });
    assert.equal(live.statusCode, 200);
    const ready = await app.inject({ method: "GET", url: "/health/ready" });
    // Readiness also requires the ClamAV attachment scanner, which CI
    // runners do not provide; accept ready, or not_ready naming only
    // the scanner dependency (database must be ready either way).
    if (ready.statusCode === 200) {
      assert.equal(ready.json<{ status: string }>().status, "ready");
    } else {
      assert.equal(ready.statusCode, 503);
      const body = ready.json<{ status: string; dependency?: string }>();
      assert.equal(body.status, "not_ready");
      assert.equal(body.dependency, "attachment_scanner");
    }
    const specification = await app.inject({
      method: "GET",
      url: "/api/v1/openapi.json",
    });
    assert.equal(specification.statusCode, 200);
    assert.ok(
      Object.keys(specification.json<{ paths: Record<string, unknown> }>().paths).includes(
        "/api/v1/auth/register",
      ),
    );
    markServerDraining(app);
    const draining = await app.inject({ method: "GET", url: "/health/ready" });
    assert.equal(draining.statusCode, 503);
    assert.equal(draining.json<{ status: string }>().status, "draining");
  });
});
