import assert from "node:assert/strict";
import { createHmac, randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { createPrismaClient } from "./database.js";
import {
  PostgresDdosProtectionStorage,
  type DdosDecision,
} from "./ddos-protection.js";
import type { ProxyRouteDdosProtection } from "./proxy-config.js";

interface WorkerInput {
  readonly policy: ProxyRouteDdosProtection;
  readonly sourceIp: string;
  readonly now: string;
  readonly calls: number;
  readonly method?: string;
  readonly userAgent?: string;
  readonly headerNames?: readonly string[];
}

function testDatabaseUrl(): string {
  const value = process.env.TEST_DATABASE_URL;
  if (!value) {
    throw new Error("TEST_DATABASE_URL must point to a dedicated local test database");
  }
  const url = new URL(value);
  const database = decodeURIComponent(url.pathname.slice(1));
  if (
    !["localhost", "127.0.0.1"].includes(url.hostname) ||
    !/_test$/.test(database) ||
    database === "novaedge_m2_dev"
  ) {
    throw new Error("DDoS integration tests require a local _test database");
  }
  const applicationUrl = process.env.DATABASE_URL;
  if (
    applicationUrl &&
    decodeURIComponent(new URL(applicationUrl).pathname.slice(1)) === database
  ) {
    throw new Error("TEST_DATABASE_URL must be separate from DATABASE_URL");
  }
  return value;
}

async function workerMain(): Promise<void> {
  const input = JSON.parse(process.argv[2] ?? "") as WorkerInput;
  const databaseUrl = process.env.TEST_DATABASE_URL;
  if (!databaseUrl) throw new Error("TEST_DATABASE_URL is required in DDoS worker");
  const prisma = createPrismaClient(databaseUrl);
  try {
    const storage = new PostgresDdosProtectionStorage(
      prisma,
      "m12-disposable-integration-identity-secret",
    );
    const counts = { allowed: 0, throttled: 0, blocked: 0 };
    for (let index = 0; index < input.calls; index += 1) {
      const decision = await storage.inspect(input.policy, {
        sourceIp: input.sourceIp,
        normalizedPath: "/reports/export",
        incomingBytes: 128,
        correlationId: randomUUID(),
        ...(input.method ? { method: input.method } : {}),
        ...(input.userAgent ? { userAgent: input.userAgent } : {}),
        ...(input.headerNames ? { headerNames: input.headerNames } : {}),
        now: new Date(input.now),
      });
      if (decision.action === "ALLOW" || decision.action === "LOG") {
        counts.allowed += 1;
      } else if (decision.action === "THROTTLE") {
        counts.throttled += 1;
      } else {
        counts.blocked += 1;
      }
    }
    process.stdout.write(JSON.stringify(counts));
  } finally {
    await prisma.$disconnect();
  }
}

if (process.env.DDOS_STORAGE_WORKER === "1") {
  void workerMain().catch((error: unknown) => {
    const errorName = error instanceof Error ? error.name : "UnknownError";
    const errorCode = typeof error === "object" && error !== null && "code" in error
      ? String(error.code)
      : "no_code";
    const errorMessage = error instanceof Error
      ? error.message.replace(/postgres(?:ql)?:\/\/\S+/gi, "[DB_URL]").slice(0, 180)
      : "Unknown failure";
    process.stderr.write(`${errorName}:${errorCode}:${errorMessage}`);
    process.exitCode = 1;
  });
} else {
  async function runWorker(input: WorkerInput): Promise<{
    readonly allowed: number;
    readonly throttled: number;
    readonly blocked: number;
  }> {
    return new Promise((resolve, reject) => {
      const child = spawn(
        process.execPath,
        ["--import", "tsx", fileURLToPath(import.meta.url), JSON.stringify(input)],
        {
          cwd: process.cwd(),
          env: { ...process.env, DDOS_STORAGE_WORKER: "1" },
          stdio: ["ignore", "pipe", "pipe"],
        },
      );
      let output = "";
      let errorOutput = "";
      child.stdout.setEncoding("utf8").on("data", (chunk: string) => {
        output += chunk;
      });
      child.stderr.setEncoding("utf8").on("data", (chunk: string) => {
        errorOutput += chunk;
      });
      child.once("error", () => reject(new Error("DDoS worker failed to start")));
      child.once("close", (code) => {
        if (code !== 0) {
          reject(new Error(
            `DDoS worker exited with code ${String(code)}: ${errorOutput.slice(0, 200)}`,
          ));
          return;
        }
        try {
          const parsed: unknown = JSON.parse(output);
          if (
            typeof parsed !== "object" ||
            parsed === null ||
            !("allowed" in parsed) ||
            !("throttled" in parsed) ||
            !("blocked" in parsed)
          ) throw new Error("invalid DDoS worker result");
          resolve(parsed as {
            readonly allowed: number;
            readonly throttled: number;
            readonly blocked: number;
          });
        } catch {
          reject(new Error("DDoS worker returned invalid results"));
        }
      });
    });
  }

  test("DDoS counters and temporary mitigations remain atomic across workers", async () => {
    const databaseUrl = testDatabaseUrl();
    const parsedUrl = new URL(databaseUrl);
    const databaseName = decodeURIComponent(parsedUrl.pathname.slice(1));
    const prisma = createPrismaClient(databaseUrl);
    const organizationId = randomUUID();
    const applicationId = randomUUID();
    const policyId = randomUUID();
    const secret = "m12-disposable-integration-identity-secret";
    let organizationCreated = false;
    try {
      await prisma.$connect();
      const databaseIdentity = await prisma.$queryRaw<Array<{
        databaseName: string;
        serverVersion: string;
        systemIdentifier: string;
      }>>`
        SELECT current_database() AS "databaseName",
          current_setting('server_version') AS "serverVersion",
          (SELECT system_identifier::text FROM pg_control_system()) AS "systemIdentifier"
      `;
      assert.equal(databaseIdentity[0]?.databaseName, databaseName);
      assert.notEqual(databaseIdentity[0]?.databaseName, "novaedge_m2_dev");
      assert.ok(databaseIdentity[0]?.systemIdentifier);
      console.log(
        `Verified disposable PostgreSQL ${parsedUrl.hostname}:${parsedUrl.port}/${databaseName}; version=${databaseIdentity[0]?.serverVersion}; system_identifier=${databaseIdentity[0]?.systemIdentifier}`,
      );
      const migration = await prisma.$queryRaw<Array<{ applied: bigint }>>`
        SELECT COUNT(*)::bigint AS "applied"
        FROM "_prisma_migrations"
        WHERE "migration_name" = '20261205090000_m12_ddos_protection'
          AND "finished_at" IS NOT NULL AND "rolled_back_at" IS NULL
      `;
      assert.equal(Number(migration[0]?.applied ?? 0n), 1);
      const m121Migration = await prisma.$queryRaw<Array<{ applied: bigint }>>`
        SELECT COUNT(*)::bigint AS "applied"
        FROM "_prisma_migrations"
        WHERE "migration_name" = '20261205100000_m121_ddos_detection'
          AND "finished_at" IS NOT NULL AND "rolled_back_at" IS NULL
      `;
      assert.equal(Number(m121Migration[0]?.applied ?? 0n), 1);
      const indexes = await prisma.$queryRaw<Array<{ indexname: string }>>`
        SELECT "indexname" FROM "pg_indexes"
        WHERE "schemaname" = 'public'
          AND "indexname" IN (
            'DdosProtectionPolicy_organizationId_proxyApplicationId_status_idx',
            'DdosProtectionEvent_organizationId_proxyApplicationId_firstSeenAt_idx',
            'DdosMitigation_policyId_expiresAt_idx',
            'DdosTrafficBucket_policyId_bucketAt_idx'
          )
      `;
      assert.equal(indexes.length, 4);

      await prisma.organization.create({
        data: {
          id: organizationId,
          name: "M12 disposable integration",
          slug: `m12-${randomUUID()}`,
        },
      });
      organizationCreated = true;
      await prisma.proxyApplication.create({
        data: {
          id: applicationId,
          organizationId,
          name: "DDoS integration",
          slug: `ddos-${randomUUID()}`,
        },
      });
      const policyRecord = await prisma.ddosProtectionPolicy.create({
        data: {
          id: policyId,
          organizationId,
          proxyApplicationId: applicationId,
          hostname: "ddos-integration.example.test",
          enabled: true,
          windowMs: 10_000,
          requestThreshold: 10,
          expensiveRequestThreshold: 10,
          expensiveEndpointPrefixes: ["/reports/export"],
          baselineMultiplier: 3,
          mitigationAction: "THROTTLE",
          mitigationDurationSeconds: 30,
          status: "ACTIVE",
        },
      });
      const policy: ProxyRouteDdosProtection = {
        id: policyRecord.id,
        organizationId,
        proxyApplicationId: applicationId,
        hostname: policyRecord.hostname,
        enabled: true,
        emergencyMode: false,
        sensitivity: "STANDARD",
        windowMs: 10_000,
        requestThreshold: 10,
        expensiveRequestThreshold: 10,
        expensiveEndpointPrefixes: ["/reports/export"],
        baselineMultiplier: 3,
        mitigationAction: "THROTTLE",
        mitigationDurationSeconds: 30,
        maxInflightOriginRequests: 20,
        version: 1,
      };
      const now = new Date();
      const workers = await Promise.all(
        [0, 1].map(() => runWorker({
          policy,
          sourceIp: "198.51.100.44",
          now: now.toISOString(),
          calls: 12,
        })),
      );
      const counts = workers.reduce(
        (total, worker) => ({
          allowed: total.allowed + worker.allowed,
          throttled: total.throttled + worker.throttled,
          blocked: total.blocked + worker.blocked,
        }),
        { allowed: 0, throttled: 0, blocked: 0 },
      );
      assert.deepEqual(counts, { allowed: 9, throttled: 15, blocked: 0 });

      const bucketAt = new Date(Math.floor(now.getTime() / 10_000) * 10_000);
      const bucket = await prisma.ddosTrafficBucket.findUniqueOrThrow({
        where: { policyId_bucketAt: { policyId, bucketAt } },
      });
      assert.equal(bucket.requestCount, 24n);
      assert.equal(bucket.incomingBytes, 24n * 128n);
      assert.equal(bucket.expensiveRequestCount, 24n);
      const mitigation = await prisma.ddosMitigation.findFirstOrThrow({
        where: { policyId, hostname: policy.hostname },
      });
      assert.notEqual(mitigation.sourceKey, "198.51.100.44");
      assert.equal(mitigation.action, "THROTTLE");
      const events = await prisma.ddosProtectionEvent.findMany({
        where: { organizationId, proxyApplicationId: applicationId },
      });
      assert.equal(events.length, 2);
      assert.ok(events.some((event) => event.category === "EXPENSIVE_ENDPOINT_FLOOD"));
      assert.ok(events.some((event) => event.category === "MITIGATION_ACTIVE"));
      assert.equal(
        JSON.stringify(events, (_key, value: unknown) =>
          typeof value === "bigint" ? value.toString() : value,
        ).includes("198.51.100.44"),
        false,
        "persisted DDoS telemetry must not expose source addresses",
      );
      const overloadedOriginId = randomUUID();
      await new PostgresDdosProtectionStorage(prisma, secret).recordOriginOverload(
        policy,
        {
          originId: overloadedOriginId,
          correlationId: randomUUID(),
          now,
        },
      );
      const originEvent = await prisma.ddosProtectionEvent.findFirstOrThrow({
        where: {
          policyId,
          category: "ORIGIN_OVERLOAD",
          originId: overloadedOriginId,
        },
      });
      assert.equal(originEvent.action, "THROTTLE");
      assert.equal(originEvent.confidence, 100);

      const afterExpiry = await new PostgresDdosProtectionStorage(prisma, secret).inspect(
        policy,
        {
          sourceIp: "198.51.100.44",
          normalizedPath: "/reports/export",
          incomingBytes: 64,
          correlationId: randomUUID(),
          now: new Date(now.getTime() + 31_000),
        },
      );
      assert.equal(afterExpiry.action, "ALLOW");

      const emergencyId = randomUUID();
      const emergencyRecord = await prisma.ddosProtectionPolicy.create({
        data: {
          id: emergencyId,
          organizationId,
          proxyApplicationId: applicationId,
          hostname: "emergency.example.test",
          enabled: true,
          emergencyMode: true,
          windowMs: 10_000,
          requestThreshold: 20,
          expensiveRequestThreshold: 20,
          mitigationAction: "LOG",
          mitigationDurationSeconds: 30,
          status: "ACTIVE",
        },
      });
      const emergencyPolicy: ProxyRouteDdosProtection = {
        ...policy,
        id: emergencyRecord.id,
        hostname: emergencyRecord.hostname,
        emergencyMode: true,
        requestThreshold: 20,
        expensiveRequestThreshold: 20,
        expensiveEndpointPrefixes: [],
        mitigationAction: "LOG",
        version: 1,
      };
      const emergencyNow = new Date(now.getTime() + 120_000);
      const emergencyDecisions = [];
      const emergencyStorage = new PostgresDdosProtectionStorage(prisma, secret);
      for (let index = 0; index < 10; index += 1) {
        emergencyDecisions.push(await emergencyStorage.inspect(emergencyPolicy, {
          sourceIp: "198.51.100.45",
          normalizedPath: "/",
          incomingBytes: 64,
          correlationId: randomUUID(),
          now: emergencyNow,
        }));
      }
      assert.equal(emergencyDecisions[9]?.action, "BLOCK");
      assert.equal(
        (await prisma.ddosMitigation.findFirstOrThrow({
          where: { policyId: emergencyId },
        })).action,
        "BLOCK",
      );

      const signatureId = randomUUID();
      const signatureRecord = await prisma.ddosProtectionPolicy.create({
        data: {
          id: signatureId,
          organizationId,
          proxyApplicationId: applicationId,
          hostname: "signature.example.test",
          enabled: true,
          requestThreshold: 10_000,
          expensiveRequestThreshold: 10_000,
          suspiciousUserAgentPatterns: ["scanner-test"],
          suspiciousHeaderNames: ["x-rewrite-url"],
          mitigationAction: "LOG",
          status: "ACTIVE",
        },
      });
      const signaturePolicy: ProxyRouteDdosProtection = {
        ...policy,
        id: signatureRecord.id,
        hostname: signatureRecord.hostname,
        version: 1,
        requestThreshold: 10_000,
        expensiveRequestThreshold: 10_000,
        suspiciousUserAgentPatterns: signatureRecord.suspiciousUserAgentPatterns,
        suspiciousHeaderNames: signatureRecord.suspiciousHeaderNames,
        mitigationAction: "LOG",
      };
      const signatureStorage = new PostgresDdosProtectionStorage(prisma, secret);
      const signatureNow = new Date(now.getTime() + 240_000);
      const userAgentDecision = await signatureStorage.inspect(signaturePolicy, {
        sourceIp: "198.51.100.46",
        normalizedPath: "/",
        incomingBytes: 0,
        correlationId: randomUUID(),
        userAgent: "scanner-test/1.0",
        method: "GET",
        now: signatureNow,
      });
      const headerDecision = await signatureStorage.inspect(signaturePolicy, {
        sourceIp: "198.51.100.47",
        normalizedPath: "/",
        incomingBytes: 0,
        correlationId: randomUUID(),
        headerNames: ["host", "x-rewrite-url"],
        method: "GET",
        now: signatureNow,
      });
      const ordinaryTrafficDecision = await signatureStorage.inspect(signaturePolicy, {
        sourceIp: "198.51.100.48",
        normalizedPath: "/",
        incomingBytes: 0,
        correlationId: randomUUID(),
        userAgent: "Mozilla/5.0 (local acceptance)",
        headerNames: ["host", "accept", "accept-language"],
        method: "GET",
        now: signatureNow,
      });
      assert.equal(userAgentDecision.category, "SUSPICIOUS_USER_AGENT");
      assert.equal(userAgentDecision.action, "LOG");
      assert.equal(headerDecision.category, "SUSPICIOUS_HEADERS");
      assert.equal(headerDecision.action, "LOG");
      assert.equal(ordinaryTrafficDecision.action, "ALLOW");
      assert.equal(ordinaryTrafficDecision.category, undefined);
      const signatureEvents = await prisma.ddosProtectionEvent.findMany({
        where: { policyId: signatureId },
      });
      assert.deepEqual(
        signatureEvents.map((event) => event.category).sort(),
        ["SUSPICIOUS_HEADERS", "SUSPICIOUS_USER_AGENT"],
      );
      assert.equal(
        JSON.stringify(signatureEvents, (_key, value: unknown) =>
          typeof value === "bigint" ? value.toString() : value,
        ).includes("scanner-test"),
        false,
        "raw User-Agent values must not be persisted",
      );
      assert.equal(
        JSON.stringify(signatureEvents, (_key, value: unknown) =>
          typeof value === "bigint" ? value.toString() : value,
        ).includes("x-rewrite-url"),
        false,
        "raw header names must not be persisted",
      );

      const methodId = randomUUID();
      const methodRecord = await prisma.ddosProtectionPolicy.create({
        data: {
          id: methodId,
          organizationId,
          proxyApplicationId: applicationId,
          hostname: "method.example.test",
          enabled: true,
          windowMs: 10_000,
          requestThreshold: 10_000,
          expensiveRequestThreshold: 10_000,
          baselineLearningWindows: 1,
          baselineMinimumRequests: 10,
          methodDeviationPercent: 40,
          sourceConcentrationMinimumRequests: 100,
          mitigationAction: "LOG",
          status: "ACTIVE",
        },
      });
      const methodPolicy: ProxyRouteDdosProtection = {
        ...policy,
        id: methodRecord.id,
        hostname: methodRecord.hostname,
        version: 1,
        windowMs: 10_000,
        requestThreshold: 10_000,
        expensiveRequestThreshold: 10_000,
        baselineLearningWindows: 1,
        baselineMinimumRequests: 10,
        methodDeviationPercent: 40,
        sourceConcentrationMinimumRequests: 100,
        mitigationAction: "LOG",
      };
      const methodNow = new Date(Math.ceil((now.getTime() + 360_000) / 10_000) * 10_000);
      const methodBaselineAt = new Date(
        Math.floor((methodNow.getTime() - 15_000) / 10_000) * 10_000,
      );
      await prisma.ddosTrafficBucket.create({
        data: {
          policyId: methodId,
          bucketAt: methodBaselineAt,
          requestCount: 100n,
          getRequests: 100n,
        },
      });
      const methodStorage = new PostgresDdosProtectionStorage(prisma, secret);
      let methodDecision: DdosDecision = { action: "ALLOW" };
      for (let index = 0; index < 20; index += 1) {
        const decision = await methodStorage.inspect(methodPolicy, {
          sourceIp: "198.51.100.48",
          normalizedPath: "/",
          incomingBytes: 0,
          correlationId: randomUUID(),
          method: "POST",
          now: methodNow,
        });
        if (decision.category) methodDecision = decision;
      }
      assert.equal(methodDecision.category, "ABNORMAL_METHOD_DISTRIBUTION");
      const methodEvent = await prisma.ddosProtectionEvent.findFirstOrThrow({
        where: { policyId: methodId, category: "ABNORMAL_METHOD_DISTRIBUTION" },
      });
      assert.ok(methodEvent.observedSharePercent);

      const concentrationId = randomUUID();
      const concentrationRecord = await prisma.ddosProtectionPolicy.create({
        data: {
          id: concentrationId,
          organizationId,
          proxyApplicationId: applicationId,
          hostname: "concentration.example.test",
          enabled: true,
          requestThreshold: 10_000,
          expensiveRequestThreshold: 10_000,
          baselineLearningWindows: 1,
          baselineMinimumRequests: 50,
          sourceConcentrationPercent: 80,
          sourceConcentrationDeviationPercent: 25,
          sourceConcentrationMinimumRequests: 20,
          mitigationAction: "BLOCK",
          status: "ACTIVE",
        },
      });
      const concentrationPolicy: ProxyRouteDdosProtection = {
        ...policy,
        id: concentrationRecord.id,
        hostname: concentrationRecord.hostname,
        version: 1,
        requestThreshold: 10_000,
        expensiveRequestThreshold: 10_000,
        baselineLearningWindows: 1,
        baselineMinimumRequests: 50,
        sourceConcentrationPercent: 80,
        sourceConcentrationDeviationPercent: 25,
        sourceConcentrationMinimumRequests: 20,
        mitigationAction: "BLOCK",
      };
      const concentrationNow = new Date(methodNow.getTime() + 120_000);
      await prisma.ddosTrafficBucket.create({
        data: {
          policyId: concentrationId,
          bucketAt: new Date(concentrationNow.getTime() - 20_000),
          requestCount: 100n,
          getRequests: 100n,
          sourceSketch: Object.fromEntries(
            Array.from({ length: 10 }, (_value, index) => [String(index), 10]),
          ),
        },
      });
      let concentrationDecision: DdosDecision = { action: "ALLOW" };
      for (let index = 0; index < 20; index += 1) {
        const decision = await new PostgresDdosProtectionStorage(prisma, secret).inspect(
          concentrationPolicy,
          {
            sourceIp: "198.51.100.49",
            normalizedPath: "/",
            incomingBytes: 0,
            correlationId: randomUUID(),
            method: "GET",
            now: concentrationNow,
          },
        );
        if (decision.category) concentrationDecision = decision;
      }
      assert.equal(concentrationDecision.category, "SOURCE_CONCENTRATION");
      assert.equal(concentrationDecision.action, "LOG");
      assert.equal(
        await prisma.ddosMitigation.count({ where: { policyId: concentrationId } }),
        0,
        "approximate source concentration must not block or throttle identities",
      );

      const stableSourceId = randomUUID();
      const stableSourceRecord = await prisma.ddosProtectionPolicy.create({
        data: {
          id: stableSourceId,
          organizationId,
          proxyApplicationId: applicationId,
          hostname: "stable-source.example.test",
          enabled: true,
          windowMs: 10_000,
          requestThreshold: 10_000,
          expensiveRequestThreshold: 10_000,
          baselineLearningWindows: 1,
          baselineMinimumRequests: 20,
          sourceConcentrationPercent: 80,
          sourceConcentrationDeviationPercent: 25,
          sourceConcentrationMinimumRequests: 20,
          mitigationAction: "BLOCK",
          status: "ACTIVE",
        },
      });
      const stableSourcePolicy: ProxyRouteDdosProtection = {
        ...policy,
        id: stableSourceRecord.id,
        hostname: stableSourceRecord.hostname,
        version: 1,
        windowMs: 10_000,
        requestThreshold: 10_000,
        expensiveRequestThreshold: 10_000,
        baselineLearningWindows: 1,
        baselineMinimumRequests: 20,
        sourceConcentrationPercent: 80,
        sourceConcentrationDeviationPercent: 25,
        sourceConcentrationMinimumRequests: 20,
        mitigationAction: "BLOCK",
      };
      const stableNow = new Date(
        Math.ceil((now.getTime() + 480_000) / 10_000) * 10_000,
      );
      const stableSourceIp = "198.51.100.51";
      const stableSourceKey = createHmac("sha256", secret)
        .update("novaedge:ddos:v1\0")
        .update(organizationId)
        .update("\0")
        .update(stableSourceId)
        .update("\0")
        .update(stableSourceIp)
        .digest("hex");
      const stableSourceSlot =
        Number.parseInt(stableSourceKey.slice(0, 4), 16) % 256;
      await prisma.ddosTrafficBucket.create({
        data: {
          policyId: stableSourceId,
          bucketAt: new Date(stableNow.getTime() - 20_000),
          requestCount: 100n,
          getRequests: 100n,
          sourceSketch: { [String(stableSourceSlot)]: 100 },
        },
      });
      let stableSourceDecision: DdosDecision = { action: "ALLOW" };
      for (let index = 0; index < 20; index += 1) {
        const decision = await new PostgresDdosProtectionStorage(prisma, secret).inspect(
          stableSourcePolicy,
          {
            sourceIp: stableSourceIp,
            normalizedPath: "/",
            incomingBytes: 0,
            correlationId: randomUUID(),
            method: "GET",
            now: stableNow,
          },
        );
        if (decision.category) stableSourceDecision = decision;
      }
      assert.equal(
        stableSourceDecision.category,
        undefined,
        "stable single-source traffic matching baseline must not trigger concentration",
      );
      assert.equal(
        await prisma.ddosProtectionEvent.count({
          where: { policyId: stableSourceId, category: "SOURCE_CONCENTRATION" },
        }),
        0,
      );

      const recoveryId = randomUUID();
      const recoveryRecord = await prisma.ddosProtectionPolicy.create({
        data: {
          id: recoveryId,
          organizationId,
          proxyApplicationId: applicationId,
          hostname: "baseline-recovery.example.test",
          enabled: true,
          windowMs: 10_000,
          requestThreshold: 10,
          expensiveRequestThreshold: 10_000,
          baselineLearningWindows: 1,
          baselineMinimumRequests: 10,
          sourceConcentrationMinimumRequests: 500,
          mitigationAction: "LOG",
          status: "ACTIVE",
        },
      });
      const recoveryPolicy: ProxyRouteDdosProtection = {
        ...policy,
        id: recoveryRecord.id,
        hostname: recoveryRecord.hostname,
        version: 1,
        windowMs: 10_000,
        requestThreshold: 10,
        expensiveRequestThreshold: 10_000,
        baselineLearningWindows: 1,
        baselineMinimumRequests: 10,
        sourceConcentrationMinimumRequests: 500,
        mitigationAction: "LOG",
      };
      const recoveryNow = new Date(
        Math.ceil((now.getTime() + 600_000) / 10_000) * 10_000,
      );
      const recoveryStorage = new PostgresDdosProtectionStorage(prisma, secret);
      let attackDecision: DdosDecision = { action: "ALLOW" };
      for (let index = 0; index < 10; index += 1) {
        const decision = await recoveryStorage.inspect(recoveryPolicy, {
          sourceIp: "198.51.100.52",
          normalizedPath: "/",
          incomingBytes: 0,
          correlationId: randomUUID(),
          method: "GET",
          now: recoveryNow,
        });
        if (decision.category) attackDecision = decision;
      }
      assert.equal(attackDecision.category, "HTTP_FLOOD");
      let recoveredDecision: DdosDecision = { action: "ALLOW" };
      for (let index = 0; index < 10; index += 1) {
        const decision = await recoveryStorage.inspect(recoveryPolicy, {
          sourceIp: "198.51.100.52",
          normalizedPath: "/",
          incomingBytes: 0,
          correlationId: randomUUID(),
          method: "GET",
          now: new Date(recoveryNow.getTime() + 20_000),
        });
        if (decision.category) recoveredDecision = decision;
      }
      assert.equal(recoveredDecision.category, "HTTP_FLOOD");
      assert.equal(
        recoveredDecision.baselineRequests,
        0,
        "a prior flagged traffic window must not poison the learned baseline",
      );

      const slowId = randomUUID();
      const slowRecord = await prisma.ddosProtectionPolicy.create({
        data: {
          id: slowId,
          organizationId,
          proxyApplicationId: applicationId,
          hostname: "slow.example.test",
          enabled: true,
          requestThreshold: 10_000,
          expensiveRequestThreshold: 10_000,
          slowRequestTimeoutMs: 1_000,
          mitigationAction: "THROTTLE",
          mitigationDurationSeconds: 30,
          status: "ACTIVE",
        },
      });
      const slowPolicy: ProxyRouteDdosProtection = {
        ...policy,
        id: slowRecord.id,
        hostname: slowRecord.hostname,
        version: 1,
        requestThreshold: 10_000,
        expensiveRequestThreshold: 10_000,
        mitigationAction: "THROTTLE",
        mitigationDurationSeconds: 30,
      };
      const slowDecision = await new PostgresDdosProtectionStorage(prisma, secret)
        .recordSlowRequest(slowPolicy, {
          sourceIp: "198.51.100.50",
          correlationId: randomUUID(),
          durationMs: 1_234,
          now: new Date(methodNow.getTime() + 240_000),
        });
      assert.equal(slowDecision.category, "SLOW_REQUEST");
      assert.equal(slowDecision.action, "THROTTLE");
      const slowEvent = await prisma.ddosProtectionEvent.findFirstOrThrow({
        where: { policyId: slowId, category: "SLOW_REQUEST" },
      });
      assert.equal(slowEvent.observedDurationMs, 1_234);
      const slowMitigation = await prisma.ddosMitigation.findFirstOrThrow({
        where: { policyId: slowId },
      });
      assert.equal(slowMitigation.action, "THROTTLE");
      assert.match(slowMitigation.sourceKey, /^[a-f0-9]{64}$/);
      assert.notEqual(slowMitigation.sourceKey, "198.51.100.50");
    } finally {
      if (organizationCreated) {
        await prisma.organization.deleteMany({ where: { id: organizationId } });
      }
      await prisma.$disconnect();
    }
  });
}
