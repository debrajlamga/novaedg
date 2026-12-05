import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { createPrismaClient } from "./database.js";
import {
  deriveRateLimitKey,
  evaluateRateLimit,
  PostgresRateLimitStorage,
  type RateLimitIdentity,
  type RateLimitPolicyConfig,
} from "./rate-limit-engine.js";

interface WorkerInput {
  readonly databaseUrl: string;
  readonly policy: RateLimitPolicyConfig;
  readonly identity: RateLimitIdentity;
  readonly secret: string;
  readonly calls: number;
}

function testDatabaseUrl(): string {
  const value = process.env.TEST_DATABASE_URL;
  if (!value) throw new Error("TEST_DATABASE_URL must point to a dedicated local test database");
  const url = new URL(value);
  const database = decodeURIComponent(url.pathname.slice(1));
  if (
    !["localhost", "127.0.0.1"].includes(url.hostname) ||
    !/_test$/.test(database) ||
    database === "novaedge_m2_dev"
  ) {
    throw new Error("Rate-limit integration tests require a local _test database");
  }
  const applicationUrl = process.env.DATABASE_URL;
  if (applicationUrl && decodeURIComponent(new URL(applicationUrl).pathname.slice(1)) === database) {
    throw new Error("TEST_DATABASE_URL must be separate from DATABASE_URL");
  }
  return value;
}

async function workerMain(): Promise<void> {
  const input = JSON.parse(process.argv[2] ?? "") as WorkerInput;
  const database = createPrismaClient(input.databaseUrl);
  try {
    const storage = new PostgresRateLimitStorage(database);
    const results: boolean[] = [];
    for (let index = 0; index < input.calls; index += 1) {
      const decision = await evaluateRateLimit(
        input.policy,
        input.identity,
        input.secret,
        storage,
      );
      results.push(decision?.allowed ?? false);
    }
    process.stdout.write(JSON.stringify(results));
  } finally {
    await database.$disconnect();
  }
}

if (process.env.RATE_LIMIT_STORAGE_WORKER === "1") {
  void workerMain().catch((error: unknown) => {
    process.stderr.write(error instanceof Error ? error.name : "Unknown worker failure");
    process.exitCode = 1;
  });
} else {
  async function runWorker(input: WorkerInput): Promise<boolean[]> {
    return new Promise((resolve, reject) => {
      const child = spawn(
        process.execPath,
        ["--import", "tsx", fileURLToPath(import.meta.url), JSON.stringify(input)],
        {
          cwd: process.cwd(),
          env: { ...process.env, RATE_LIMIT_STORAGE_WORKER: "1" },
          stdio: ["ignore", "pipe", "pipe"],
        },
      );
      let output = "";
      child.stdout.setEncoding("utf8").on("data", (chunk: string) => { output += chunk; });
      child.stderr.resume();
      child.once("error", () => reject(new Error("Rate-limit storage worker failed to start")));
      child.once("close", (code) => {
        if (code !== 0) {
          reject(new Error(`Rate-limit storage worker exited with code ${String(code)}`));
          return;
        }
        try {
          const parsed: unknown = JSON.parse(output);
          if (!Array.isArray(parsed) || !parsed.every((value) => typeof value === "boolean")) {
            throw new Error("invalid worker result");
          }
          resolve(parsed);
        } catch {
          reject(new Error("Rate-limit storage worker returned invalid results"));
        }
      });
    });
  }

  test("PostgreSQL algorithms are atomic across independent workers and preserve bounded tenant state", async () => {
    const databaseUrl = testDatabaseUrl();
    const parsedUrl = new URL(databaseUrl);
    const databaseName = decodeURIComponent(parsedUrl.pathname.slice(1));
    const prisma = createPrismaClient(databaseUrl);
    const secret = "m11-integration-only-secret";
    const organizationId = randomUUID();
    const storageKeys: string[] = [];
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
        WHERE "migration_name" = '20261204100000_m11_rate_limiting'
          AND "finished_at" IS NOT NULL AND "rolled_back_at" IS NULL
      `;
      assert.equal(Number(migration[0]?.applied ?? 0n), 1);
      const indexes = await prisma.$queryRaw<Array<{ indexname: string }>>`
        SELECT "indexname" FROM "pg_indexes"
        WHERE "schemaname" = 'public'
          AND "indexname" IN (
            'RateLimitPolicy_organizationId_enabled_priority_idx',
            'RateLimitEvent_organizationId_policyId_createdAt_idx',
            'RateLimitHit_key_createdAt_idx',
            'RateLimitIdentityKey_policyId_expiresAt_idx',
            'RateLimitTokenBucket_expiresAt_idx'
          )
      `;
      assert.equal(indexes.length, 5);

      await prisma.organization.create({
        data: {
          id: organizationId,
          name: "M11 database integration",
          slug: `m11-${randomUUID()}`,
        },
      });
      organizationCreated = true;

      async function createPolicy(
        algorithm: RateLimitPolicyConfig["algorithm"],
        options: {
          readonly requestLimit?: number;
          readonly windowMs?: number;
          readonly bucketCapacity?: number;
          readonly refillPerSecond?: number;
        },
      ): Promise<RateLimitPolicyConfig> {
        const id = randomUUID();
        const policy: RateLimitPolicyConfig = {
          id,
          organizationId,
          methods: [],
          scopeTypes: ["SOURCE_IP"],
          algorithm,
          action: "BLOCK",
          priority: 1,
          version: 1,
          requestLimit: options.requestLimit ?? null,
          windowMs: options.windowMs ?? null,
          bucketCapacity: options.bucketCapacity ?? null,
          refillPerSecond: options.refillPerSecond ?? null,
        };
        await prisma.rateLimitPolicy.create({
          data: {
            id,
            organizationId,
            scopeTypes: ["SOURCE_IP"],
            algorithm,
            action: "BLOCK",
            enabled: true,
            priority: 1,
            version: 1,
            requestLimit: policy.requestLimit ?? null,
            windowMs: policy.windowMs ?? null,
            bucketCapacity: policy.bucketCapacity ?? null,
            refillPerSecond: policy.refillPerSecond ?? null,
            activationStatus: "ACTIVE",
            activeVersion: 1,
          },
        });
        return policy;
      }

      const requestIdentity: RateLimitIdentity = {
        sourceIp: "192.0.2.55",
        organizationId,
        endpoint: "/integration",
      };
      const slidingPolicy = await createPolicy("SLIDING_WINDOW", {
        requestLimit: 5,
        windowMs: 30_000,
      });
      const slidingKey = deriveRateLimitKey(slidingPolicy, requestIdentity, secret)!.key;
      storageKeys.push(slidingKey);
      const slidingWorkers = await Promise.all(
        [1, 2].map(() => runWorker({
          databaseUrl,
          policy: slidingPolicy,
          identity: requestIdentity,
          secret,
          calls: 12,
        })),
      );
      assert.equal(slidingWorkers.flat().filter(Boolean).length, 5);
      assert.equal(await prisma.rateLimitHit.count({ where: { key: slidingKey } }), 5);
      const opaqueIdentity = await prisma.rateLimitIdentityKey.findUnique({
        where: { key: slidingKey },
        select: { key: true },
      });
      assert.equal(opaqueIdentity?.key, slidingKey);
      assert.notEqual(opaqueIdentity?.key, requestIdentity.sourceIp);

      await prisma.rateLimitHit.updateMany({
        where: { key: slidingKey },
        data: { createdAt: new Date(Date.now() - slidingPolicy.windowMs! - 1_000) },
      });
      const afterWindow = await evaluateRateLimit(
        slidingPolicy,
        requestIdentity,
        secret,
        new PostgresRateLimitStorage(prisma),
      );
      assert.equal(afterWindow?.allowed, true);
      assert.equal(afterWindow?.remaining, 4);

      const bucketPolicy = await createPolicy("TOKEN_BUCKET", {
        bucketCapacity: 5,
        refillPerSecond: 0.0001,
      });
      const bucketKey = deriveRateLimitKey(bucketPolicy, requestIdentity, secret)!.key;
      storageKeys.push(bucketKey);
      const bucketWorkers = await Promise.all(
        [1, 2].map(() => runWorker({
          databaseUrl,
          policy: bucketPolicy,
          identity: requestIdentity,
          secret,
          calls: 12,
        })),
      );
      assert.equal(bucketWorkers.flat().filter(Boolean).length, 5);

      const refillPolicy = await createPolicy("TOKEN_BUCKET", {
        bucketCapacity: 1,
        refillPerSecond: 10,
      });
      const refillKey = deriveRateLimitKey(refillPolicy, requestIdentity, secret)!.key;
      storageKeys.push(refillKey);
      const storage = new PostgresRateLimitStorage(prisma);
      assert.equal((await evaluateRateLimit(refillPolicy, requestIdentity, secret, storage))?.allowed, true);
      const depleted = await evaluateRateLimit(refillPolicy, requestIdentity, secret, storage);
      assert.equal(depleted?.allowed, false);
      assert.ok(depleted && depleted.retryAfterAt.getTime() > Date.now());
      await new Promise((resolve) => setTimeout(resolve, 150));
      assert.equal((await evaluateRateLimit(refillPolicy, requestIdentity, secret, storage))?.allowed, true);

      const cardinalityPolicy = await createPolicy("SLIDING_WINDOW", {
        requestLimit: 1,
        windowMs: 60_000,
      });
      const cardinalityKeys = Array.from({ length: 5_000 }, (_, index) =>
        BigInt(index + 1).toString(16).padStart(64, "0"));
      await prisma.rateLimitIdentityKey.createMany({
        data: cardinalityKeys.map((key) => ({
          key,
          policyId: cardinalityPolicy.id,
          expiresAt: new Date(Date.now() + 60_000),
        })),
      });
      await assert.rejects(
        evaluateRateLimit(
          cardinalityPolicy,
          { ...requestIdentity, sourceIp: "192.0.2.56" },
          secret,
          storage,
        ),
        /rate_limit_identity_capacity_exceeded/,
      );
    } finally {
      if (storageKeys.length > 0) {
        await prisma.rateLimitHit.deleteMany({ where: { key: { in: storageKeys } } });
        await prisma.rateLimitTokenBucket.deleteMany({ where: { key: { in: storageKeys } } });
      }
      if (organizationCreated) {
        await prisma.organization.delete({ where: { id: organizationId } });
      }
      await prisma.$disconnect();
    }
  });
}
