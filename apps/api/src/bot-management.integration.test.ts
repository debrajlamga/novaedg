import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { createPrismaClient } from "./database.js";
import {
  BotManagementEngine,
  PostgresBotManagementStorage,
  type BotManagementPolicyRuntime,
} from "./bot-management.js";

function testDatabaseUrl(): string {
  const value = process.env.TEST_DATABASE_URL;
  if (!value) {
    throw new Error("TEST_DATABASE_URL must point to a dedicated local test database");
  }
  const url = new URL(value);
  const database = decodeURIComponent(url.pathname.slice(1));
  if (
    !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) ||
    !/_test$/.test(database) ||
    database === "novaedge_m2_dev"
  ) {
    throw new Error("Bot integration tests require a local _test database");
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

test("PostgreSQL bot behavior, events and mitigations are bounded and privacy-safe", async () => {
  const databaseUrl = testDatabaseUrl();
  const parsedUrl = new URL(databaseUrl);
  const databaseName = decodeURIComponent(parsedUrl.pathname.slice(1));
  const prisma = createPrismaClient(databaseUrl);
  const organizationId = randomUUID();
  const applicationId = randomUUID();
  const policyId = randomUUID();
  let organizationCreated = false;
  try {
    await prisma.$connect();
    const identity = await prisma.$queryRaw<Array<{
      databaseName: string;
      serverVersion: string;
      systemIdentifier: string;
    }>>`
      SELECT current_database() AS "databaseName",
        current_setting('server_version') AS "serverVersion",
        (SELECT system_identifier::text FROM pg_control_system()) AS "systemIdentifier"
    `;
    assert.equal(identity[0]?.databaseName, databaseName);
    assert.notEqual(identity[0]?.databaseName, "novaedge_m2_dev");
    assert.ok(identity[0]?.systemIdentifier);
    console.log(
      `Verified disposable PostgreSQL ${parsedUrl.hostname}:${parsedUrl.port}/${databaseName}; version=${identity[0]?.serverVersion}; system_identifier=${identity[0]?.systemIdentifier}`,
    );
    const migration = await prisma.$queryRaw<Array<{ applied: bigint }>>`
      SELECT COUNT(*)::bigint AS "applied"
      FROM "_prisma_migrations"
      WHERE "migration_name" = '20261205110000_m13_bot_management'
        AND "finished_at" IS NOT NULL AND "rolled_back_at" IS NULL
    `;
    assert.equal(Number(migration[0]?.applied ?? 0n), 1);
    const burstMigration = await prisma.$queryRaw<Array<{ applied: bigint }>>`
      SELECT COUNT(*)::bigint AS "applied"
      FROM "_prisma_migrations"
      WHERE "migration_name" = '20261205120000_m13_bot_burst_detection'
        AND "finished_at" IS NOT NULL AND "rolled_back_at" IS NULL
    `;
    assert.equal(Number(burstMigration[0]?.applied ?? 0n), 1);
    await prisma.organization.create({
      data: {
        id: organizationId,
        name: "M13 disposable integration",
        slug: `m13-${randomUUID()}`,
      },
    });
    organizationCreated = true;
    await prisma.proxyApplication.create({
      data: {
        id: applicationId,
        organizationId,
        name: "M13 disposable bot application",
        slug: `m13-bot-${randomUUID()}`,
      },
    });
    await prisma.botManagementPolicy.create({
      data: {
        id: policyId,
        organizationId,
        proxyApplicationId: applicationId,
        hostname: "bot-integration.example.test",
        enabled: true,
        defaultAction: "LOG",
        frequencyLimit: 16,
        burstIntervalMs: 100,
        mitigationSeconds: 60,
        rules: [{
          id: "suspicious-block",
          priority: 10,
          classification: "SUSPICIOUS_AUTOMATION",
          action: "BLOCK",
        }],
      },
    });

    const policy: BotManagementPolicyRuntime = {
      id: policyId,
      organizationId,
      proxyApplicationId: applicationId,
      hostname: "bot-integration.example.test",
      enabled: true,
      defaultAction: "LOG",
      frequencyLimit: 16,
      burstIntervalMs: 100,
      mitigationSeconds: 60,
      version: 1,
      rules: [{
        id: "suspicious-block",
        priority: 10,
        classification: "SUSPICIOUS_AUTOMATION",
        action: "BLOCK",
      }],
    };
    const storage = new PostgresBotManagementStorage(prisma);
    const engine = new BotManagementEngine(
      storage,
      "m13-disposable-integration-identity-secret",
    );
    const now = new Date();
    const observation = {
      sourceIp: "203.0.113.8",
      hostname: "bot-integration.example.test",
      method: "GET",
      normalizedPath: "/api/reports",
      userAgent: "curl/8.1.0",
      accept: "application/json",
      acceptLanguage: "",
      secFetchDest: "",
      secFetchMode: "",
      secFetchSite: "",
      secChUa: "",
      hasCookie: false,
      hasReferer: false,
      correlationId: randomUUID(),
      now,
    };
    const decisions = [];
    for (let index = 0; index < 24; index += 1) {
      decisions.push(await engine.inspect(policy, {
        ...observation,
        correlationId: randomUUID(),
      }));
    }
    assert.ok(decisions.some((decision) => decision.action === "BLOCK"));
    const sourceKey = decisions[0]?.sourceKey;
    const bucketAt = decisions[0]?.bucketAt;
    assert.ok(sourceKey);
    assert.ok(bucketAt);
    const bucket = await prisma.botBehaviorBucket.findUniqueOrThrow({
      where: {
        policyId_sourceKey_bucketAt: { policyId, sourceKey, bucketAt },
      },
    });
    assert.ok(bucket.requestCount >= 5 && bucket.requestCount <= 24);
    assert.equal(bucket.apiRequests, bucket.requestCount);
    assert.ok(bucket.rapidRequests > 0);
    assert.ok(bucket.lastEndpointKey);
    assert.equal(bucket.lastEndpointKey.length, 64);
    assert.equal(bucket.sourceKey.includes("203.0.113.8"), false);
    const events = await prisma.botManagementEvent.findMany({
      where: { policyId },
    });
    assert.equal(events.length, 2, "events aggregate separately by decision action");
    assert.ok(events.some((event) => event.requestCount > 1n));
    const serializedEvents = JSON.stringify(events, (_key, value: unknown) =>
      typeof value === "bigint" ? value.toString() : value,
    );
    assert.equal(serializedEvents.includes("203.0.113.8"), false);
    assert.equal(serializedEvents.includes("curl/8.1.0"), false);
    const activeMitigation = await storage.findMitigation(
      policy,
      observation.hostname,
      sourceKey,
      now,
    );
    assert.deepEqual(activeMitigation, {
      classification: "SUSPICIOUS_AUTOMATION",
      action: "BLOCK",
    });
    assert.equal(
      await storage.findMitigation(
        policy,
        observation.hostname,
        sourceKey,
        new Date(now.getTime() + 61_000),
      ),
      null,
    );
  } finally {
    if (organizationCreated) {
      await prisma.botManagementEvent.deleteMany({ where: { policyId } });
      await prisma.botMitigation.deleteMany({ where: { policyId } });
      await prisma.botBehaviorBucket.deleteMany({ where: { policyId } });
      await prisma.botManagementPolicyVersion.deleteMany({ where: { policyId } });
      await prisma.botManagementPolicy.deleteMany({ where: { id: policyId } });
      await prisma.proxyApplication.deleteMany({ where: { id: applicationId } });
      await prisma.organization.deleteMany({ where: { id: organizationId } });
    }
    await prisma.$disconnect();
  }
});
