import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { createAppServer } from "./app.js";
import { readConfig } from "./config.js";
import { createEdgeCredential } from "./edge-network.js";
import { createPrismaClient } from "./database.js";
import { ACCESS_COOKIE, digestToken } from "./security.js";
import {
  getTestDatabaseUrl,
  verifyTestDatabaseIdentity,
} from "./test-database-safety.js";

test("edge node lifecycle, heartbeat and regional routing use guarded isolated state", async () => {
  const databaseUrl = getTestDatabaseUrl();
  const prisma = createPrismaClient(databaseUrl);
  const organizationId = randomUUID();
  const otherOrganizationId = randomUUID();
  const userId = randomUUID();
  const familyId = randomUUID();
  let app: ReturnType<typeof createAppServer> | undefined;
  try {
    await prisma.$connect();
    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    await prisma.organization.create({ data: { id: organizationId, name: "M26 edge", slug: `m26-${randomUUID().slice(0, 8)}` } });
    await prisma.organization.create({ data: { id: otherOrganizationId, name: "M26 other", slug: `m26b-${randomUUID().slice(0, 8)}` } });
    await prisma.user.create({ data: { id: userId, email: `m26-${randomUUID().slice(0, 8)}@example.test`, passwordHash: "integration-test-only" } });
    await prisma.organizationMember.create({ data: { organizationId, userId, role: "OWNER" } });
    await prisma.refreshToken.create({
      data: {
        userId,
        familyId,
        tokenHash: digestToken(randomUUID()),
        expiresAt: new Date(Date.now() + 60_000),
      },
    });

    const region = await prisma.edgeRegion.create({
      data: {
        organizationId,
        code: "IN-SOUTH",
        displayName: "India South",
        locationDescription: "Operator-provided location label; not geolocation proof",
        status: "ACTIVE",
        priority: 100,
        weight: 70,
      },
    });
    const expiresAt = new Date(Date.now() + 86_400_000);
    const node = await prisma.edgeNode.create({
      data: {
        organizationId,
        regionId: region.id,
        name: `edge-${randomUUID().slice(0, 8)}`,
        softwareVersion: "1.0.0",
        compatibilityVersion: 1,
        status: "REGISTERED",
        credentialExpiresAt: expiresAt,
      },
    });
    const issued = createEdgeCredential(node.id);
    await prisma.edgeNodeCredential.create({
      data: { nodeId: node.id, tokenHash: issued.tokenHash, expiresAt },
    });

    const config = readConfig({
      ...process.env,
      NODE_ENV: "test",
      EMAIL_VERIFICATION_REQUIRED: "false",
      DATABASE_URL: databaseUrl,
      JWT_SECRET: "m26-test-jwt-secret-that-is-at-least-32-bytes",
      CORS_ORIGINS: "http://localhost:3000",
      DNS_RESOLVERS: "127.0.0.1",
      DOMAIN_VERIFICATION_RESOLVERS: "127.0.0.1",
      DNS_LOOKUP_TIMEOUT_MS: "100",
      DNSSEC_MASTER_KEY: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      CERTIFICATE_MASTER_KEY: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    });
    app = createAppServer(config, prisma);
    await app.ready();
    const sessionCookie = app.jwt.sign(
      { sub: userId, sid: familyId, tokenType: "access" },
      { expiresIn: "1m" },
    );
    const headers = { cookie: `${ACCESS_COOKIE}=${sessionCookie}`, origin: "http://localhost:3000" };

    const invalidHeartbeat = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/edge/nodes/${node.id}/heartbeat`,
      headers: { authorization: "Bearer edge_invalid", origin: "http://localhost:3000" },
      payload: { softwareVersion: "1.0.0" },
    });
    assert.equal(invalidHeartbeat.statusCode, 401);

    const heartbeat = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/edge/nodes/${node.id}/heartbeat`,
      headers: { authorization: `Bearer ${issued.credential}`, origin: "http://localhost:3000" },
      payload: { softwareVersion: "1.0.0", requestCount: 12, errorCount: 0 },
    });
    assert.equal(heartbeat.statusCode, 200);

    const routing = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${organizationId}/edge/routing/decide`,
      headers,
      payload: { seed: "regional-request-123", heartbeatTimeoutMs: 60_000 },
    });
    assert.equal(routing.statusCode, 200);
    const decision = routing.json<{ decision: { selectedNodeId: string | null; reason: string } }>().decision;
    assert.equal(decision.selectedNodeId, node.id);
    assert.equal(decision.reason, "selected");

    const crossTenant = await app.inject({
      method: "POST",
      url: `/api/v1/organizations/${otherOrganizationId}/edge/routing/decide`,
      headers,
      payload: { seed: "cross-tenant-request", heartbeatTimeoutMs: 60_000 },
    });
    assert.equal(crossTenant.statusCode, 404);
  } finally {
    if (app) await app.close();
    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    await prisma.organization.deleteMany({
      where: { id: { in: [organizationId, otherOrganizationId] } },
    });
    await prisma.user.deleteMany({ where: { id: userId } });
    await prisma.$disconnect();
  }
});
