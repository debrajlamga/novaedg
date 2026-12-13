import assert from "node:assert/strict";
import test from "node:test";
import { createPrismaClient } from "./database.js";
import { generateProxyApplicationConfiguration, ProxyControlError } from "./proxy-control.js";
import { getTestDatabaseUrl } from "./test-database-safety.js";

const prisma = createPrismaClient(getTestDatabaseUrl());

const organizationId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const otherOrganizationId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const applicationId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const otherApplicationId = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
const hostname = "waf-test.example.test";

async function seedTenant(): Promise<void> {
  await prisma.$transaction(async (transaction) => {
    await transaction.wafCustomRule.deleteMany({
      where: { organizationId: { in: [organizationId, otherOrganizationId] } },
    });
    await transaction.wafPolicy.deleteMany({
      where: { organizationId: { in: [organizationId, otherOrganizationId] } },
    });
    await transaction.organization.createMany({
      data: [
        { id: organizationId, name: "WAF Test Org", slug: "waf-test-org" },
        { id: otherOrganizationId, name: "Other Org", slug: "waf-other-org" },
      ],
      skipDuplicates: true,
    });
    await transaction.proxyApplication.createMany({
      data: [
        {
          id: applicationId,
          organizationId,
          name: "WAF Test App",
          slug: "waf-test-app",
          status: "DRAFT",
        },
        {
          id: otherApplicationId,
          organizationId: otherOrganizationId,
          name: "Other App",
          slug: "waf-other-app",
          status: "DRAFT",
        },
      ],
      skipDuplicates: true,
    });
    await transaction.proxyHostname.createMany({
      data: [
        {
          organizationId,
          proxyApplicationId: applicationId,
          hostname,
          status: "ENABLED",
          enabled: true,
          verificationStatus: "VERIFIED",
        },
      ],
      skipDuplicates: true,
    });
    await transaction.proxyOrigin.createMany({
      data: [
        {
          organizationId,
          proxyApplicationId: applicationId,
          protocol: "HTTP",
          originHostname: "127.0.0.1",
          originPort: 18080,
          enabled: true,
          priority: 0,
          weight: 1,
          tlsVerification: false,
          connectTimeoutMs: 1000,
          responseTimeoutMs: 5000,
          requestTimeoutMs: 5000,
        },
      ],
      skipDuplicates: true,
    });
  });
}

test("WAF custom rule lifecycle persists, propagates to snapshot, and respects tenant isolation", async () => {
  await seedTenant();
  try {
    const policy = await prisma.wafPolicy.create({
      data: {
        organizationId,
        proxyApplicationId: applicationId,
        hostname: null,
        enabled: true,
        status: "PENDING",
      },
    });

    const rule = await prisma.wafCustomRule.create({
      data: {
        organizationId,
        policyId: policy.id,
        name: "Block union select",
        category: "SQLI",
        action: "BLOCK",
        priority: 100,
        enabled: true,
        literal: "union select",
      },
    });
    assert.ok(rule.id);

    // Disabled rules must not reach the runtime snapshot.
    const disabledRule = await prisma.wafCustomRule.create({
      data: {
        organizationId,
        policyId: policy.id,
        name: "Disabled log rule",
        category: "XSS",
        action: "LOG",
        priority: 110,
        enabled: false,
        literal: "disabled-needle",
      },
    });
    assert.ok(disabledRule.id);

    const snapshot = await generateProxyApplicationConfiguration(
      prisma as never,
      organizationId,
      applicationId,
      { localDevelopmentOriginAddresses: ["127.0.0.1"] },
    );
    const route = snapshot.configuration.routes.find((entry) => entry.hostname === hostname);
    assert.ok(route, "snapshot must contain the seeded hostname route");
    const wafRules = route.waf?.rules ?? [];
    assert.ok(
      wafRules.some((entry) => entry.id === rule.id && entry.action === "BLOCK"),
      "enabled BLOCK custom rule must propagate to the runtime snapshot",
    );
    assert.ok(
      !wafRules.some((entry) => entry.id === disabledRule.id),
      "disabled custom rule must not propagate to the runtime snapshot",
    );

    // Cross-tenant: the other organization must not see this application's rules.
    const foreignRules = await prisma.wafCustomRule.findMany({
      where: { organizationId: otherOrganizationId },
    });
    assert.equal(foreignRules.length, 0);
    const foreignPolicy = await prisma.wafPolicy.findFirst({
      where: { id: policy.id, organizationId: otherOrganizationId },
    });
    assert.equal(foreignPolicy, null);

    // Soft-delete removes the rule from future snapshots.
    await prisma.wafCustomRule.update({
      where: { id: rule.id },
      data: { deletedAt: new Date(), enabled: false },
    });
    const afterDelete = await generateProxyApplicationConfiguration(
      prisma as never,
      organizationId,
      applicationId,
      { localDevelopmentOriginAddresses: ["127.0.0.1"] },
    );
    const afterRoute = afterDelete.configuration.routes.find((entry) => entry.hostname === hostname);
    assert.ok(
      !(afterRoute?.waf?.rules ?? []).some((entry) => entry.id === rule.id),
      "deleted custom rule must not propagate to the runtime snapshot",
    );
  } finally {
    await prisma.$disconnect();
  }
});

test("CHALLENGE custom rules fail snapshot generation explicitly instead of being silently dropped", async () => {
  const prisma2 = createPrismaClient(getTestDatabaseUrl());
  try {
    const policy = await prisma2.wafPolicy.findFirst({
      where: { organizationId, proxyApplicationId: applicationId },
    });
    assert.ok(policy, "policy from previous test must exist");
    const challengeRule = await prisma2.wafCustomRule.create({
      data: {
        organizationId,
        policyId: policy.id,
        name: "Challenge rule",
        category: "SQLI",
        action: "CHALLENGE",
        priority: 90,
        enabled: true,
        literal: "challenge-needle",
      },
    });
    assert.ok(challengeRule.id);
    await assert.rejects(
      generateProxyApplicationConfiguration(
        prisma2 as never,
        organizationId,
        applicationId,
        { localDevelopmentOriginAddresses: ["127.0.0.1"] },
      ),
      (error: unknown) => {
        assert.ok(error instanceof ProxyControlError, `expected ProxyControlError, got ${String(error)}`);
        assert.match(
          (error as ProxyControlError).message,
          /CHALLENGE action are not supported/,
        );
        return true;
      },
    );
    // The stored rule is preserved (not deleted or remapped).
    const stored = await prisma2.wafCustomRule.findUnique({ where: { id: challengeRule.id } });
    assert.equal(stored?.action, "CHALLENGE");
  } finally {
    await prisma2.$disconnect();
  }
});
