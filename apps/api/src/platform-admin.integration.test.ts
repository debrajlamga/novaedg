import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { createAppServer } from "./app.js";
import { createPrismaClient } from "./database.js";
import { readConfig } from "./config.js";
import {
  getTestDatabaseUrl,
  verifyTestDatabaseIdentity,
} from "./test-database-safety.js";
import { PlatformRole, SupportAgentRole } from "./generated/prisma/client.js";

/**
 * Prompt 15 — platform-admin isolation proof.
 *
 * Tenant OWNER and support ADMIN must never reach platform APIs;
 * only an active PlatformAdmin row with MFA enrolled may. Every
 * successful platform read writes an audit row (organizationId null).
 */

const origin = "http://localhost:3000";
const password = "a-long-test-password-2026";

function responseCookie(
  headers: { readonly "set-cookie"?: string | string[] | undefined },
  name: string,
): string {
  const rawCookies = headers["set-cookie"];
  const cookies = Array.isArray(rawCookies) ? rawCookies : rawCookies ? [rawCookies] : [];
  const cookie = cookies.find((value) => value.startsWith(`${name}=`));
  assert.ok(cookie, `expected ${name} cookie`);
  return cookie.split(";", 1)[0] ?? "";
}

function cookieHeader(...cookies: string[]): string {
  return cookies.filter(Boolean).join("; ");
}

test("platform-admin guard isolates tenant and support roles", async (suite) => {
  const storageDirectory = await mkdtemp(join(tmpdir(), "novaedge-platform-admin-"));
  const config = readConfig({
    ...process.env,
    NODE_ENV: "test",
    EMAIL_VERIFICATION_REQUIRED: "false",
    DATABASE_URL: getTestDatabaseUrl(),
    JWT_SECRET: process.env.JWT_SECRET ?? "test-only-secret-that-is-at-least-32-bytes",
    CORS_ORIGINS: origin,
    STORAGE_DIRECTORY: storageDirectory,
  });
  const prisma = createPrismaClient(config.databaseUrl);
  await prisma.$connect();
  await verifyTestDatabaseIdentity(prisma, config.databaseUrl);
  const app = createAppServer(config, prisma);
  await app.ready();

  const suffix = randomUUID().slice(0, 8);

  async function registerUser(email: string): Promise<{ cookie: string; userId: string }> {
    const registered = await app.inject({
      method: "POST",
      url: "/api/v1/auth/register",
      headers: { origin },
      payload: { email, password },
    });
    assert.equal(registered.statusCode, 201, registered.body);
    const cookie = cookieHeader(
      responseCookie(registered.headers, "novaedge_access"),
      responseCookie(registered.headers, "novaedge_refresh"),
    );
    const body = registered.json() as { user: { id: string } };
    return { cookie, userId: body.user.id };
  }

  async function enrollMfa(userId: string): Promise<void> {
    await prisma.mfaCredential.create({
      data: {
        userId,
        secretCiphertext: Buffer.from("test-ciphertext"),
        secretIv: Buffer.from("test-iv"),
        secretTag: Buffer.from("test-tag"),
        keyVersion: 1,
        enabled: true,
        enabledAt: new Date(),
      },
    });
  }

  const tenantOwner = await registerUser(`platform-tenant-${suffix}@example.test`);
  const supportAdmin = await registerUser(`platform-support-${suffix}@example.test`);
  const platformOwner = await registerUser(`platform-owner-${suffix}@example.test`);
  const platformAuditor = await registerUser(`platform-auditor-${suffix}@example.test`);
  const platformNoMfa = await registerUser(`platform-nomfa-${suffix}@example.test`);

  // Tenant OWNER of a real organization.
  const orgResponse = await app.inject({
    method: "POST",
    url: "/api/v1/organizations",
    headers: { cookie: tenantOwner.cookie, origin },
    payload: { name: "Isolation Org", slug: `isolation-org-${suffix}` },
  });
  assert.equal(orgResponse.statusCode, 201, orgResponse.body);
  const organizationId = (orgResponse.json() as { organization: { id: string } }).organization.id;

  // Support ADMIN (support scope only).
  await prisma.supportAgent.create({
    data: { userId: supportAdmin.userId, role: SupportAgentRole.ADMIN, active: true },
  });

  // Platform admins.
  await prisma.platformAdmin.create({
    data: { userId: platformOwner.userId, role: PlatformRole.OWNER, active: true },
  });
  await prisma.platformAdmin.create({
    data: { userId: platformAuditor.userId, role: PlatformRole.AUDITOR, active: true },
  });
  await prisma.platformAdmin.create({
    data: { userId: platformNoMfa.userId, role: PlatformRole.OWNER, active: true },
  });
  await enrollMfa(platformOwner.userId);
  await enrollMfa(platformAuditor.userId);
  // platformNoMfa intentionally has no MFA credential.

  const me = "/api/v1/platform-admin/me";

  await suite.test("unauthenticated requests are rejected with 401", async () => {
    const res = await app.inject({ method: "GET", url: me });
    assert.equal(res.statusCode, 401, res.body);
  });

  await suite.test("tenant OWNER cannot reach platform APIs", async () => {
    const res = await app.inject({
      method: "GET",
      url: me,
      headers: { cookie: tenantOwner.cookie, origin },
    });
    assert.equal(res.statusCode, 403, res.body);
    assert.equal((res.json() as { error: { code: string } }).error.code, "platform_admin_required");
  });

  await suite.test("support ADMIN cannot reach platform APIs", async () => {
    const res = await app.inject({
      method: "GET",
      url: me,
      headers: { cookie: supportAdmin.cookie, origin },
    });
    assert.equal(res.statusCode, 403, res.body);
    assert.equal((res.json() as { error: { code: string } }).error.code, "platform_admin_required");
  });

  await suite.test("platform admin without MFA is rejected", async () => {
    const res = await app.inject({
      method: "GET",
      url: me,
      headers: { cookie: platformNoMfa.cookie, origin },
    });
    assert.equal(res.statusCode, 403, res.body);
    assert.equal((res.json() as { error: { code: string } }).error.code, "platform_mfa_required");
  });

  await suite.test("platform OWNER reads global data and writes audit rows", async () => {
    const meRes = await app.inject({
      method: "GET",
      url: me,
      headers: { cookie: platformOwner.cookie, origin },
    });
    assert.equal(meRes.statusCode, 200, meRes.body);
    assert.equal((meRes.json() as { role: string }).role, "OWNER");

    const orgs = await app.inject({
      method: "GET",
      url: "/api/v1/platform-admin/organizations?limit=5",
      headers: { cookie: platformOwner.cookie, origin },
    });
    assert.equal(orgs.statusCode, 200, orgs.body);
    const orgsBody = orgs.json() as { total: number; organizations: Array<{ id: string }> };
    assert.ok(orgsBody.total >= 1);
    assert.ok(orgsBody.organizations.some((org) => org.id === organizationId));

    const detail = await app.inject({
      method: "GET",
      url: `/api/v1/platform-admin/organizations/${organizationId}`,
      headers: { cookie: platformOwner.cookie, origin },
    });
    assert.equal(detail.statusCode, 200, detail.body);

    const billing = await app.inject({
      method: "GET",
      url: "/api/v1/platform-admin/billing/overview",
      headers: { cookie: platformOwner.cookie, origin },
    });
    assert.equal(billing.statusCode, 200, billing.body);

    const settings = await app.inject({
      method: "GET",
      url: "/api/v1/platform-admin/settings",
      headers: { cookie: platformOwner.cookie, origin },
    });
    assert.equal(settings.statusCode, 200, settings.body);

    // Every platform read is audited with organizationId null.
    const audits = await prisma.auditLog.findMany({
      where: { actorId: platformOwner.userId, action: { startsWith: "platform_admin." } },
    });
    assert.ok(audits.length >= 4, `expected >=4 audit rows, got ${audits.length}`);
    assert.ok(audits.every((row) => row.organizationId === null));
  });

  await suite.test("AUDITOR can read audit logs but not OWNER-only surfaces", async () => {
    const logs = await app.inject({
      method: "GET",
      url: "/api/v1/platform-admin/audit-logs?limit=5",
      headers: { cookie: platformAuditor.cookie, origin },
    });
    assert.equal(logs.statusCode, 200, logs.body);

    const billing = await app.inject({
      method: "GET",
      url: "/api/v1/platform-admin/billing/overview",
      headers: { cookie: platformAuditor.cookie, origin },
    });
    assert.equal(billing.statusCode, 403, billing.body);
    assert.equal((billing.json() as { error: { code: string } }).error.code, "platform_role_required");

    const nodes = await app.inject({
      method: "GET",
      url: "/api/v1/platform-admin/storage-nodes",
      headers: { cookie: platformAuditor.cookie, origin },
    });
    assert.equal(nodes.statusCode, 403, nodes.body);
  });

  await suite.test("inactive platform admin is rejected", async () => {
    await prisma.platformAdmin.update({
      where: { userId: platformAuditor.userId },
      data: { active: false },
    });
    const res = await app.inject({
      method: "GET",
      url: me,
      headers: { cookie: platformAuditor.cookie, origin },
    });
    assert.equal(res.statusCode, 403, res.body);
  });

  suite.after(async () => {
    await app.close().catch(() => undefined);
    await prisma.$disconnect();
    await rm(storageDirectory, { recursive: true, force: true });
  });
});
