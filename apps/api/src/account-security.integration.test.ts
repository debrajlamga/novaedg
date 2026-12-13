import assert from "node:assert/strict";
import { createHmac, randomUUID } from "node:crypto";
import test from "node:test";
import { createAppServer } from "./app.js";
import { createPrismaClient } from "./database.js";
import { readConfig } from "./config.js";
import {
  getTestDatabaseUrl,
  verifyTestDatabaseIdentity,
} from "./test-database-safety.js";
import { digestToken } from "./security.js";
import { recoveryCodeHash } from "./security-mfa.js";

const origin = "http://localhost:3000";
const password = "a-long-test-password-2026";
const dnssecMasterKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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

function totpForSecret(secret: string, now = Date.now()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const character of secret) {
    bits += alphabet.indexOf(character).toString(2).padStart(5, "0");
  }
  const keyBytes: number[] = [];
  for (let index = 0; index + 8 <= bits.length; index += 8) {
    keyBytes.push(Number.parseInt(bits.slice(index, index + 8), 2));
  }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(now / 30_000)));
  const hmac = createHmac("sha1", Buffer.from(keyBytes)).update(counter).digest();
  const offset = hmac[hmac.length - 1]! & 0xf;
  const binary =
    ((hmac[offset]! & 0x7f) << 24) |
    ((hmac[offset + 1]! & 0xff) << 16) |
    ((hmac[offset + 2]! & 0xff) << 8) |
    (hmac[offset + 3]! & 0xff);
  return (binary % 1_000_000).toString().padStart(6, "0");
}

test("account security enforces MFA, one-time recovery codes and session revocation", async () => {
  const config = readConfig({
    ...process.env,
    NODE_ENV: "test",
    EMAIL_VERIFICATION_REQUIRED: "false",
    DATABASE_URL: getTestDatabaseUrl(),
    JWT_SECRET: process.env.JWT_SECRET ?? "test-only-secret-that-is-at-least-32-bytes",
    CORS_ORIGINS: origin,
    DNS_RESOLVERS: "127.0.0.1",
    DNS_LOOKUP_TIMEOUT_MS: "100",
    DNSSEC_MASTER_KEY: dnssecMasterKey,
    CERTIFICATE_MASTER_KEY: dnssecMasterKey,
    EMAIL_ENCRYPTION_KEYRING_JSON: JSON.stringify({ 1: "2a".repeat(32) }),
    EMAIL_FROM_ADDRESS: "noreply@security.system.example.test",
    WEB_URL: origin,
  });
  const prisma = createPrismaClient(config.databaseUrl);
  await prisma.$connect();
  await verifyTestDatabaseIdentity(prisma, config.databaseUrl);
  const app = createAppServer(config, prisma);
  let userId: string | undefined;

  try {
    await app.ready();
    const email = `security-${randomUUID()}@example.test`;
    const registered = await app.inject({
      method: "POST",
      url: "/api/v1/auth/register",
      headers: { origin },
      payload: { email, password },
    });
    assert.equal(registered.statusCode, 201);
    userId = registered.json<{ user: { id: string } }>().user.id;
    const ownerCookie = cookieHeader(
      responseCookie(registered.headers, "novaedge_access"),
      responseCookie(registered.headers, "novaedge_refresh"),
    );

    const enrollmentResponse = await app.inject({
      method: "POST",
      url: "/api/v1/auth/security/mfa/enroll",
      headers: { origin, cookie: ownerCookie },
      payload: { password },
    });
    assert.equal(enrollmentResponse.statusCode, 200);
    const enrollment = enrollmentResponse.json<{
      enrollment: { secret: string; provisioningUri: string; qrDataUrl: string };
    }>().enrollment;
    assert.match(enrollment.qrDataUrl, /^data:image\/png;base64,/);

    const enabledResponse = await app.inject({
      method: "POST",
      url: "/api/v1/auth/security/mfa/confirm",
      headers: { origin, cookie: ownerCookie },
      payload: { code: totpForSecret(enrollment.secret) },
    });
    assert.equal(enabledResponse.statusCode, 200);
    const recoveryCodes = enabledResponse.json<{ recoveryCodes: string[] }>().recoveryCodes;
    assert.equal(recoveryCodes.length, 10);

    const storedCredential = await prisma.mfaCredential.findUniqueOrThrow({ where: { userId } });
    assert.equal(storedCredential.enabled, true);
    assert.notEqual(Buffer.from(storedCredential.secretCiphertext).toString("utf8"), enrollment.secret);
    const storedRecoveryCodes = await prisma.recoveryCode.findMany({
      where: { userId },
      select: { codeHash: true },
    });
    const storedHashes = storedRecoveryCodes.map(({ codeHash }) => codeHash);
    assert.ok(recoveryCodes.every((code) => storedHashes.includes(recoveryCodeHash(code))));
    assert.equal(storedRecoveryCodes.some(({ codeHash }) => recoveryCodes.includes(codeHash)), false);

    const missingFactor = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      headers: { origin },
      payload: { email, password },
    });
    assert.equal(missingFactor.statusCode, 401);

    const recoveryLogin = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      headers: { origin },
      payload: { email, password, recoveryCode: recoveryCodes[0]! },
    });
    assert.equal(recoveryLogin.statusCode, 200);
    const recoveryReplay = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      headers: { origin },
      payload: { email, password, recoveryCode: recoveryCodes[0]! },
    });
    assert.equal(recoveryReplay.statusCode, 401);

    const totpLogin = await app.inject({
      method: "POST",
      url: "/api/v1/auth/login",
      headers: { origin, "user-agent": "NOVAEDGE isolated test browser" },
      payload: { email, password, mfaCode: totpForSecret(enrollment.secret) },
    });
    assert.equal(totpLogin.statusCode, 200);
    const totpSessionAccess = responseCookie(totpLogin.headers, "novaedge_access");
    const totpRefresh = responseCookie(totpLogin.headers, "novaedge_refresh")
      .slice("novaedge_refresh=".length);
    const totpSession = await prisma.refreshToken.findUniqueOrThrow({
      where: { tokenHash: digestToken(totpRefresh) },
    });

    const sessionList = await app.inject({
      method: "GET",
      url: "/api/v1/auth/security/sessions",
      headers: { cookie: ownerCookie },
    });
    assert.equal(sessionList.statusCode, 200);
    const sessions = sessionList.json<{
      sessions: Array<{ familyId: string; current: boolean; userAgent: string | null }>;
    }>().sessions;
    assert.ok(sessions.some((session) => session.current));
    assert.ok(sessions.some((session) => session.familyId === totpSession.familyId
      && session.userAgent === "NOVAEDGE isolated test browser"));

    const revoked = await app.inject({
      method: "DELETE",
      url: `/api/v1/auth/security/sessions/${totpSession.familyId}`,
      headers: { origin, cookie: ownerCookie },
    });
    assert.equal(revoked.statusCode, 204);
    const revokedAccess = await app.inject({
      method: "GET",
      url: "/api/v1/auth/me",
      headers: { cookie: totpSessionAccess },
    });
    assert.equal(revokedAccess.statusCode, 401);

    await prisma.auditLog.create({
      data: {
        actorId: userId,
        action: "organization.updated",
        resourceType: "organization",
        requestId: randomUUID(),
      },
    });
    const eventsResponse = await app.inject({
      method: "GET",
      url: "/api/v1/auth/security/events",
      headers: { cookie: ownerCookie },
    });
    assert.equal(eventsResponse.statusCode, 200);
    const eventActions = eventsResponse.json<{ events: Array<{ action: string }> }>()
      .events.map(({ action }) => action);
    assert.ok(eventActions.includes("auth.mfa.enabled"));
    assert.ok(eventActions.includes("auth.mfa.login_failed"));
    assert.ok(eventActions.includes("auth.session.created"));
    assert.ok(eventActions.includes("auth.recovery_code.used"));
    assert.ok(eventActions.includes("auth.session.revoked"));
    assert.equal(eventActions.includes("organization.updated"), false);

    const securityStatus = await app.inject({
      method: "GET",
      url: "/api/v1/auth/security/mfa",
      headers: { cookie: ownerCookie },
    });
    assert.equal(securityStatus.json<{ mfa: { recoveryCodesRemaining: number } }>()
      .mfa.recoveryCodesRemaining, 9);

    const resetToken = `test-reset-${randomUUID()}`;
    await prisma.emailToken.create({
      data: {
        userId,
        purpose: "PASSWORD_RESET",
        tokenHash: digestToken(resetToken),
        expiresAt: new Date(Date.now() + 60_000),
      },
    });
    const resetWithoutFactor = await app.inject({
      method: "POST",
      url: "/api/v1/auth/password-reset/confirm",
      headers: { origin },
      payload: { token: resetToken, newPassword: "a-different-test-password-2026" },
    });
    assert.equal(resetWithoutFactor.statusCode, 400);
    const resetWithFactor = await app.inject({
      method: "POST",
      url: "/api/v1/auth/password-reset/confirm",
      headers: { origin },
      payload: {
        token: resetToken,
        newPassword: "a-different-test-password-2026",
        mfaCode: totpForSecret(enrollment.secret),
      },
    });
    assert.equal(resetWithFactor.statusCode, 200);
    assert.equal(resetWithFactor.json<{ status: string }>().status, "password_reset");
    const oldSessionAfterReset = await app.inject({
      method: "GET",
      url: "/api/v1/auth/me",
      headers: { cookie: ownerCookie },
    });
    assert.equal(oldSessionAfterReset.statusCode, 401);
    const persistedActions = (await prisma.auditLog.findMany({
      where: { actorId: userId },
      select: { action: true },
    })).map(({ action }) => action);
    assert.ok(persistedActions.includes("auth.password_reset_factor_failed"));
    assert.ok(persistedActions.includes("auth.password_reset"));
    assert.ok(persistedActions.includes("auth.sessions.revoked_password_reset"));
  } finally {
    if (userId) await prisma.user.deleteMany({ where: { id: userId } });
    await app.close();
    await prisma.$disconnect();
  }
});
