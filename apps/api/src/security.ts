import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import argon2 from "argon2";
import type { FastifyReply } from "fastify";
import type { AppConfig } from "./config.js";

export const ACCESS_COOKIE = "novaedge_access";
export const REFRESH_COOKIE = "novaedge_refresh";
export const ACCESS_TOKEN_TTL_SECONDS = 15 * 60;
export const REFRESH_TOKEN_TTL_SECONDS = 7 * 24 * 60 * 60;

export async function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, {
    type: argon2.argon2id,
    memoryCost: 19_456,
    timeCost: 2,
    parallelism: 1,
  });
}

export async function verifyPassword(
  hash: string,
  password: string,
): Promise<boolean> {
  return argon2.verify(hash, password);
}

export function createOpaqueToken(): string {
  return randomBytes(32).toString("base64url");
}

export function createTokenId(): string {
  return randomUUID();
}

export function digestToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export function safeDigestEquals(expected: string, supplied: string): boolean {
  if (
    !/^[a-f0-9]{64}$/i.test(expected) ||
    !/^[a-f0-9]{64}$/i.test(supplied)
  ) {
    return false;
  }
  return timingSafeEqual(Buffer.from(expected, "hex"), Buffer.from(supplied, "hex"));
}

export function setAuthCookies(
  reply: FastifyReply,
  accessToken: string,
  refreshToken: string,
  config: AppConfig,
): void {
  const secure = config.nodeEnv === "production";
  reply
    .setCookie(ACCESS_COOKIE, accessToken, {
      path: "/api/v1",
      httpOnly: true,
      secure,
      sameSite: "lax",
      maxAge: ACCESS_TOKEN_TTL_SECONDS,
    })
    .setCookie(REFRESH_COOKIE, refreshToken, {
      path: "/api/v1/auth",
      httpOnly: true,
      secure,
      sameSite: "lax",
      maxAge: REFRESH_TOKEN_TTL_SECONDS,
    });
}

export function clearAuthCookies(reply: FastifyReply): void {
  reply
    .clearCookie(ACCESS_COOKIE, { path: "/api/v1" })
    .clearCookie(REFRESH_COOKIE, { path: "/api/v1/auth" });
}
