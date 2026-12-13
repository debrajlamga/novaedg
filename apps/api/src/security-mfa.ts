import {
  createHmac,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import type { FastifyInstance } from "fastify";
import { digestToken } from "./security.js";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function createMfaSecret(): string {
  const bytes = randomBytes(20);
  let bits = "";
  for (const byte of bytes) bits += byte.toString(2).padStart(8, "0");
  let secret = "";
  for (let index = 0; index + 5 <= bits.length; index += 5) {
    secret += BASE32_ALPHABET[Number.parseInt(bits.slice(index, index + 5), 2)];
  }
  return secret;
}

function decodeBase32(secret: string): Buffer {
  const normalized = secret.toUpperCase().replace(/=+$/g, "");
  if (!/^[A-Z2-7]+$/.test(normalized)) return Buffer.alloc(0);
  let bits = "";
  for (const character of normalized) {
    bits += BASE32_ALPHABET.indexOf(character).toString(2).padStart(5, "0");
  }
  const bytes: number[] = [];
  for (let index = 0; index + 8 <= bits.length; index += 8) {
    bytes.push(Number.parseInt(bits.slice(index, index + 8), 2));
  }
  return Buffer.from(bytes);
}

export function verifyTotp(secret: string, code: string, now = Date.now(), window = 1): boolean {
  if (!/^\d{6}$/.test(code)) return false;
  const key = decodeBase32(secret);
  if (key.length === 0) return false;
  const counter = Math.floor(now / 30_000);
  for (let offset = -window; offset <= window; offset += 1) {
    const value = Buffer.alloc(8);
    value.writeBigUInt64BE(BigInt(counter + offset));
    const hmac = createHmac("sha1", key).update(value).digest();
    const offsetByte = hmac[hmac.length - 1]! & 0xf;
    const binary =
      ((hmac[offsetByte]! & 0x7f) << 24) |
      ((hmac[offsetByte + 1]! & 0xff) << 16) |
      ((hmac[offsetByte + 2]! & 0xff) << 8) |
      (hmac[offsetByte + 3]! & 0xff);
    const expected = (binary % 1_000_000).toString().padStart(6, "0");
    const supplied = Buffer.from(code);
    const candidate = Buffer.from(expected);
    if (supplied.length === candidate.length && timingSafeEqual(supplied, candidate)) return true;
  }
  return false;
}

export function buildTotpUri(secret: string, email: string): string {
  const issuer = "NOVAEDGE";
  const label = `${issuer}:${email}`;
  const params = new URLSearchParams({
    secret,
    issuer,
    algorithm: "SHA1",
    digits: "6",
    period: "30",
  });
  return `otpauth://totp/${encodeURIComponent(label)}?${params.toString()}`;
}

export function generateRecoveryCodes(count = 10): readonly string[] {
  return Array.from({ length: count }, () => {
    const raw = randomBytes(10).toString("base64url").toUpperCase();
    return `${raw.slice(0, 7)}-${raw.slice(7, 14)}`;
  });
}

export function encryptMfaSecret(
  server: FastifyInstance,
  secret: string,
): { ciphertext: Uint8Array; iv: Uint8Array; tag: Uint8Array; keyVersion: number } {
  const provider = server.appConfig.emailEncryptionKeyProvider;
  if (!provider) throw new Error("MFA encryption key provider is unavailable");
  const encrypted = provider.encrypt(Buffer.from(secret, "utf8"));
  return {
    ciphertext: Uint8Array.from(encrypted.ciphertext),
    iv: Uint8Array.from(encrypted.iv),
    tag: Uint8Array.from(encrypted.tag),
    keyVersion: encrypted.keyVersion,
  };
}

export function decryptMfaSecret(server: FastifyInstance, credential: {
  secretCiphertext: Uint8Array;
  secretIv: Uint8Array;
  secretTag: Uint8Array;
  keyVersion: number;
}): string {
  const provider = server.appConfig.emailEncryptionKeyProvider;
  if (!provider) throw new Error("MFA encryption key provider is unavailable");
  const plaintext = provider.decrypt({
    ciphertext: Buffer.from(credential.secretCiphertext),
    iv: Buffer.from(credential.secretIv),
    tag: Buffer.from(credential.secretTag),
  }, credential.keyVersion);
  return plaintext.toString("utf8");
}

export function recoveryCodeHash(code: string): string {
  return digestToken(code.trim().toUpperCase());
}
