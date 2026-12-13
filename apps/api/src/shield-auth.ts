import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { mkdir, open, readdir, stat, unlink } from "node:fs/promises";
import { join } from "node:path";

export const SHIELD_CLOCK_SKEW_MS = 60_000;
export const shieldHeaderNames = [
  "x-novaedge-shield-source-node",
  "x-novaedge-shield-target-node",
  "x-novaedge-shield-timestamp",
  "x-novaedge-shield-nonce",
  "x-novaedge-shield-organization",
  "x-novaedge-shield-application",
  "x-novaedge-shield-hostname",
  "x-novaedge-shield-origin",
  "x-novaedge-shield-region",
  "x-novaedge-shield-signature",
] as const;

export const shieldErrorHeader = "x-novaedge-shield-error";
export const emptyBodySha256 = createHash("sha256").update("").digest("hex");

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const hex64Pattern = /^[a-f0-9]{64}$/;

export class ShieldAuthError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "ShieldAuthError";
  }
}

export interface ShieldAuthFields {
  readonly method: string;
  readonly path: string;
  readonly sourceNodeId: string;
  readonly targetNodeId: string;
  readonly timestampMs: number;
  readonly nonce: string;
  readonly organizationId: string;
  readonly applicationId: string;
  readonly hostname: string;
  readonly originScope: string;
  readonly regionId: string;
  readonly contentLength: number;
  readonly bodySha256: string;
}

export function shieldCanonicalRequest(fields: ShieldAuthFields): string {
  return [
    "novaedge-origin-shield-v1",
    fields.method.toUpperCase(),
    fields.path,
    fields.sourceNodeId,
    fields.targetNodeId,
    String(fields.timestampMs),
    fields.nonce,
    fields.organizationId,
    fields.applicationId,
    fields.hostname,
    fields.originScope,
    fields.regionId,
    String(fields.contentLength),
    fields.bodySha256,
  ].join("\n");
}

export function shieldHmacKeyFromTokenHash(tokenHashHex: string): Buffer {
  if (!hex64Pattern.test(tokenHashHex)) {
    throw new ShieldAuthError("invalid_key", "Shield key material is invalid");
  }
  return Buffer.from(tokenHashHex, "hex");
}

export function signShieldRequest(
  fields: ShieldAuthFields,
  key: Buffer,
): string {
  return createHmac("sha256", key)
    .update(shieldCanonicalRequest(fields), "utf8")
    .digest("hex");
}

export function buildShieldAuthHeaders(
  fields: Omit<ShieldAuthFields, "nonce"> & { readonly nonce?: string },
  key: Buffer,
): Record<string, string> {
  const nonce = fields.nonce ?? randomUUID();
  const complete: ShieldAuthFields = { ...fields, nonce };
  const signature = signShieldRequest(complete, key);
  return {
    "x-novaedge-shield-source-node": complete.sourceNodeId,
    "x-novaedge-shield-target-node": complete.targetNodeId,
    "x-novaedge-shield-timestamp": String(complete.timestampMs),
    "x-novaedge-shield-nonce": nonce,
    "x-novaedge-shield-organization": complete.organizationId,
    "x-novaedge-shield-application": complete.applicationId,
    "x-novaedge-shield-hostname": complete.hostname,
    "x-novaedge-shield-origin": complete.originScope,
    "x-novaedge-shield-region": complete.regionId,
    "x-novaedge-shield-signature": signature,
  };
}

function headerValue(
  headers: Readonly<Record<string, string | string[] | undefined>>,
  name: string,
): string | undefined {
  const value = headers[name];
  if (typeof value !== "string" || value.length === 0) return undefined;
  return value;
}

export interface ShieldNonceStoreLike {
  initialize(): Promise<void>;
  claim(nonce: string, nowMs: number): Promise<boolean>;
}

/**
 * File-backed nonce replay store (mirrors the native storage node pattern):
 * a nonce is claimed by exclusively creating a file; claims older than the
 * retention window are swept opportunistically. Atomic only for processes
 * sharing one filesystem directory — distributed shield replicas must use
 * PostgresShieldNonceStore instead (see shield-postgres-nonce-store.ts).
 */
export class ShieldNonceStore implements ShieldNonceStoreLike {
  constructor(
    readonly directory: string,
    readonly retentionMs: number = SHIELD_CLOCK_SKEW_MS * 4,
  ) {}

  async initialize(): Promise<void> {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    await this.sweep();
  }

  private noncePath(nonce: string): string {
    const digest = createHash("sha256").update(nonce, "utf8").digest("hex");
    return join(this.directory, `${digest}.nonce`);
  }

  async claim(nonce: string, nowMs: number): Promise<boolean> {
    let handle;
    try {
      handle = await open(this.noncePath(nonce), "wx", 0o600);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EEXIST") return false;
      throw error;
    }
    try {
      await handle.writeFile(String(nowMs));
      await handle.sync();
    } finally {
      await handle.close();
    }
    return true;
  }

  async sweep(nowMs: number = Date.now()): Promise<void> {
    let entries: string[];
    try {
      entries = await readdir(this.directory);
    } catch {
      return;
    }
    let inspected = 0;
    for (const entry of entries) {
      if (inspected >= 500) break;
      if (!/^[a-f0-9]{64}\.nonce$/.test(entry)) continue;
      inspected++;
      const path = join(this.directory, entry);
      try {
        const info = await stat(path);
        if (nowMs - info.mtimeMs > this.retentionMs) await unlink(path);
      } catch {
        // Racing sweepers are harmless; the file is recreated only by claim.
      }
    }
  }
}

export type VerifiedShieldRequest = ShieldAuthFields;

export async function verifyShieldRequestSignature(input: {
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly method: string;
  readonly path: string;
  readonly contentLength: number;
  readonly bodySha256: string;
  readonly expectedTargetNodeId: string;
  readonly senderTokenHash: string;
  readonly nonceStore: ShieldNonceStoreLike;
  readonly nowMs?: number;
}): Promise<VerifiedShieldRequest> {
  const nowMs = input.nowMs ?? Date.now();
  const sourceNodeId = headerValue(input.headers, "x-novaedge-shield-source-node");
  const targetNodeId = headerValue(input.headers, "x-novaedge-shield-target-node");
  const timestampRaw = headerValue(input.headers, "x-novaedge-shield-timestamp");
  const nonce = headerValue(input.headers, "x-novaedge-shield-nonce");
  const organizationId = headerValue(input.headers, "x-novaedge-shield-organization");
  const applicationId = headerValue(input.headers, "x-novaedge-shield-application");
  const hostname = headerValue(input.headers, "x-novaedge-shield-hostname")
    ?.toLowerCase();
  const originScope = headerValue(input.headers, "x-novaedge-shield-origin");
  const regionId = headerValue(input.headers, "x-novaedge-shield-region");
  const signature = headerValue(input.headers, "x-novaedge-shield-signature")
    ?.toLowerCase();
  if (
    !sourceNodeId || !targetNodeId || !timestampRaw || !nonce ||
    !organizationId || !applicationId || !hostname || !originScope ||
    !regionId || !signature
  ) {
    throw new ShieldAuthError("shield_auth_headers_missing", "Origin shield authentication headers are missing");
  }
  for (const value of [sourceNodeId, targetNodeId, organizationId, applicationId, regionId]) {
    if (!uuidPattern.test(value)) {
      throw new ShieldAuthError("shield_auth_invalid_identity", "Origin shield identity headers are invalid");
    }
  }
  if (!uuidPattern.test(nonce) || !hex64Pattern.test(signature)) {
    throw new ShieldAuthError("shield_auth_invalid_format", "Origin shield authentication format is invalid");
  }
  const timestampMs = Number(timestampRaw);
  if (
    !Number.isSafeInteger(timestampMs) ||
    Math.abs(nowMs - timestampMs) > SHIELD_CLOCK_SKEW_MS
  ) {
    throw new ShieldAuthError("shield_auth_stale_timestamp", "Origin shield request timestamp is outside the allowed window");
  }
  if (targetNodeId.toLowerCase() !== input.expectedTargetNodeId.toLowerCase()) {
    throw new ShieldAuthError("shield_auth_wrong_target", "Origin shield request targets a different shield node");
  }
  const fields: ShieldAuthFields = {
    method: input.method,
    path: input.path,
    sourceNodeId,
    targetNodeId,
    timestampMs,
    nonce,
    organizationId,
    applicationId,
    hostname,
    originScope,
    regionId,
    contentLength: input.contentLength,
    bodySha256: input.bodySha256,
  };
  const expected = signShieldRequest(
    fields,
    shieldHmacKeyFromTokenHash(input.senderTokenHash),
  );
  const expectedBuffer = Buffer.from(expected, "hex");
  const receivedBuffer = Buffer.from(signature, "hex");
  if (
    expectedBuffer.length !== receivedBuffer.length ||
    !timingSafeEqual(expectedBuffer, receivedBuffer)
  ) {
    throw new ShieldAuthError("shield_auth_invalid_signature", "Origin shield signature verification failed");
  }
  const claimed = await input.nonceStore.claim(nonce, nowMs);
  if (!claimed) {
    throw new ShieldAuthError("shield_auth_replay", "Origin shield nonce has already been used");
  }
  return fields;
}

export function stripShieldHeaders(
  headers: Record<string, string | string[] | undefined>,
): void {
  for (const name of Object.keys(headers)) {
    const lower = name.toLowerCase();
    if (lower.startsWith("x-novaedge-shield-")) delete headers[name];
  }
}
