import { generateKeyPairSync, randomBytes } from "node:crypto";
import type { AppConfig } from "./config.js";
import type { EmailDkimKey } from "./generated/prisma/client.js";

export function generateEmailDkimKey(config: AppConfig): {
  readonly selector: string;
  readonly publicKey: string;
  readonly encrypted: {
    readonly privateKeyCiphertext: Buffer;
    readonly privateKeyIv: Buffer;
    readonly privateKeyTag: Buffer;
    readonly encryptionKeyVersion: number;
  };
} {
  const provider = config.emailEncryptionKeyProvider;
  if (!provider) throw new Error("email_encryption_key_unavailable");
  const pair = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "pkcs1", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const privateKey = Buffer.from(pair.privateKey, "utf8");
  try {
    const encrypted = provider.encrypt(privateKey);
    const publicKey = Buffer.from(
      pair.publicKey.replace(/-----(?:BEGIN|END) RSA PUBLIC KEY-----|\s/g, ""),
      "base64",
    ).toString("base64");
    const selector = `m18${Date.now().toString(36)}${randomBytes(4).toString("hex")}`;
    return {
      selector,
      publicKey,
      encrypted: {
        privateKeyCiphertext: encrypted.ciphertext,
        privateKeyIv: encrypted.iv,
        privateKeyTag: encrypted.tag,
        encryptionKeyVersion: encrypted.keyVersion,
      },
    };
  } finally {
    privateKey.fill(0);
  }
}

export function decryptEmailDkimPrivateKey(
  config: AppConfig,
  key: Pick<
    EmailDkimKey,
    | "privateKeyCiphertext"
    | "privateKeyIv"
    | "privateKeyTag"
    | "encryptionKeyVersion"
  >,
): string {
  const provider = config.emailEncryptionKeyProvider;
  if (!provider) throw new Error("email_encryption_key_unavailable");
  const cleartext = provider.decrypt({
    ciphertext: Buffer.from(key.privateKeyCiphertext),
    iv: Buffer.from(key.privateKeyIv),
    tag: Buffer.from(key.privateKeyTag),
  }, key.encryptionKeyVersion);
  try {
    return cleartext.toString("utf8");
  } finally {
    cleartext.fill(0);
  }
}
