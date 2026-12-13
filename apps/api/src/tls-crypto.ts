import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  randomBytes,
  X509Certificate,
} from "node:crypto";
import { rootCertificates } from "node:tls";

const systemTrustRoots = rootCertificates.map(
  (certificatePem) => new X509Certificate(certificatePem),
);

export interface AeadCiphertext {
  readonly ciphertext: Buffer;
  readonly iv: Buffer;
  readonly tag: Buffer;
}

export interface VersionedAeadCiphertext extends AeadCiphertext {
  readonly keyVersion: number;
}

export interface TlsEncryptionKeyProvider {
  readonly activeKeyVersion: number;
  readonly keyVersions: readonly number[];
  encrypt(plaintext: Buffer): VersionedAeadCiphertext;
  decrypt(encrypted: AeadCiphertext, keyVersion: number): Buffer;
}

export function encryptTlsSecretWithProvider(
  plaintext: Buffer,
  provider: TlsEncryptionKeyProvider,
): VersionedAeadCiphertext {
  return provider.encrypt(plaintext);
}

export function decryptTlsSecretWithProvider(
  encrypted: AeadCiphertext,
  keyVersion: number,
  provider: TlsEncryptionKeyProvider,
): Buffer {
  return provider.decrypt(encrypted, keyVersion);
}

function masterKeyBytes(masterKey: string): Buffer {
  if (/^[a-f0-9]{64}$/i.test(masterKey)) {
    return Buffer.from(masterKey, "hex");
  }
  if (/^[A-Za-z0-9_-]{43}$/.test(masterKey)) {
    return Buffer.from(
      masterKey.replaceAll("-", "+").replaceAll("_", "/") + "=",
      "base64",
    );
  }
  throw new Error("Certificate master key has an invalid encoding");
}

export function encryptTlsSecret(
  plaintext: Buffer,
  masterKey: string,
): AeadCiphertext {
  const key = masterKeyBytes(masterKey);
  try {
    if (key.length !== 32) {
      throw new Error("Certificate master key must be 32 bytes");
    }
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return { ciphertext, iv, tag: cipher.getAuthTag() };
  } finally {
    key.fill(0);
  }
}

export function decryptTlsSecret(
  encrypted: AeadCiphertext,
  masterKey: string,
): Buffer {
  const key = masterKeyBytes(masterKey);
  try {
    if (key.length !== 32) {
      throw new Error("Certificate master key must be 32 bytes");
    }
    const decipher = createDecipheriv("aes-256-gcm", key, encrypted.iv);
    decipher.setAuthTag(encrypted.tag);
    return Buffer.concat([
      decipher.update(encrypted.ciphertext),
      decipher.final(),
    ]);
  } finally {
    key.fill(0);
  }
}

export function createTlsEncryptionKeyProvider(input: {
  readonly legacyMasterKey?: string | null;
  readonly keyringJson?: string | null;
  readonly activeKeyVersion?: number;
}): TlsEncryptionKeyProvider | null {
  const legacyMasterKey = input.legacyMasterKey?.trim() || null;
  const keyringJson = input.keyringJson?.trim() || null;
  const activeKeyVersion = input.activeKeyVersion ?? 1;
  if (!Number.isSafeInteger(activeKeyVersion) || activeKeyVersion < 1) {
    throw new Error("Active certificate key version must be a positive integer");
  }
  if (legacyMasterKey && keyringJson) {
    throw new Error("Use either CERTIFICATE_MASTER_KEY or CERTIFICATE_KEYRING_JSON");
  }
  if (!legacyMasterKey && !keyringJson) {
    if (activeKeyVersion !== 1) {
      throw new Error("An active certificate key is not configured");
    }
    return null;
  }

  const secrets = new Map<number, string>();
  if (legacyMasterKey) {
    if (activeKeyVersion !== 1) {
      throw new Error("Legacy certificate master key only supports key version 1");
    }
    secrets.set(1, legacyMasterKey);
  } else {
    let parsed: unknown;
    try {
      parsed = JSON.parse(keyringJson!);
    } catch {
      throw new Error("Certificate keyring configuration is invalid JSON");
    }
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Certificate keyring configuration must be a version-to-key object");
    }
    for (const [rawVersion, secret] of Object.entries(parsed)) {
      if (!/^[1-9]\d*$/.test(rawVersion) || typeof secret !== "string") {
        throw new Error("Certificate keyring entries are invalid");
      }
      const version = Number(rawVersion);
      if (!Number.isSafeInteger(version)) {
        throw new Error("Certificate keyring version is invalid");
      }
      const decoded = masterKeyBytes(secret);
      try {
        if (decoded.length !== 32) {
          throw new Error("Certificate key must decode to 32 bytes");
        }
      } finally {
        decoded.fill(0);
      }
      secrets.set(version, secret);
    }
  }
  if (secrets.size === 0 || !secrets.has(activeKeyVersion)) {
    throw new Error("Active certificate key version is not present in the keyring");
  }
  const fingerprints = new Set<string>();
  for (const secret of secrets.values()) {
    const decoded = masterKeyBytes(secret);
    try {
      const fingerprint = createHash("sha256").update(decoded).digest("hex");
      if (fingerprints.has(fingerprint)) {
        throw new Error("Certificate keyring versions must contain distinct keys");
      }
      fingerprints.add(fingerprint);
    } finally {
      decoded.fill(0);
    }
  }

  const keyVersions = [...secrets.keys()].sort((left, right) => left - right);
  return {
    activeKeyVersion,
    keyVersions,
    encrypt(plaintext): VersionedAeadCiphertext {
      const key = secrets.get(activeKeyVersion);
      if (!key) throw new Error("Active certificate key is unavailable");
      return {
        ...encryptTlsSecret(plaintext, key),
        keyVersion: activeKeyVersion,
      };
    },
    decrypt(encrypted, keyVersion): Buffer {
      const key = secrets.get(keyVersion);
      if (!key) {
        throw new Error("Certificate key version is unavailable");
      }
      return decryptTlsSecret(encrypted, key);
    },
  };
}

export interface ParsedTlsCertificate {
  readonly serialNumber: string;
  readonly fingerprintSha256: string;
  readonly notBefore: Date;
  readonly notAfter: Date;
  readonly subjectAltNames: readonly string[];
}

export function parseTlsCertificate(
  certificatePem: Buffer,
): ParsedTlsCertificate {
  const certificate = new X509Certificate(certificatePem);
  const subjectAltName = certificate.subjectAltName ?? "";
  const subjectAltNames = subjectAltName
    .split(/,\s*/)
    .flatMap((entry) => {
      const match = /^DNS:(.+)$/i.exec(entry);
      return match?.[1] ? [match[1].trim().toLowerCase()] : [];
    });
  return {
    serialNumber: certificate.serialNumber,
    fingerprintSha256: certificate.fingerprint256.replaceAll(":", "").toLowerCase(),
    notBefore: new Date(certificate.validFrom),
    notAfter: new Date(certificate.validTo),
    subjectAltNames,
  };
}

export function tlsCertificateMatchesHostname(
  certificate: ParsedTlsCertificate,
  hostname: string,
): boolean {
  const normalized = hostname.trim().toLowerCase().replace(/\.$/, "");
  return certificate.subjectAltNames.some((pattern) => {
    if (pattern.startsWith("*.")) {
      const suffix = pattern.slice(1);
      const parts = normalized.split(".");
      return parts.length >= 3 && normalized.endsWith(suffix) &&
        !normalized.slice(0, -suffix.length).includes(".");
    }
    return pattern === normalized;
  });
}

export function sha256Hex(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

export function extractPemCertificates(certificatePem: Buffer | string): X509Certificate[] {
  const text = Buffer.isBuffer(certificatePem)
    ? certificatePem.toString("utf8")
    : certificatePem;
  const blocks = text.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
  if (blocks.length === 0) {
    throw new Error("Certificate bundle contains no X.509 certificates");
  }
  return blocks.map((block) => new X509Certificate(block));
}

export function validateTlsCertificateBundle(input: {
  readonly certificatePem: Buffer | string;
  readonly privateKeyPem: Buffer | string;
  readonly expectedHostnames: readonly string[];
  readonly expectedFingerprintSha256?: string;
  readonly trustedRootCertificates?: readonly string[];
  readonly now?: Date;
}): ParsedTlsCertificate {
  const chain = extractPemCertificates(input.certificatePem);
  if (chain.length < 2) {
    throw new Error("Certificate chain does not include an issuing certificate");
  }
  const leaf = chain[0]!;
  const now = input.now ?? new Date();

  for (let index = 0; index < chain.length; index += 1) {
    const cert = chain[index]!;
    const notBefore = new Date(cert.validFrom);
    const notAfter = new Date(cert.validTo);
    if (Number.isNaN(notBefore.getTime()) || Number.isNaN(notAfter.getTime())) {
      throw new Error("Certificate validity timestamps are invalid");
    }
    if (now < notBefore || now >= notAfter) {
      throw new Error("Certificate is expired or not yet valid");
    }
    const issuer = chain[index + 1];
    if (issuer) {
      if (!issuer.ca || !cert.checkIssued(issuer) || !cert.verify(issuer.publicKey)) {
        throw new Error("Certificate chain signature verification failed");
      }
    }
  }
  const lastCertificate = chain.at(-1)!;
  const trustedRoots = input.trustedRootCertificates
    ? input.trustedRootCertificates.map(
      (certificatePem) => new X509Certificate(certificatePem),
    )
    : systemTrustRoots;
  const anchoredInTrustedRoot = trustedRoots.some((root) =>
    lastCertificate.fingerprint256 === root.fingerprint256 ||
    (lastCertificate.checkIssued(root) && lastCertificate.verify(root.publicKey)),
  );
  if (!anchoredInTrustedRoot) {
    throw new Error("Certificate chain is not anchored in a trusted root");
  }

  const privateKey = createPrivateKey(input.privateKeyPem);
  if (!leaf.checkPrivateKey(privateKey)) {
    throw new Error("Certificate private key does not match public key");
  }

  const parsed = parseTlsCertificate(Buffer.from(leaf.toString()));
  if (
    input.expectedFingerprintSha256 &&
    parsed.fingerprintSha256 !== input.expectedFingerprintSha256.toLowerCase()
  ) {
    throw new Error("Certificate fingerprint does not match expected runtime metadata");
  }
  if (
    input.expectedHostnames.length === 0 ||
    !input.expectedHostnames.every((hostname) =>
      tlsCertificateMatchesHostname(parsed, hostname),
    )
  ) {
    throw new Error("Certificate SANs do not match all expected hostnames");
  }
  return parsed;
}
