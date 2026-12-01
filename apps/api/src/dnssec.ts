import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPublicKey,
  createPrivateKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
} from "node:crypto";
import ipaddr from "ipaddr.js";

export type DnssecKeyRole = "KSK" | "ZSK";

export interface DnssecPublicKey {
  readonly keyTag: number;
  readonly algorithm: number;
  readonly flags: number;
  readonly protocol: 3;
  readonly publicKey: Buffer;
  readonly publicKeyBase64: string;
  readonly publicKeyHash: string;
  readonly ds: DnssecDsRecord;
}

export interface DnssecDsRecord {
  readonly keyTag: number;
  readonly algorithm: number;
  readonly digestType: number;
  readonly digest: string;
}

export interface DnssecKeyPair {
  readonly public: DnssecPublicKey;
  readonly privateDer: Buffer;
  readonly privatePem: string;
  readonly privateEncrypted: Buffer;
  readonly privateIv: Buffer;
  readonly privateTag: Buffer;
}

export interface DnssecRrsig {
  readonly ownerName: string;
  readonly typeCovered: string;
  readonly keyTag: number;
  readonly algorithm: number;
  readonly labels: number;
  readonly originalTtl: number;
  readonly inceptionEpoch: number;
  readonly expirationEpoch: number;
  readonly signersName: string;
  readonly signature: Buffer;
}

export interface DnssecNsec {
  readonly ownerName: string;
  readonly nextDomain: string;
  readonly rrtypes: readonly string[];
}

export interface DnssecRecordData {
  readonly type: string;
  readonly content: string;
  readonly priority: number;
  readonly weight: number;
  readonly port: number;
  readonly caaFlags: number;
  readonly caaTag: string;
  readonly ttl?: number;
  readonly mname?: string;
  readonly rname?: string;
  readonly serial?: number;
  readonly refresh?: number;
  readonly retry?: number;
  readonly expire?: number;
  readonly minimum?: number;
  readonly nextDomain?: string;
  readonly rrtypes?: readonly string[];
}

const typeNumbers: Record<string, number> = {
  A: 1,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  PTR: 12,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  SRV: 33,
  RRSIG: 46,
  NSEC: 47,
  DNSKEY: 48,
  CAA: 257,
};

function normalizeName(name: string): string {
  return name.trim().toLowerCase().replace(/\.$/, "");
}

function encodeName(name: string): Buffer {
  const normalized = normalizeName(name);
  const chunks: Buffer[] = [];
  if (!normalized) {
    return Buffer.from([0]);
  }
  for (const label of normalized.split(".")) {
    const value = Buffer.from(label, "utf8");
    if (value.length === 0 || value.length > 63) {
      throw new Error("Invalid DNS name label");
    }
    chunks.push(Buffer.from([value.length]), value);
  }
  chunks.push(Buffer.from([0]));
  return Buffer.concat(chunks);
}

function encodeUint16(value: number): Buffer {
  const result = Buffer.alloc(2);
  result.writeUInt16BE(value);
  return result;
}

function encodeUint32(value: number): Buffer {
  const result = Buffer.alloc(4);
  result.writeUInt32BE(value);
  return result;
}

export function dnskeyDsDigest(
  ownerName: string,
  publicKey: Pick<DnssecPublicKey, "flags" | "algorithm" | "publicKey">,
): string {
  const dnskeyRdata = Buffer.concat([
    encodeUint16(publicKey.flags),
    Buffer.from([3, publicKey.algorithm]),
    publicKey.publicKey,
  ]);
  return createHash("sha256")
    .update(encodeName(ownerName))
    .update(dnskeyRdata)
    .digest("hex")
    .toUpperCase();
}

export function dnssecSnapshotHash(
  zoneSourceHash: string,
  keyTags: readonly number[],
): string {
  return createHash("sha256")
    .update(zoneSourceHash)
    .update("\0")
    .update([...keyTags].sort((left, right) => left - right).join(","))
    .digest("hex");
}

function masterKeyBytes(value: string): Buffer {
  if (/^[a-f0-9]{64}$/i.test(value)) {
    return Buffer.from(value, "hex");
  }
  if (/^[A-Za-z0-9_-]{43}$/.test(value)) {
    return Buffer.from(
      value.replaceAll("-", "+").replaceAll("_", "/") + "=",
      "base64",
    );
  }
  throw new Error("DNSSEC master key has an invalid encoding");
}

export function encryptPrivateKey(
  privateDer: Buffer,
  masterKey: string,
): { readonly encrypted: Buffer; readonly iv: Buffer; readonly tag: Buffer } {
  const key = masterKeyBytes(masterKey);
  if (key.length !== 32) throw new Error("DNSSEC master key must be 32 bytes");
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(privateDer), cipher.final()]);
  return { encrypted, iv, tag: cipher.getAuthTag() };
}

export function decryptPrivateKey(
  encrypted: Buffer,
  iv: Buffer,
  tag: Buffer,
  masterKey: string,
): Buffer {
  const key = masterKeyBytes(masterKey);
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]);
}

export function derSignatureToRaw(signature: Buffer): Buffer {
  let offset = 0;
  if (signature[offset++] !== 0x30) throw new Error("Invalid DER signature");
  const sequenceLength = signature[offset++] ?? 0;
  if ((sequenceLength & 0x80) !== 0) {
    const lengthBytes = sequenceLength & 0x7f;
    offset += lengthBytes;
  }
  if (signature[offset++] !== 0x02) throw new Error("Invalid DER signature");
  const rLength = signature[offset++] ?? 0;
  const rStart = offset;
  if (rLength === 33 && signature[rStart] === 0) offset += 1;
  const r = signature.subarray(offset, rStart + rLength);
  offset = rStart + rLength;
  if (signature[offset++] !== 0x02) throw new Error("Invalid DER signature");
  const sLength = signature[offset++] ?? 0;
  const sStart = offset;
  if (sLength === 33 && signature[sStart] === 0) offset += 1;
  const s = signature.subarray(offset, sStart + sLength);
  const toFixedWidth = (value: Buffer): Buffer => {
    if (value.length > 32) return value.subarray(value.length - 32);
    if (value.length === 32) return value;
    return Buffer.concat([Buffer.alloc(32 - value.length), value]);
  };
  return Buffer.concat([
    toFixedWidth(r),
    toFixedWidth(s),
  ]);
}

function rawSignatureToDer(raw: Buffer): Buffer {
  if (raw.length !== 64) throw new Error("Invalid DNSSEC signature length");
  const encodeInteger = (value: Buffer): Buffer => {
    let start = 0;
    while (start < value.length - 1 && value[start] === 0) start += 1;
    let integer = value.subarray(start);
    if (integer[0]! & 0x80) integer = Buffer.concat([Buffer.from([0]), integer]);
    return Buffer.concat([Buffer.from([0x02, integer.length]), integer]);
  };
  const sequence = Buffer.concat([
    encodeInteger(raw.subarray(0, 32)),
    encodeInteger(raw.subarray(32, 64)),
  ]);
  return Buffer.concat([Buffer.from([0x30, sequence.length]), sequence]);
}

function keyTag(flags: number, protocol: number, algorithm: number, publicKey: Buffer): number {
  const wire = Buffer.concat([
    encodeUint16(flags),
    Buffer.from([protocol, algorithm]),
    publicKey,
  ]);
  let accumulator = 0;
  for (let index = 0; index < wire.length; index += 1) {
    accumulator += index % 2 === 0
      ? (wire[index]! & 0xff) << 8
      : wire[index]! & 0xff;
  }
  accumulator += (accumulator >>> 16) & 0xffff;
  return accumulator & 0xffff;
}

export function generateDnssecKeyPair(
  role: DnssecKeyRole,
  masterKey: string,
  ownerName: string,
): DnssecKeyPair {
  const flags = role === "KSK" ? 257 : 256;
  const generated = generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const publicPem = generated.publicKey as unknown as string;
  const privatePemSource = generated.privateKey as unknown as string;
  const privateKeyObject = createPrivateKey(privatePemSource);
  const privateDer = privateKeyObject.export({
    type: "pkcs8",
    format: "der",
  }) as Buffer;
  const privatePem = privateKeyObject.export({
    type: "pkcs8",
    format: "pem",
  }) as string;
  const publicJwk = createPublicKey(publicPem).export({
    format: "jwk",
  }) as JsonWebKey;
  if (!publicJwk.x || !publicJwk.y) {
    throw new Error("P-256 key generation did not return required key material");
  }
  const decodeCoordinate = (value: string): Buffer =>
    Buffer.from(
      value.replaceAll("-", "+").replaceAll("_", "/") +
        "=".repeat((4 - (value.length % 4)) % 4),
      "base64",
    );
  const publicKey = Buffer.concat([
    decodeCoordinate(publicJwk.x),
    decodeCoordinate(publicJwk.y),
  ]);
  const algorithm = 13;
  const tag = keyTag(flags, 3, algorithm, publicKey);
  const publicKeyHash = createHash("sha256").update(publicKey).digest("hex");
  const dsDigest = dnskeyDsDigest(ownerName, {
    flags,
    algorithm,
    publicKey,
  });
  const encrypted = encryptPrivateKey(Buffer.from(privatePem, "utf8"), masterKey);
  return {
    public: {
      keyTag: tag,
      algorithm,
      flags,
      protocol: 3,
      publicKey,
      publicKeyBase64: publicKey.toString("base64"),
      publicKeyHash,
      ds: {
        keyTag: tag,
        algorithm,
        digestType: 2,
        digest: dsDigest,
      },
    },
    privateDer,
    privatePem,
    privateEncrypted: encrypted.encrypted,
    privateIv: encrypted.iv,
    privateTag: encrypted.tag,
  };
}

export function dnskeyFromPublicKey(
  publicKey: Buffer,
  keyTag: number,
  flags: number,
): Buffer {
  if (publicKey.length !== 64) {
    throw new Error("DNSKEY public key must contain the 64-byte P-256 coordinates");
  }
  return Buffer.concat([
    encodeUint16(flags),
    Buffer.from([3, 13]),
    publicKey,
  ]);
}

export function verifyDs(
  ds: DnssecDsRecord,
  publicKey: DnssecPublicKey,
  ownerName: string,
): boolean {
  if (
    ds.keyTag !== publicKey.keyTag ||
    ds.algorithm !== publicKey.algorithm ||
    ds.digestType !== 2
  ) {
    return false;
  }
  return ds.digest.toUpperCase() === dnskeyDsDigest(ownerName, publicKey);
}

function rdataWire(record: DnssecRecordData): Buffer {
  switch (record.type) {
    case "A": {
      const address = ipaddr.parse(record.content);
      if (address.kind() !== "ipv4") throw new Error("Invalid A address");
      return Buffer.from(address.toByteArray());
    }
    case "AAAA": {
      const address = ipaddr.parse(record.content);
      if (address.kind() !== "ipv6") throw new Error("Invalid AAAA address");
      return Buffer.from(address.toByteArray());
    }
    case "NS":
    case "CNAME":
    case "PTR":
      return encodeName(record.content);
    case "MX":
      return Buffer.concat([
        encodeUint16(record.priority),
        encodeName(record.content),
      ]);
    case "SOA":
      if (
        record.mname === undefined ||
        record.rname === undefined ||
        record.serial === undefined ||
        record.refresh === undefined ||
        record.retry === undefined ||
        record.expire === undefined ||
        record.minimum === undefined
      ) {
        throw new Error("SOA record is missing required fields");
      }
      return Buffer.concat([
        encodeName(record.mname),
        encodeName(record.rname),
        encodeUint32(record.serial),
        encodeUint32(record.refresh),
        encodeUint32(record.retry),
        encodeUint32(record.expire),
        encodeUint32(record.minimum),
      ]);
    case "TXT": {
      const data = Buffer.from(record.content, "utf8");
      if (data.length > 255) {
        const chunks: Buffer[] = [];
        for (let offset = 0; offset < data.length; offset += 255) {
          const chunk = data.subarray(offset, offset + 255);
          chunks.push(Buffer.from([chunk.length]), chunk);
        }
        return Buffer.concat(chunks);
      }
      return Buffer.concat([Buffer.from([data.length]), data]);
    }
    case "SRV":
      return Buffer.concat([
        encodeUint16(record.priority),
        encodeUint16(record.weight),
        encodeUint16(record.port),
        encodeName(record.content),
      ]);
    case "CAA": {
      const tag = Buffer.from(record.caaTag, "ascii");
      const value = Buffer.from(record.content, "utf8");
      return Buffer.concat([
        Buffer.from([record.caaFlags]),
        Buffer.from([tag.length]),
        tag,
        value,
      ]);
    }
    case "DNSKEY": {
      const publicKey = Buffer.from(record.content, "base64");
      if (publicKey.length !== 64) throw new Error("Invalid DNSKEY public key");
      return Buffer.concat([
        encodeUint16(record.caaFlags),
        Buffer.from([3, 13]),
        publicKey,
      ]);
    }
    case "NSEC":
      if (!record.nextDomain || !record.rrtypes) {
        throw new Error("NSEC record is missing required fields");
      }
      return Buffer.concat([
        encodeName(record.nextDomain),
        encodeTypeBitmaps(record.rrtypes),
      ]);
    default:
      throw new Error(`Unsupported DNSSEC record type ${record.type}`);
  }
}

export function signRrset(
  ownerName: string,
  typeCovered: string,
  ttl: number,
  records: readonly DnssecRecordData[],
  privateKeyPem: string,
  publicKey: DnssecPublicKey,
  signersName: string,
  inception: Date,
  expiration: Date,
): DnssecRrsig {
  const labels = normalizeName(ownerName).split(".").filter(Boolean).length;
  const rrsigHeader = Buffer.concat([
    encodeUint16(typeNumbers[typeCovered] ?? 0),
    Buffer.from([publicKey.algorithm]),
    Buffer.from([labels]),
    encodeUint32(ttl),
    encodeUint32(Math.floor(expiration.getTime() / 1000)),
    encodeUint32(Math.floor(inception.getTime() / 1000)),
    encodeUint16(publicKey.keyTag),
    encodeName(signersName),
  ]);

  const rrset: Buffer[] = [];
  for (const record of records) {
    const rdata = rdataWire(record);
    rrset.push(Buffer.concat([
      encodeName(ownerName),
      encodeUint16(typeNumbers[typeCovered] ?? 0),
      encodeUint16(1),
      encodeUint32(ttl),
      encodeUint16(rdata.length),
      rdata,
    ]));
  }
  const canonical = Buffer.concat([rrsigHeader, ...rrset.sort((a, b) => a.compare(b))]);
  const der = sign("sha256", canonical, {
    key: createPrivateKey(privateKeyPem),
    dsaEncoding: "der",
  });
  const raw = derSignatureToRaw(der);
  return {
    ownerName: normalizeName(ownerName),
    typeCovered,
    keyTag: publicKey.keyTag,
    algorithm: publicKey.algorithm,
    labels,
    originalTtl: ttl,
    inceptionEpoch: Math.floor(inception.getTime() / 1000),
    expirationEpoch: Math.floor(expiration.getTime() / 1000),
    signersName: normalizeName(signersName),
    signature: raw,
  };
}

export function verifyRrsig(
  rrsig: DnssecRrsig,
  records: readonly DnssecRecordData[],
  publicKey: DnssecPublicKey,
  now = new Date(),
): boolean {
  if (
    rrsig.keyTag !== publicKey.keyTag ||
    rrsig.algorithm !== publicKey.algorithm ||
    rrsig.expirationEpoch * 1000 < now.getTime() ||
    rrsig.inceptionEpoch * 1000 > now.getTime()
  ) {
    return false;
  }
  const rrsigHeader = Buffer.concat([
    encodeUint16(typeNumbers[rrsig.typeCovered] ?? 0),
    Buffer.from([rrsig.algorithm]),
    Buffer.from([rrsig.labels]),
    encodeUint32(rrsig.originalTtl),
    encodeUint32(rrsig.expirationEpoch),
    encodeUint32(rrsig.inceptionEpoch),
    encodeUint16(rrsig.keyTag),
    encodeName(rrsig.signersName),
  ]);
  const rrset: Buffer[] = [];
  for (const record of records) {
    const rdata = rdataWire(record);
    rrset.push(Buffer.concat([
      encodeName(rrsig.ownerName),
      encodeUint16(typeNumbers[rrsig.typeCovered] ?? 0),
      encodeUint16(1),
      encodeUint32(rrsig.originalTtl),
      encodeUint16(rdata.length),
      rdata,
    ]));
  }
  const canonical = Buffer.concat([rrsigHeader, ...rrset.sort((a, b) => a.compare(b))]);
  const raw = rrsig.signature;
  if (raw.length !== 64) return false;
  const der = rawSignatureToDer(raw);
  const x = publicKey.publicKey.subarray(0, 32).toString("base64url");
  const y = publicKey.publicKey.subarray(32, 64).toString("base64url");
  const publicKeyObject = createPublicKey({
    key: {
      kty: "EC",
      crv: "P-256",
      x,
      y,
    },
    format: "jwk",
  });
  return verify(
    "sha256",
    canonical,
    { key: publicKeyObject, dsaEncoding: "der" },
    der,
  );
}

export function buildNsec(
  ownerName: string,
  nextDomain: string,
  rrtypes: readonly string[],
): DnssecNsec {
  const uniqueTypes = [...new Set(rrtypes)].sort((left, right) =>
    (typeNumbers[left] ?? 0) - (typeNumbers[right] ?? 0),
  );
  return {
    ownerName: normalizeName(ownerName),
    nextDomain: normalizeName(nextDomain),
    rrtypes: uniqueTypes,
  };
}

function encodeTypeBitmaps(rrtypes: readonly string[]): Buffer {
  const windows = new Map<number, number[]>();
  for (const rrtype of new Set(rrtypes)) {
    const type = typeNumbers[rrtype];
    if (type === undefined) {
      throw new Error(`Unsupported NSEC RR type ${rrtype}`);
    }
    const window = Math.floor(type / 256);
    const offset = type % 256;
    const bitmap = windows.get(window) ?? [];
    bitmap[Math.floor(offset / 8)] =
      (bitmap[Math.floor(offset / 8)] ?? 0) | (1 << (7 - (offset % 8)));
    windows.set(window, bitmap);
  }
  return Buffer.concat(
    [...windows.entries()]
      .sort(([left], [right]) => left - right)
      .map(([window, bitmap]) =>
        Buffer.from([window, bitmap.length, ...bitmap]),
      ),
  );
}

export function compareCanonicalDnsNames(left: string, right: string): number {
  const leftLabels = normalizeName(left).split(".").reverse();
  const rightLabels = normalizeName(right).split(".").reverse();
  const sharedLength = Math.min(leftLabels.length, rightLabels.length);
  for (let index = 0; index < sharedLength; index += 1) {
    const compared = Buffer.from(leftLabels[index]!, "ascii").compare(
      Buffer.from(rightLabels[index]!, "ascii"),
    );
    if (compared !== 0) return compared;
  }
  return leftLabels.length - rightLabels.length;
}
