import { createHash } from "node:crypto";
import dgram from "node:dgram";
import net from "node:net";
import dnsPacket, {
  AUTHORITATIVE_ANSWER,
  CHECKING_DISABLED,
  DNSSEC_OK,
  RECURSION_DESIRED,
  TRUNCATED_RESPONSE,
  type Answer,
  type DecodedPacket,
  type Packet,
} from "dns-packet";
import type { PrismaClient } from "./generated/prisma/client.js";
import {
  compareCanonicalDnsNames,
  dnssecSnapshotHash,
  verifyRrsig,
  type DnssecPublicKey,
  type DnssecRecordData,
} from "./dnssec.js";

export type AuthoritativeRecordType =
  | "A"
  | "AAAA"
  | "CNAME"
  | "MX"
  | "TXT"
  | "NS"
  | "SOA"
  | "SRV"
  | "CAA"
  | "PTR";

export interface AuthoritativeRecord {
  readonly name: string;
  readonly type: AuthoritativeRecordType;
  readonly content: string;
  readonly ttl: number;
  readonly priority: number;
  readonly weight: number;
  readonly port: number;
  readonly caaFlags: number;
  readonly caaTag: string;
}

export interface AuthoritativeSoa {
  readonly mname: string;
  readonly rname: string;
  readonly serial: number;
  readonly refresh: number;
  readonly retry: number;
  readonly expire: number;
  readonly minimum: number;
  readonly ttl: number;
}

export interface AuthoritativeZone {
  readonly id: string;
  readonly organizationId: string;
  readonly domain: string;
  readonly defaultTtl: number;
  readonly version: number;
  readonly serial: number;
  readonly sourceHash: string;
  readonly dnssecEnabled: boolean;
  readonly signedSourceHash: string | null;
  readonly records: readonly AuthoritativeRecord[];
  readonly soa: AuthoritativeSoa | null;
  readonly dnssecKeys: readonly {
    readonly flags: number;
    readonly keyTag: number;
    readonly algorithm: number;
    readonly publicKey: Buffer;
  }[];
  readonly dnssecSignatures: readonly {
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
  }[];
  readonly dnssecNsecs: readonly {
    readonly ownerName: string;
    readonly nextDomain: string;
    readonly rrtypes: readonly string[];
  }[];
}

export interface AuthoritativeQueryResult {
  readonly rcode: "NOERROR" | "NXDOMAIN" | "REFUSED" | "SERVFAIL";
  readonly answerCount: number;
  readonly authorityCount: number;
  readonly zoneMatched: boolean;
  readonly durationMs: number;
  readonly zoneName: string | null;
  readonly organizationId: string | null;
}

export interface DnsTelemetrySink {
  record(event: {
    readonly organizationId: string;
    readonly zoneName: string;
    readonly queryType: string;
    readonly rcode: string;
    readonly timestampMs: number;
  }): void;
}

export interface AuthoritativeServiceStatus {
  readonly mode: "LOCAL" | "SIMULATED" | "BLOCKED";
  readonly listening: boolean;
  readonly udpHost: string;
  readonly udpPort: number | null;
  readonly tcpHost: string;
  readonly tcpPort: number | null;
  readonly loadedZoneCount: number;
  readonly queryCount: number;
  readonly refusedPacketCount: number;
  readonly malformedPacketCount: number;
  readonly rateLimitedPacketCount: number;
  readonly startedAt: string | null;
  readonly publicOperational: false;
}

function normalizeName(name: string): string {
  return name.trim().toLowerCase().replace(/\.$/, "");
}

function ownerName(zoneDomain: string, recordName: string): string {
  if (recordName === "@") return zoneDomain;
  return `${normalizeName(recordName)}.${zoneDomain}`;
}

export function computeAuthoritativeSourceHash(
  zone: {
    readonly domain: string;
    readonly defaultTtl: number;
    readonly soa:
      | {
          readonly serial: bigint;
          readonly mname: string;
          readonly rname: string;
          readonly refresh: bigint;
          readonly retry: bigint;
          readonly expire: bigint;
          readonly minimum: bigint;
          readonly ttl: number;
        }
      | null;
  },
  records: readonly AuthoritativeRecord[],
): string {
  return createHash("sha256")
    .update(JSON.stringify({
      domain: zone.domain,
      defaultTtl: zone.defaultTtl,
      soa: zone.soa
        ? {
            serial: zone.soa.serial.toString(),
            mname: zone.soa.mname,
            rname: zone.soa.rname,
            refresh: zone.soa.refresh.toString(),
            retry: zone.soa.retry.toString(),
            expire: zone.soa.expire.toString(),
            minimum: zone.soa.minimum.toString(),
            ttl: zone.soa.ttl,
          }
        : null,
      records: [...records].sort((left, right) =>
        JSON.stringify(left).localeCompare(JSON.stringify(right)),
      ),
    }))
    .digest("hex");
}

function soaSerial(
  previousSerial: number,
  previousHash: string | null,
  nextHash: string,
): number {
  if (previousHash === nextHash) return previousSerial;
  if (previousSerial === 0) {
    const date = new Date();
    const serial = Number(
      `${date.getUTCFullYear()}${String(date.getUTCMonth() + 1).padStart(2, "0")}${String(date.getUTCDate()).padStart(2, "0")}01`,
    );
    return serial > previousSerial ? serial : previousSerial + 1;
  }
  return previousSerial >= 0xffffffff
    ? 1
    : previousSerial + 1;
}

export class AuthoritativeZoneManager {
  private zones = new Map<string, AuthoritativeZone>();
  private blockedZones = new Set<string>();

  constructor(private readonly prisma: PrismaClient) {}

  getZoneCount(): number {
    return this.zones.size;
  }

  getZone(domain: string): AuthoritativeZone | null {
    return this.zones.get(normalizeName(domain)) ?? null;
  }

  markZoneUnavailable(domain: string): void {
    this.blockedZones.add(normalizeName(domain));
  }

  serialForSource(domain: string, storedSerial: number, nextHash: string): number {
    const previous = this.zones.get(normalizeName(domain));
    const previousIdentity = previous?.dnssecEnabled
      ? previous.signedSourceHash ?? previous.sourceHash
      : previous?.sourceHash ?? null;
    return soaSerial(storedSerial, previousIdentity, nextHash);
  }

  listZones(): readonly AuthoritativeZone[] {
    return [...this.zones.values()].sort((left, right) =>
      left.domain.localeCompare(right.domain),
    );
  }

  async reloadAll(): Promise<{
    readonly loaded: number;
    readonly failed: number;
    readonly failedZones: readonly { readonly domain: string; readonly reason: string }[];
  }> {
    const nextZones = new Map<string, AuthoritativeZone>();
    const activatedDomains = new Set<string>();
    const failedZones: Array<{ domain: string; reason: string }> = [];
    let failed = 0;
    const zones = await this.prisma.dnsZone.findMany({
      where: {
        status: { in: ["ACTIVE", "PAUSED", "ERROR"] },
      },
      select: {
        id: true,
        organizationId: true,
        domain: true,
        defaultTtl: true,
        soa: true,
        records: {
          select: {
            name: true,
            type: true,
            content: true,
            ttl: true,
            priority: true,
            weight: true,
            port: true,
            caaFlags: true,
            caaTag: true,
          },
        },
        dnssecKeys: {
          where: { status: { in: ["ACTIVE", "ROLLOVER"] } },
          select: {
            flags: true,
            keyTag: true,
            algorithm: true,
            publicKey: true,
          },
        },
        dnssecSignatures: {
          select: {
            ownerName: true,
            typeCovered: true,
            keyTag: true,
            algorithm: true,
            labels: true,
            originalTtl: true,
            inceptionEpoch: true,
            expirationEpoch: true,
            signersName: true,
            signature: true,
            sourceHash: true,
          },
        },
        dnssecNsecs: {
          select: {
            ownerName: true,
            nextDomain: true,
            rrtypes: true,
            sourceHash: true,
          },
        },
        dnssecState: {
          select: {
            status: true,
            signedSerial: true,
            signedSourceHash: true,
          },
        },
      },
    });

    const eligibleDomains = new Set(zones.map((zone) => normalizeName(zone.domain)));
    for (const [domain, existing] of this.zones) {
      if (!eligibleDomains.has(domain)) continue;
      nextZones.set(domain, existing);
    }

    for (const zone of zones) {
      try {
        const records: AuthoritativeRecord[] = zone.records.map((record) => ({
          name: normalizeName(record.name),
          type: record.type as AuthoritativeRecordType,
          content: record.content,
          ttl: record.ttl,
          priority: record.priority,
          weight: record.weight,
          port: record.port,
          caaFlags: record.caaFlags,
          caaTag: record.caaTag,
        }));
        const hash = computeAuthoritativeSourceHash(zone, records);
        const previous = this.zones.get(normalizeName(zone.domain));
        const activeKeys = zone.dnssecKeys.filter(
          (key) => key.publicKey.length > 0,
        );
        const snapshotHash = dnssecSnapshotHash(
          hash,
          activeKeys.map((key) => key.keyTag),
        );
        const dnssecEnabled =
          zone.dnssecState !== null &&
          zone.dnssecState.status !== "DISABLED";
        const previousIdentity = previous?.dnssecEnabled
          ? previous.signedSourceHash ?? previous.sourceHash
          : previous?.sourceHash ?? null;
        const signedSnapshotMatchesData =
          dnssecEnabled &&
          zone.dnssecState?.status === "VALID" &&
          zone.dnssecState.signedSourceHash === snapshotHash;
        const calculatedSerial = zone.soa
          ? soaSerial(
              Number(zone.soa.serial),
              previousIdentity,
              dnssecEnabled ? snapshotHash : hash,
            )
          : soaSerial(
              previous?.serial ?? 0,
              previousIdentity,
              dnssecEnabled ? snapshotHash : hash,
            );
        const serial = signedSnapshotMatchesData
          ? Number(zone.dnssecState!.signedSerial)
          : calculatedSerial;
        const soa = zone.soa
          ? {
              mname: normalizeName(zone.soa.mname),
              rname: normalizeName(zone.soa.rname),
              serial,
              refresh: Number(zone.soa.refresh),
              retry: Number(zone.soa.retry),
              expire: Number(zone.soa.expire),
              minimum: Number(zone.soa.minimum),
              ttl: zone.soa.ttl,
            }
          : null;
        const signedSnapshotCurrent =
          signedSnapshotMatchesData &&
          Number(zone.dnssecState!.signedSerial) === serial;
        if (dnssecEnabled && !signedSnapshotCurrent) {
          if (!previous?.dnssecEnabled) {
            nextZones.delete(normalizeName(zone.domain));
          }
          failed += 1;
          failedZones.push({
            domain: zone.domain,
            reason: "Signed snapshot version or SOA serial does not match zone data",
          });
          continue;
        }
        const keys = activeKeys.map((key) => ({
            flags: key.flags,
            keyTag: key.keyTag,
            algorithm: key.algorithm,
            publicKey: Buffer.from(key.publicKey, "base64"),
          }));
        const signatures = signedSnapshotCurrent
          ? zone.dnssecSignatures.filter((signature) =>
              signature.sourceHash === snapshotHash,
            )
          : [];
        const nsecs = signedSnapshotCurrent
          ? zone.dnssecNsecs.filter((nsec) =>
              nsec.sourceHash === snapshotHash,
            )
          : [];
        if (
          dnssecEnabled &&
          !this.validateSignedSnapshot(
            zone.domain,
            zone.defaultTtl,
            soa,
            records,
            keys,
            signatures,
            nsecs,
          )
        ) {
          if (!previous?.dnssecEnabled) {
            nextZones.delete(normalizeName(zone.domain));
          }
          failed += 1;
          failedZones.push({
            domain: zone.domain,
            reason: "One or more signed RRsets failed cryptographic validation",
          });
          continue;
        }
        const loaded: AuthoritativeZone = {
          id: zone.id,
          organizationId: zone.organizationId,
          domain: normalizeName(zone.domain),
          defaultTtl: zone.defaultTtl,
          version: (previous?.version ?? 0) + (previous?.sourceHash === hash ? 0 : 1),
          serial,
          sourceHash: hash,
          records,
          soa,
          dnssecEnabled,
          signedSourceHash: signedSnapshotCurrent ? snapshotHash : null,
          dnssecKeys: dnssecEnabled ? keys : [],
          dnssecSignatures: signatures.map((signature) => ({
            ownerName: signature.ownerName,
            typeCovered: signature.typeCovered,
            keyTag: signature.keyTag,
            algorithm: signature.algorithm,
            labels: signature.labels,
            originalTtl: signature.originalTtl,
            inceptionEpoch: signature.inceptionEpoch,
            expirationEpoch: signature.expirationEpoch,
            signersName: signature.signersName,
            signature: Buffer.from(signature.signature, "base64"),
          })),
          dnssecNsecs: nsecs.map((nsec) => ({
            ownerName: nsec.ownerName,
            nextDomain: nsec.nextDomain,
            rrtypes: nsec.rrtypes,
          })),
        };
        nextZones.set(normalizeName(zone.domain), loaded);
        activatedDomains.add(normalizeName(zone.domain));
      } catch (error) {
        const domain = normalizeName(zone.domain);
        if (!this.zones.get(domain)?.dnssecEnabled) {
          nextZones.delete(domain);
        }
        failed += 1;
        failedZones.push({
          domain: zone.domain,
          reason: error instanceof Error
            ? error.message
            : "Zone snapshot could not be loaded",
        });
      }
    }
    this.zones = nextZones;
    for (const domain of activatedDomains) {
      this.blockedZones.delete(domain);
    }
    return { loaded: nextZones.size, failed, failedZones };
  }

  private validateSignedSnapshot(
    domain: string,
    defaultTtl: number,
    soa: AuthoritativeSoa | null,
    records: readonly AuthoritativeRecord[],
    keys: readonly {
      readonly flags: number;
      readonly keyTag: number;
      readonly algorithm: number;
      readonly publicKey: Buffer;
    }[],
    signatures: readonly {
      readonly ownerName: string;
      readonly typeCovered: string;
      readonly keyTag: number;
      readonly algorithm: number;
      readonly labels: number;
      readonly originalTtl: number;
      readonly inceptionEpoch: number;
      readonly expirationEpoch: number;
      readonly signersName: string;
      readonly signature: string;
    }[],
    nsecs: readonly {
      readonly ownerName: string;
      readonly nextDomain: string;
      readonly rrtypes: readonly string[];
    }[],
  ): boolean {
    if (keys.length === 0 || signatures.length === 0 || nsecs.length === 0) {
      return false;
    }
    const rrsets = new Map<string, DnssecRecordData[]>();
    for (const record of records) {
      const owner = ownerName(domain, record.name);
      const key = `${owner}|${record.type}`;
      const rrset = rrsets.get(key) ?? [];
      rrset.push({ ...record });
      rrsets.set(key, rrset);
    }
    if (soa) {
      rrsets.set(`${domain}|SOA`, [{
        type: "SOA",
        content: "",
        priority: 0,
        weight: 0,
        port: 0,
        caaFlags: 0,
        caaTag: "",
        ttl: soa.ttl,
        mname: soa.mname,
        rname: soa.rname,
        serial: soa.serial,
        refresh: soa.refresh,
        retry: soa.retry,
        expire: soa.expire,
        minimum: soa.minimum,
      }]);
    }
    const dnskeyRecords: DnssecRecordData[] = keys.map((key) => ({
      type: "DNSKEY",
      content: key.publicKey.toString("base64"),
      priority: 0,
      weight: 0,
      port: 0,
      caaFlags: key.flags,
      caaTag: "",
      ttl: defaultTtl,
    }));
    rrsets.set(`${domain}|DNSKEY`, dnskeyRecords);
    for (const nsec of nsecs) {
      rrsets.set(`${nsec.ownerName}|NSEC`, [{
        type: "NSEC",
        content: "",
        priority: 0,
        weight: 0,
        port: 0,
        caaFlags: 0,
        caaTag: "",
        ttl: defaultTtl,
        nextDomain: nsec.nextDomain,
        rrtypes: nsec.rrtypes,
      }]);
    }

    const publicKeys = new Map<number, DnssecPublicKey>();
    for (const key of keys) {
      publicKeys.set(key.keyTag, {
        keyTag: key.keyTag,
        algorithm: key.algorithm,
        flags: key.flags,
        protocol: 3,
        publicKey: key.publicKey,
        publicKeyBase64: key.publicKey.toString("base64"),
        publicKeyHash: "",
        ds: {
          keyTag: key.keyTag,
          algorithm: key.algorithm,
          digestType: 2,
          digest: "",
        },
      });
    }
    const verifiedSets = new Set<string>();
    const now = new Date();
    for (const signature of signatures) {
      const setKey = `${signature.ownerName}|${signature.typeCovered}`;
      const rrset = rrsets.get(setKey);
      const publicKey = publicKeys.get(signature.keyTag);
      if (!rrset || !publicKey || signature.algorithm !== publicKey.algorithm) {
        return false;
      }
      const valid = verifyRrsig(
        {
          ownerName: signature.ownerName,
          typeCovered: signature.typeCovered,
          keyTag: signature.keyTag,
          algorithm: signature.algorithm,
          labels: signature.labels,
          originalTtl: signature.originalTtl,
          inceptionEpoch: signature.inceptionEpoch,
          expirationEpoch: signature.expirationEpoch,
          signersName: signature.signersName,
          signature: Buffer.from(signature.signature, "base64"),
        },
        rrset,
        publicKey,
        now,
      );
      if (!valid) return false;
      verifiedSets.add(setKey);
    }
    return [...rrsets.keys()].every((key) => verifiedSets.has(key));
  }

  clear(): void {
    this.zones = new Map();
    this.blockedZones.clear();
  }

  loadSnapshot(zones: readonly AuthoritativeZone[]): void {
    const nextZones = new Map<string, AuthoritativeZone>();
    for (const zone of zones) {
      if (
        !normalizeName(zone.domain) ||
        zone.records.some((record) => {
          const owner = ownerName(zone.domain, record.name);
          return owner.length === 0 || owner.length > 253;
        })
      ) {
        throw new Error("Invalid authoritative zone snapshot");
      }
      nextZones.set(normalizeName(zone.domain), {
        ...zone,
        domain: normalizeName(zone.domain),
      });
    }
    this.zones = nextZones;
    this.blockedZones.clear();
  }

  query(
    name: string,
    type: string,
    dnssecOk = false,
  ): {
    readonly answers: readonly Answer[];
    readonly authorities: readonly Answer[];
    readonly rcode: "NOERROR" | "NXDOMAIN" | "REFUSED" | "SERVFAIL";
    readonly zoneMatched: boolean;
    readonly zoneName: string | null;
    readonly organizationId: string | null;
  } {
    const normalized = normalizeName(name);
    const blockedZone = [...this.zones.values()]
      .filter((candidate) =>
        normalized === candidate.domain ||
        normalized.endsWith(`.${candidate.domain}`),
      )
      .sort((left, right) => right.domain.length - left.domain.length)[0] ?? null;
    if ([...this.blockedZones].some((domain) =>
      normalized === domain || normalized.endsWith(`.${domain}`),
    )) {
      return {
        answers: [],
        authorities: [],
        rcode: "SERVFAIL",
        zoneMatched: true,
        zoneName: blockedZone?.domain ?? null,
        organizationId: blockedZone?.organizationId ?? null,
      };
    }
    const zone = [...this.zones.values()]
      .filter((candidate) =>
        normalized === candidate.domain ||
        normalized.endsWith(`.${candidate.domain}`),
      )
      .sort((left, right) => right.domain.length - left.domain.length)[0];
    if (!zone) {
      return {
        answers: [],
        authorities: [],
        rcode: "REFUSED",
        zoneMatched: false,
        zoneName: null,
        organizationId: null,
      };
    }
    if (
      zone.dnssecEnabled &&
      (dnssecOk || type === "DNSKEY" || type === "RRSIG") &&
      zone.dnssecSignatures.some((signature) =>
        signature.inceptionEpoch > Math.floor(Date.now() / 1000) ||
        signature.expirationEpoch <= Math.floor(Date.now() / 1000),
      )
    ) {
      return {
        answers: [],
        authorities: [],
        rcode: "SERVFAIL",
        zoneMatched: true,
        zoneName: zone.domain,
        organizationId: zone.organizationId,
      };
    }

    const exactOwner = normalized;
    const answers: Answer[] = [];
    if (
      type === "DNSKEY" &&
      normalized === zone.domain &&
      zone.dnssecEnabled
    ) {
      for (const key of zone.dnssecKeys) {
        answers.push({
          type: "DNSKEY",
          name: zone.domain,
          ttl: zone.defaultTtl,
          class: "IN",
          data: {
            flags: key.flags,
            algorithm: key.algorithm,
            key: key.publicKey,
          },
        });
      }
    } else if (type === "RRSIG" && zone.dnssecEnabled) {
      for (const signature of zone.dnssecSignatures) {
        if (signature.ownerName !== exactOwner) continue;
        answers.push({
          type: "RRSIG",
          name: signature.ownerName,
          ttl: signature.originalTtl,
          class: "IN",
          data: {
            typeCovered: signature.typeCovered,
            algorithm: signature.algorithm,
            labels: signature.labels,
            originalTTL: signature.originalTtl,
            expiration: signature.expirationEpoch,
            inception: signature.inceptionEpoch,
            keyTag: signature.keyTag,
            signersName: signature.signersName,
            signature: signature.signature,
          },
        });
      }
    } else if (type === "NSEC" && zone.dnssecEnabled) {
      const nsec = zone.dnssecNsecs.find((proof) =>
        proof.ownerName === exactOwner,
      );
      if (nsec) {
        answers.push({
          type: "NSEC",
          name: nsec.ownerName,
          ttl: zone.defaultTtl,
          class: "IN",
          data: {
            nextDomain: nsec.nextDomain,
            rrtypes: [...nsec.rrtypes],
          },
        });
      }
    } else if (
      type === "SOA" &&
      zone.soa &&
      normalized === zone.domain
    ) {
      answers.push(this.encodeSoa(zone.domain, zone));
    } else if (type === "NS") {
      const nsRecords = zone.records.filter((record) =>
        record.type === "NS" &&
        ownerName(zone.domain, record.name) === exactOwner,
      );
      for (const record of nsRecords) {
        answers.push({
          type: "NS",
          name: normalized,
          ttl: record.ttl,
          class: "IN",
          data: record.content.endsWith(".")
            ? record.content.slice(0, -1)
            : record.content,
        });
      }
    } else {
      for (const record of zone.records) {
        const recordOwner = ownerName(zone.domain, record.name);
        if (recordOwner !== normalized) continue;
        if (
          type !== "ANY" &&
          record.type !== type &&
          !(record.type === "CNAME" && type !== "CNAME")
        ) {
          continue;
        }
        const answer = this.encodeRecord(normalized, record);
        if (answer) answers.push(answer);
      }
    }

    if (answers.length === 0) {
      const ownerExists =
        normalized === zone.domain ||
        zone.records.some((record) =>
          ownerName(zone.domain, record.name) === normalized,
        ) ||
        zone.dnssecNsecs.some((nsec) => nsec.ownerName === normalized);
      const authorities: Answer[] = [];
      if (zone.soa) authorities.push(this.encodeSoa(zone.domain, zone));
      if (dnssecOk && zone.dnssecEnabled) {
        authorities.push(...this.negativeProof(zone, normalized, ownerExists));
        if (!this.hasCompleteSignatures(zone, authorities)) {
          return {
            answers: [],
            authorities: [],
            rcode: "SERVFAIL",
            zoneMatched: true,
            zoneName: zone.domain,
            organizationId: zone.organizationId,
          };
        }
      }
      return {
        answers: [],
        authorities: dnssecOk && zone.dnssecEnabled
          ? this.withSignatures(zone, authorities)
          : authorities,
        rcode: ownerExists ? "NOERROR" : "NXDOMAIN",
        zoneMatched: true,
        zoneName: zone.domain,
        organizationId: zone.organizationId,
      };
    }
    if (
      dnssecOk &&
      zone.dnssecEnabled &&
      type !== "RRSIG" &&
      !this.hasCompleteSignatures(zone, answers)
    ) {
      return {
        answers: [],
        authorities: [],
        rcode: "SERVFAIL",
        zoneMatched: true,
        zoneName: zone.domain,
        organizationId: zone.organizationId,
      };
    }
    return {
      answers: dnssecOk && zone.dnssecEnabled &&
          type !== "RRSIG"
        ? this.withSignatures(zone, answers)
        : answers,
      authorities: [],
      rcode: "NOERROR",
      zoneMatched: true,
      zoneName: zone.domain,
      organizationId: zone.organizationId,
    };
  }

  private withSignatures(
    zone: AuthoritativeZone,
    records: readonly Answer[],
  ): Answer[] {
    const signatures: Answer[] = [];
    const seen = new Set<string>();
    for (const record of records) {
      const key = `${record.name}|${record.type}`;
      if (seen.has(key)) continue;
      seen.add(key);
      for (const signature of zone.dnssecSignatures) {
        if (
          signature.ownerName !== normalizeName(record.name) ||
          signature.typeCovered !== record.type
        ) {
          continue;
        }
        signatures.push({
          type: "RRSIG",
          name: signature.ownerName,
          ttl: signature.originalTtl,
          class: "IN",
          data: {
            typeCovered: signature.typeCovered,
            algorithm: signature.algorithm,
            labels: signature.labels,
            originalTTL: signature.originalTtl,
            expiration: signature.expirationEpoch,
            inception: signature.inceptionEpoch,
            keyTag: signature.keyTag,
            signersName: signature.signersName,
            signature: signature.signature,
          },
        });
      }
    }
    return [...records, ...signatures];
  }

  private hasCompleteSignatures(
    zone: AuthoritativeZone,
    records: readonly Answer[],
  ): boolean {
    const rrsets = new Set(
      records.map((record) => `${normalizeName(record.name)}|${record.type}`),
    );
    const now = Math.floor(Date.now() / 1000);
    for (const rrset of rrsets) {
      const separator = rrset.lastIndexOf("|");
      const owner = rrset.slice(0, separator);
      const type = rrset.slice(separator + 1);
      if (
        !zone.dnssecSignatures.some((signature) =>
          signature.ownerName === owner &&
          signature.typeCovered === type &&
          signature.inceptionEpoch <= now &&
          signature.expirationEpoch > now,
        )
      ) {
        return false;
      }
    }
    return true;
  }

  private negativeProof(
    zone: AuthoritativeZone,
    name: string,
    nodata: boolean,
  ): Answer[] {
    const byOwner = new Map(
      zone.dnssecNsecs.map((nsec) => [nsec.ownerName, nsec]),
    );
    const selected = new Map<string, (typeof zone.dnssecNsecs)[number]>();
    const addExact = (owner: string): void => {
      const nsec = byOwner.get(owner);
      if (nsec) selected.set(nsec.ownerName, nsec);
    };
    const covering = (target: string): void => {
      for (const nsec of zone.dnssecNsecs) {
        const start = compareCanonicalDnsNames(nsec.ownerName, target);
        const end = compareCanonicalDnsNames(target, nsec.nextDomain);
        const wraps = compareCanonicalDnsNames(
          nsec.ownerName,
          nsec.nextDomain,
        ) >= 0;
        if (wraps ? start < 0 || end < 0 : start < 0 && end < 0) {
          selected.set(nsec.ownerName, nsec);
          return;
        }
      }
    };

    if (nodata) {
      addExact(name);
    } else {
      covering(name);
      let closestEncloser = zone.domain;
      const labels = name.split(".");
      while (labels.length > zone.domain.split(".").length) {
        const candidate = labels.join(".");
        if (byOwner.has(candidate)) {
          closestEncloser = candidate;
          break;
        }
        labels.shift();
      }
      addExact(closestEncloser);
      covering(`*.${closestEncloser}`);
    }

    return [...selected.values()].map((nsec) => ({
      type: "NSEC",
      name: nsec.ownerName,
      ttl: zone.defaultTtl,
      class: "IN",
      data: {
        nextDomain: nsec.nextDomain,
        rrtypes: [...nsec.rrtypes],
      },
    }));
  }

  private encodeSoa(
    name: string,
    zone: AuthoritativeZone,
  ): Answer {
    const soa = zone.soa!;
    return {
      type: "SOA",
      name,
      ttl: soa.ttl,
      class: "IN",
      data: {
        mname: soa.mname,
        rname: soa.rname,
        serial: soa.serial,
        refresh: soa.refresh,
        retry: soa.retry,
        expire: soa.expire,
        minimum: soa.minimum,
      },
    };
  }

  private encodeRecord(
    name: string,
    record: AuthoritativeRecord,
  ): Answer | null {
    const base = {
      name,
      ttl: record.ttl,
      class: "IN" as const,
    };
    switch (record.type) {
      case "A":
      case "AAAA":
      case "CNAME":
      case "NS":
      case "PTR":
        return {
          ...base,
          type: record.type,
          data: record.content.endsWith(".")
            ? record.content.slice(0, -1)
            : record.content,
        } as Answer;
      case "MX":
        return {
          ...base,
          type: "MX",
          data: {
            preference: record.priority,
            exchange: record.content.endsWith(".")
              ? record.content.slice(0, -1)
              : record.content,
          },
        };
      case "TXT":
        return {
          ...base,
          type: "TXT",
          data: record.content,
        };
      case "SRV":
        return {
          ...base,
          type: "SRV",
          data: {
            priority: record.priority,
            weight: record.weight,
            port: record.port,
            target: record.content.endsWith(".")
              ? record.content.slice(0, -1)
              : record.content,
          },
        };
      case "CAA":
        return {
          ...base,
          type: "CAA",
          data: {
            issuerCritical: (record.caaFlags & 128) !== 0,
            flags: record.caaFlags,
            tag: record.caaTag as "issue" | "issuewild" | "iodef",
            value: record.content,
          },
        };
      case "SOA":
        return null;
    }
  }
}

export class AuthoritativeDnsServer {
  private udpSocket: dgram.Socket | null = null;
  private tcpServer: net.Server | null = null;
  private startedAt: Date | null = null;
  private queryCount = 0;
  private refusedPacketCount = 0;
  private malformedPacketCount = 0;
  private rateLimitedPacketCount = 0;
  private udpPort: number | null = null;
  private tcpPort: number | null = null;
  private readonly rateBuckets = new Map<string, { readonly resetAt: number; count: number }>();
  private telemetrySink: DnsTelemetrySink | null = null;

  constructor(
    private readonly manager: AuthoritativeZoneManager,
    private readonly udpHost = "127.0.0.1",
    private readonly tcpHost = "127.0.0.1",
    private readonly configuredUdpPort = 15353,
    private readonly configuredTcpPort = 15353,
  ) {}

  setTelemetrySink(sink: DnsTelemetrySink | null): void {
    this.telemetrySink = sink;
  }

  getStatus(): AuthoritativeServiceStatus {
    return {
      mode: this.startedAt ? "LOCAL" : "BLOCKED",
      listening: Boolean(this.udpSocket && this.tcpServer),
      udpHost: this.udpHost,
      udpPort: this.udpPort,
      tcpHost: this.tcpHost,
      tcpPort: this.tcpPort,
      loadedZoneCount: this.manager.getZoneCount(),
      queryCount: this.queryCount,
      refusedPacketCount: this.refusedPacketCount,
      malformedPacketCount: this.malformedPacketCount,
      rateLimitedPacketCount: this.rateLimitedPacketCount,
      startedAt: this.startedAt?.toISOString() ?? null,
      publicOperational: false,
    };
  }

  async start(): Promise<void> {
    await Promise.all([
      this.startUdp(),
      this.startTcp(),
    ]);
    this.startedAt = new Date();
  }

  async stop(): Promise<void> {
    await Promise.all([
      this.stopUdp(),
      this.stopTcp(),
    ]);
    this.startedAt = null;
  }

  processPacket(packet: Buffer, transport: "udp" | "tcp" = "udp"): Buffer {
    let query: DecodedPacket;
    try {
      query = dnsPacket.decode(packet);
    } catch {
      this.malformedPacketCount += 1;
      const response = Buffer.alloc(12);
      if (packet.length >= 2) response.writeUInt16BE(packet.readUInt16BE(0), 0);
      response.writeUInt16BE(0x8001, 2);
      return response;
    }
    if (packet.length > 4096) {
      this.malformedPacketCount += 1;
      return dnsPacket.encode({
        type: "response",
        id: query.id ?? 0,
        flags: 1,
        questions: [],
        answers: [],
        authorities: [],
      });
    }
    const questions = query.questions ?? [];
    const question = questions[0];
    const opts = (query.additionals ?? []).filter(
      (record) => record.type === "OPT",
    );
    const badEdns =
      opts.length > 1 ||
      (query.additionals ?? []).some((record) => record.type !== "OPT") ||
      opts.some((record) =>
        record.type === "OPT" &&
        (
          normalizeName(record.name) !== "" ||
          (record.flags & ~DNSSEC_OK) !== 0
        ),
      );
    if (
      query.type !== "query" ||
      questions.length !== 1 ||
      query.flag_z ||
      badEdns ||
      (query.answers?.length ?? 0) > 0 ||
      (query.authorities?.length ?? 0) > 0 ||
      question?.class !== undefined && question.class !== "IN"
    ) {
      this.refusedPacketCount += 1;
      const errorResponse: Packet = {
        type: "response",
        id: query.id ?? 0,
        flags: 1,
        questions: question ? [question] : [],
        answers: [],
        authorities: [],
        additionals: [],
      };
      return dnsPacket.encode(errorResponse);
    }
    if (!question) return Buffer.alloc(12);
    const opt = opts[0];
    if (opt?.type === "OPT" && opt.ednsVersion !== 0) {
      return dnsPacket.encode({
        type: "response",
        id: query.id ?? 0,
        flags: (query.flags ?? 0) &
          (RECURSION_DESIRED | CHECKING_DISABLED),
        questions: [question],
        answers: [],
        authorities: [],
        additionals: [{
          type: "OPT",
          name: ".",
          udpPayloadSize: Math.min(Math.max(opt.udpPayloadSize, 512), 1232),
          extendedRcode: 1,
          ednsVersion: 0,
          flags: 0,
          flag_do: false,
          options: [],
        }],
      });
    }
    this.queryCount += 1;
    const clientOpt = opt?.type === "OPT" ? opt : undefined;
    const dnssecOk = clientOpt?.flag_do === true;
    const result = this.manager.query(
      normalizeName(question.name),
      question.type,
      dnssecOk,
    );
    if (this.telemetrySink && result.zoneName && result.organizationId) {
      try {
        this.telemetrySink.record({
          organizationId: result.organizationId,
          zoneName: result.zoneName,
          queryType: String(question.type),
          rcode: result.rcode,
          timestampMs: Date.now(),
        });
      } catch {
        // Telemetry must never affect DNS serving.
      }
    }
    const rcode = result.rcode === "NXDOMAIN"
      ? 3
      : result.rcode === "REFUSED"
        ? 5
        : result.rcode === "SERVFAIL"
          ? 2
          : 0;
    const responseOpt: Answer[] = opt
      ? [{
          type: "OPT",
          name: ".",
          udpPayloadSize: Math.min(
            Math.max(clientOpt?.udpPayloadSize ?? 512, 512),
            1232,
          ),
          extendedRcode: 0,
          ednsVersion: 0,
          flags: dnssecOk ? DNSSEC_OK : 0,
          flag_do: dnssecOk,
          options: [],
        }]
      : [];
    const response: Packet = {
      type: "response",
      id: query.id ?? 0,
      flags: (result.zoneMatched ? AUTHORITATIVE_ANSWER : 0) |
        rcode |
        ((query.flags ?? 0) & RECURSION_DESIRED) |
        ((query.flags ?? 0) & CHECKING_DISABLED),
      questions: [question],
      answers: [...result.answers],
      authorities: [...result.authorities],
      additionals: responseOpt,
    };
    let encoded = dnsPacket.encode(response);
    const udpLimit = clientOpt
      ? Math.min(Math.max(clientOpt.udpPayloadSize, 512), 1232)
      : 512;
    if (transport === "udp" && encoded.length > udpLimit) {
      encoded = dnsPacket.encode({
        ...response,
        flags: (response.flags ?? 0) | TRUNCATED_RESPONSE,
        answers: [],
        authorities: [],
      });
    }
    return encoded;
  }

  private rateAllowed(remoteAddress: string): boolean {
    const now = Date.now();
    let bucket = this.rateBuckets.get(remoteAddress);
    if (!bucket || bucket.resetAt <= now) {
      if (!bucket && this.rateBuckets.size >= 4096) {
        const oldestAddress = this.rateBuckets.keys().next().value;
        if (oldestAddress !== undefined) this.rateBuckets.delete(oldestAddress);
      }
      bucket = { resetAt: now + 1_000, count: 0 };
      this.rateBuckets.set(remoteAddress, bucket);
    }
    bucket.count += 1;
    if (bucket.count > 100) {
      this.rateLimitedPacketCount += 1;
      return false;
    }
    return true;
  }

  private async startUdp(): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      const socket = dgram.createSocket("udp4");
      socket.once("error", reject);
      socket.on("message", (packet, remote) => {
        if (!this.rateAllowed(remote.address)) return;
        socket.send(
          this.processPacket(packet, "udp"),
          remote.port,
          remote.address,
        );
      });
      socket.bind(this.configuredUdpPort, this.udpHost, () => {
        socket.removeListener("error", reject);
        this.udpSocket = socket;
        const address = socket.address();
        this.udpPort =
          typeof address === "object" ? address.port : this.configuredUdpPort;
        resolve();
      });
    });
  }

  private async stopUdp(): Promise<void> {
    if (!this.udpSocket) return;
    await new Promise<void>((resolve) => {
      this.udpSocket!.close(() => resolve());
      this.udpSocket = null;
    });
  }

  private async startTcp(): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      const server = net.createServer((socket) => {
        let buffer = Buffer.alloc(0);
        socket.on("data", (chunk) => {
          buffer = Buffer.concat([
            buffer,
            typeof chunk === "string" ? Buffer.from(chunk) : Buffer.from(chunk),
          ]);
          if (buffer.length > 65_537) {
            socket.destroy();
            return;
          }
          while (buffer.length >= 2) {
            const length = buffer.readUInt16BE(0);
            if (buffer.length < length + 2) return;
            const packet = buffer.subarray(2, length + 2);
            buffer = buffer.subarray(length + 2);
            const remoteAddress = socket.remoteAddress ?? "local";
            if (!this.rateAllowed(remoteAddress)) {
              socket.end();
              return;
            }
            const response = dnsPacket.decode(this.processPacket(packet, "tcp"));
            const encoded = dnsPacket.streamEncode(response);
            socket.write(
              typeof encoded === "string"
                ? Buffer.from(encoded)
                : Buffer.from(encoded),
            );
          }
        });
      });
      server.once("error", reject);
      server.listen(this.configuredTcpPort, this.tcpHost, () => {
        server.removeListener("error", reject);
        this.tcpServer = server;
        const address = server.address();
        this.tcpPort =
          address !== null && typeof address === "object"
            ? address.port
            : this.configuredTcpPort;
        resolve();
      });
    });
  }

  private async stopTcp(): Promise<void> {
    if (!this.tcpServer) return;
    await new Promise<void>((resolve) => {
      this.tcpServer!.close(() => resolve());
      this.tcpServer = null;
    });
  }
}

export interface TransferPlan {
  readonly type: "AXFR" | "IXFR";
  readonly fromSerial: number;
  readonly toSerial: number;
  readonly changesRequired: boolean;
  readonly allowed: boolean;
  readonly reason: string;
}

export function planZoneTransfer(
  type: "AXFR" | "IXFR",
  primarySerial: number,
  secondarySerial: number,
  authorized = false,
): TransferPlan {
  if (!authorized) {
    return {
      type,
      fromSerial: secondarySerial,
      toSerial: primarySerial,
      changesRequired: primarySerial !== secondarySerial,
      allowed: false,
      reason: "Transfer authorization is not configured",
    };
  }
  if (type === "IXFR" && secondarySerial >= primarySerial) {
    return {
      type,
      fromSerial: secondarySerial,
      toSerial: primarySerial,
      changesRequired: false,
      allowed: true,
      reason: "Secondary is already current",
    };
  }
  return {
    type,
    fromSerial: secondarySerial,
    toSerial: primarySerial,
    changesRequired: primarySerial !== secondarySerial,
    allowed: true,
    reason: "Transfer permitted by local simulation",
  };
}
