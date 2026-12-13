import { randomBytes } from "node:crypto";
import { Resolver } from "node:dns/promises";
import { isIP } from "node:net";
import dgram from "node:dgram";
import dnsPacket from "dns-packet";
import http from "node:http";
import https from "node:https";
import ipaddr from "ipaddr.js";
import { digestToken, safeDigestEquals } from "./security.js";
import { normalizeManagedDomain } from "./domain-validation.js";
import type { DomainVerificationMethod } from "./domain-validation.js";

const httpChallengePath = "/.well-known/novaedge-domain-verification";
const maximumHttpResponseBytes = 256;
const maximumHttpAddresses = 4;

interface VerificationResolver {
  setServers(servers: readonly string[]): void;
  resolveTxt(domain: string): Promise<string[][]>;
  resolveCname(domain: string): Promise<string[]>;
  resolve4(domain: string): Promise<string[]>;
  resolve6(domain: string): Promise<string[]>;
  cancel(): void;
}

type ResolverFactory = () => VerificationResolver;
type Address = { readonly address: string; readonly family: 4 | 6 };

function cnameChallengeTarget(domain: string, tokenHash: string): string {
  return `${tokenHash.slice(0, 32)}.${tokenHash.slice(32)}.${domain}`;
}

class VerificationTimeoutError extends Error {
  constructor() {
    super("Domain verification lookup timed out");
    this.name = "VerificationTimeoutError";
  }
}

function errorCode(error: unknown): string | null {
  return error instanceof Error &&
    "code" in error &&
    typeof error.code === "string"
    ? error.code
    : null;
}

function createResolver(): VerificationResolver {
  return new Resolver();
}

async function queryWithTimeout<T>(
  resolver: VerificationResolver,
  query: () => Promise<T>,
  timeoutMs: number,
): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      resolver.cancel();
      reject(new VerificationTimeoutError());
    }, timeoutMs);
  });
  try {
    return await Promise.race([query(), timeout]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function resolverFor(
  resolvers: readonly string[],
  factory: ResolverFactory,
): VerificationResolver {
  const resolver = factory();
  resolver.setServers(resolvers);
  return resolver;
}

export function createDomainVerificationToken(): string {
  return randomBytes(32).toString("hex");
}

export function isPublicIpAddress(address: string): boolean {
  if (isIP(address) === 0 || address.includes("%")) return false;
  try {
    return ipaddr.process(address).range() === "unicast";
  } catch {
    return false;
  }
}

async function queryAddresses(
  domain: string,
  family: 4 | 6,
  resolvers: readonly string[],
  timeoutMs: number,
  factory: ResolverFactory,
): Promise<readonly Address[]> {
  const resolver = resolverFor(resolvers, factory);
  try {
    const records = await queryWithTimeout(
      resolver,
      () => family === 4 ? resolver.resolve4(domain) : resolver.resolve6(domain),
      timeoutMs,
    );
    return records.map((address) => ({ address, family }));
  } catch (error) {
    if (["ENODATA", "ENOTFOUND"].includes(errorCode(error) ?? "")) return [];
    throw error;
  }
}

export async function resolvePublicDomainAddresses(
  domain: string,
  resolvers: readonly string[],
  timeoutMs: number,
  factory: ResolverFactory = createResolver,
): Promise<readonly Address[]> {
  const [ipv4, ipv6] = await Promise.all([
    queryAddresses(domain, 4, resolvers, timeoutMs, factory),
    queryAddresses(domain, 6, resolvers, timeoutMs, factory),
  ]);
  const addresses = [...ipv4, ...ipv6].filter(
    (entry, index, entries) =>
      entries.findIndex((other) => other.address === entry.address) === index,
  );
  if (
    addresses.length === 0 ||
    addresses.length > 16 ||
    addresses.some(({ address }) => !isPublicIpAddress(address))
  ) {
    return [];
  }
  return addresses;
}

async function queryDnsChallengeOnPort(
  resolverAddress: string,
  resolverPort: number,
  challengeName: string,
  method: Extract<DomainVerificationMethod, "TXT" | "CNAME">,
  tokenHash: string,
  domain: string,
  timeoutMs: number,
): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = dgram.createSocket("udp4");
    let settled = false;
    const finish = (matched: boolean) => {
      if (settled) return;
      settled = true;
      socket.close();
      resolve(matched);
    };
    const timer = setTimeout(() => finish(false), timeoutMs);
    socket.once("error", () => {
      clearTimeout(timer);
      finish(false);
    });
    socket.once("message", (message) => {
      clearTimeout(timer);
      try {
        const packet = dnsPacket.decode(message);
        for (const answer of packet.answers ?? []) {
          if (answer.type === "TXT" && method === "TXT") {
            const values = Array.isArray(answer.data)
              ? answer.data
              : [answer.data];
            if (values.some((value) => {
              const text = Array.isArray(value)
                ? value.map((part) => String(part)).join("")
                : String(value);
              return safeDigestEquals(tokenHash, digestToken(text));
            })) {
              finish(true);
              return;
            }
          }
          if (answer.type === "CNAME" && method === "CNAME") {
            const target = typeof answer.data === "string"
              ? answer.data
              : String(answer.data);
            try {
              if (normalizeManagedDomain(target) === cnameChallengeTarget(domain, tokenHash)) {
                finish(true);
                return;
              }
            } catch {
              finish(false);
              return;
            }
          }
        }
        finish(false);
      } catch {
        finish(false);
      }
    });
    const query = dnsPacket.encode({
      type: "query",
      id: Math.floor(Math.random() * 65536),
      flags: 0,
      questions: [{ type: method, name: challengeName }],
    });
    socket.send(query, resolverPort, resolverAddress);
  });
}

export async function verifyDnsChallenge(
  method: Extract<DomainVerificationMethod, "TXT" | "CNAME">,
  domain: string,
  tokenHash: string,
  resolvers: readonly string[],
  timeoutMs: number,
  factory: ResolverFactory = createResolver,
  resolverPort = 53,
): Promise<boolean> {
  const challengeName = `_novaedge-verification.${domain}`;
  const uniqueResolvers = [...new Set(resolvers)];
  let matchedResolvers = 0;
  for (const resolverAddress of uniqueResolvers) {
    if (resolverPort !== 53) {
      const matched = await queryDnsChallengeOnPort(
        resolverAddress,
        resolverPort,
        challengeName,
        method,
        tokenHash,
        domain,
        timeoutMs,
      );
      if (matched) matchedResolvers += 1;
      continue;
    }
    const resolver = factory();
    resolver.setServers([resolverAddress]);
    try {
      if (method === "TXT") {
        const records = await queryWithTimeout(
          resolver,
          () => resolver.resolveTxt(challengeName),
          timeoutMs,
        );
        if (records.some((record) =>
          safeDigestEquals(tokenHash, digestToken(record.join(""))),
        )) {
          matchedResolvers += 1;
        }
      } else {
        const expectedTarget = cnameChallengeTarget(domain, tokenHash);
        const records = await queryWithTimeout(
          resolver,
          () => resolver.resolveCname(challengeName),
          timeoutMs,
        );
        if (records.some((target) => {
          try {
            return normalizeManagedDomain(target) === expectedTarget;
          } catch {
            return false;
          }
        })) matchedResolvers += 1;
      }
    } catch (error) {
      if (!["ENODATA", "ENOTFOUND", "DNS_LOOKUP_TIMEOUT", "ETIMEOUT"].includes(
        errorCode(error) ?? "",
      )) {
        throw error;
      }
    }
  }
  return uniqueResolvers.length >= 2
    ? matchedResolvers >= 2
    : matchedResolvers === 1;
}

function requestChallenge(
  address: Address,
  domain: string,
  timeoutMs: number,
  protocol: "HTTP" | "HTTPS" = "HTTPS",
): Promise<Buffer | null> {
  return new Promise((resolve) => {
    let responseBytes = 0;
    const chunks: Buffer[] = [];
    let settled = false;
    const finish = (result: Buffer | null) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };
    const transport = protocol === "HTTPS" ? https : http;
    const request = transport.request(
      {
        hostname: address.address,
        family: address.family,
        port: protocol === "HTTPS" ? 443 : 80,
        path: httpChallengePath,
        method: "GET",
        agent: false,
        servername: domain,
        ...(protocol === "HTTPS" ? { rejectUnauthorized: true } : {}),
        headers: {
          host: domain,
          accept: "text/plain",
          connection: "close",
        },
      },
      (response) => {
        if (response.statusCode !== 200) {
          response.resume();
          finish(null);
          return;
        }
        response.on("data", (chunk: Buffer | string) => {
          const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          responseBytes += bytes.byteLength;
          if (responseBytes > maximumHttpResponseBytes) {
            request.destroy();
            finish(null);
            return;
          }
          chunks.push(bytes);
        });
        response.on("end", () => finish(Buffer.concat(chunks)));
        response.on("error", () => finish(null));
      },
    );
    request.setTimeout(timeoutMs, () => request.destroy());
    request.on("error", () => finish(null));
    request.end();
  });
}

export async function verifyHttpChallenge(
  domain: string,
  tokenHash: string,
  resolvers: readonly string[],
  timeoutMs: number,
  factory: ResolverFactory = createResolver,
  request = requestChallenge,
  protocol: "HTTP" | "HTTPS" = "HTTPS",
): Promise<boolean> {
  const firstAddresses = await resolvePublicDomainAddresses(
    domain,
    resolvers,
    timeoutMs,
    factory,
  );
  if (firstAddresses.length === 0) return false;
  const secondAddresses = await resolvePublicDomainAddresses(
    domain,
    resolvers,
    timeoutMs,
    factory,
  );
  const firstKeys = new Set(firstAddresses.map(({ address }) => address));
  const pinnedAddresses = secondAddresses.filter(({ address }) =>
    firstKeys.has(address),
  );
  if (pinnedAddresses.length === 0) return false;

  for (const address of pinnedAddresses.slice(0, maximumHttpAddresses)) {
    const body = await request(address, domain, timeoutMs, protocol);
    if (body && safeDigestEquals(tokenHash, digestToken(body.toString("utf8")))) {
      return true;
    }
  }
  return false;
}

export interface DomainVerificationInstructions {
  readonly method: DomainVerificationMethod;
  readonly recordName: string;
  readonly recordType: "TXT" | "CNAME" | null;
  readonly recordValue: string | null;
  readonly httpPath: string | null;
  readonly responseBody: string | null;
}

export function createVerificationInstructions(
  method: DomainVerificationMethod,
  domain: string,
  tokenHash: string,
  token: string,
): DomainVerificationInstructions {
  return {
    method,
    recordName: `_novaedge-verification.${domain}`,
    recordType:
      method === "HTTP" || method === "HTTPS"
        ? null
        : method,
    recordValue:
      method === "TXT"
        ? token
        : method === "CNAME"
          ? `${cnameChallengeTarget(domain, tokenHash)}.`
          : null,
    httpPath: method === "HTTP" || method === "HTTPS" ? httpChallengePath : null,
    responseBody: method === "HTTP" || method === "HTTPS" ? token : null,
  };
}
