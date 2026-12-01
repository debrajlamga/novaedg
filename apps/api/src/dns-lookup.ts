import { Resolver } from "node:dns/promises";
import { performance } from "node:perf_hooks";

export const diagnosticTypes = [
  "A",
  "AAAA",
  "CNAME",
  "MX",
  "TXT",
  "NS",
  "SOA",
  "CAA",
] as const;

export type DnsDiagnosticType = (typeof diagnosticTypes)[number];

export interface DnsDiagnosticResult {
  readonly domain: string;
  readonly type: DnsDiagnosticType;
  readonly records: unknown;
  readonly responseStatus: "NOERROR" | "NXDOMAIN" | "SERVFAIL" | "TIMEOUT";
  readonly durationMs: number;
  readonly resolverUsed: string | null;
}

interface ResolverClient {
  setServers(servers: readonly string[]): void;
  resolve4(domain: string): Promise<unknown>;
  resolve6(domain: string): Promise<unknown>;
  resolveCname(domain: string): Promise<unknown>;
  resolveMx(domain: string): Promise<unknown>;
  resolveTxt(domain: string): Promise<unknown>;
  resolveNs(domain: string): Promise<unknown>;
  resolveSoa(domain: string): Promise<unknown>;
  resolveCaa(domain: string): Promise<unknown>;
  cancel(): void;
}

type ResolverFactory = () => ResolverClient;

class LookupTimeoutError extends Error {
  readonly code = "DNS_LOOKUP_TIMEOUT";

  constructor() {
    super("DNS lookup timed out");
    this.name = "LookupTimeoutError";
  }
}

function errorCode(error: unknown): string | null {
  if (
    error instanceof Error &&
    "code" in error &&
    typeof error.code === "string"
  ) {
    return error.code;
  }
  return null;
}

function resolveWith(
  resolver: ResolverClient,
  domain: string,
  type: DnsDiagnosticType,
): Promise<unknown> {
  switch (type) {
    case "A":
      return resolver.resolve4(domain);
    case "AAAA":
      return resolver.resolve6(domain);
    case "CNAME":
      return resolver.resolveCname(domain);
    case "MX":
      return resolver.resolveMx(domain);
    case "TXT":
      return resolver.resolveTxt(domain);
    case "NS":
      return resolver.resolveNs(domain);
    case "SOA":
      return resolver.resolveSoa(domain);
    case "CAA":
      return resolver.resolveCaa(domain);
  }
}

async function queryOneResolver(
  resolver: ResolverClient,
  domain: string,
  type: DnsDiagnosticType,
  timeoutMs: number,
): Promise<unknown> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      resolver.cancel();
      reject(new LookupTimeoutError());
    }, timeoutMs);
  });
  try {
    return await Promise.race([resolveWith(resolver, domain, type), timeout]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function lookupDns(
  domain: string,
  type: DnsDiagnosticType,
  resolvers: readonly string[],
  timeoutMs: number,
  createResolver: ResolverFactory = () => new Resolver(),
): Promise<DnsDiagnosticResult> {
  const startedAt = performance.now();
  let lastStatus: DnsDiagnosticResult["responseStatus"] = "SERVFAIL";
  let lastResolver: string | null = null;

  for (const resolverAddress of resolvers) {
    const resolver = createResolver();
    resolver.setServers([resolverAddress]);
    lastResolver = resolverAddress;
    try {
      const records = await queryOneResolver(
        resolver,
        domain,
        type,
        timeoutMs,
      );
      return {
        domain,
        type,
        records,
        responseStatus: "NOERROR",
        durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
        resolverUsed: resolverAddress,
      };
    } catch (error) {
      const code = errorCode(error);
      if (code === "ENODATA") {
        return {
          domain,
          type,
          records: [],
          responseStatus: "NOERROR",
          durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
          resolverUsed: resolverAddress,
        };
      }
      if (code === "ENOTFOUND") {
        return {
          domain,
          type,
          records: [],
          responseStatus: "NXDOMAIN",
          durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
          resolverUsed: resolverAddress,
        };
      }
      lastStatus =
        code === "DNS_LOOKUP_TIMEOUT" || code === "ETIMEOUT"
          ? "TIMEOUT"
          : "SERVFAIL";
    }
  }

  return {
    domain,
    type,
    records: [],
    responseStatus: lastStatus,
    durationMs: Math.max(0, Math.round(performance.now() - startedAt)),
    resolverUsed: lastResolver,
  };
}
