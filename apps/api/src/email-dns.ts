import { Resolver } from "node:dns/promises";
import { domainToASCII } from "node:url";
import ipaddr from "ipaddr.js";
import { getDomain } from "tldts";

export interface EmailDnsResolver {
  resolveMx(domain: string): Promise<Array<{ exchange: string; priority: number }>>;
  resolve4(host: string): Promise<string[]>;
  resolve6(host: string): Promise<string[]>;
  resolveTxt(host: string): Promise<string[][]>;
}

export function isDmarcDomainAligned(
  fromDomain: string,
  authenticatedDomain: string,
  strict: boolean,
): boolean {
  const from = domainToASCII(fromDomain.trim().toLowerCase());
  const authenticated = domainToASCII(authenticatedDomain.trim().toLowerCase());
  if (!from || !authenticated) return false;
  if (strict) return from === authenticated;
  const fromRegistrable = getDomain(from);
  const authenticatedRegistrable = getDomain(authenticated);
  return !!fromRegistrable && fromRegistrable === authenticatedRegistrable;
}

export interface SmtpTarget {
  readonly exchange: string;
  readonly priority: number;
  readonly address: string;
  readonly family: 4 | 6;
}

export class EmailDnsError extends Error {
  readonly code: string;
  readonly retryable: boolean;

  constructor(code: string, retryable: boolean) {
    super(code);
    this.name = "EmailDnsError";
    this.code = code;
    this.retryable = retryable;
  }
}

const systemResolver: EmailDnsResolver = {
  resolveMx: (domain) => new Resolver().resolveMx(domain),
  resolve4: (host) => new Resolver().resolve4(host),
  resolve6: (host) => new Resolver().resolve6(host),
  resolveTxt: (host) => new Resolver().resolveTxt(host),
};

function isNoData(error: unknown): boolean {
  return error !== null && typeof error === "object" &&
    "code" in error && error.code === "ENODATA";
}

function isNotFound(error: unknown): boolean {
  return error !== null && typeof error === "object" &&
    "code" in error && error.code === "ENOTFOUND";
}

async function bounded<T>(promise: Promise<T>, timeoutMs = 5_000): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new EmailDnsError("dns_timeout", true)), timeoutMs);
        timer.unref();
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function validAddress(address: string): { address: string; family: 4 | 6 } | null {
  try {
    const parsed = ipaddr.process(address);
    if (parsed.range() !== "unicast") return null;
    return {
      address: parsed.toString().toLowerCase(),
      family: parsed.kind() === "ipv4" ? 4 : 6,
    };
  } catch {
    return null;
  }
}

async function lookupAddresses(
  resolver: EmailDnsResolver,
  host: string,
): Promise<Array<{ address: string; family: 4 | 6 }>> {
  const [ipv4, ipv6] = await Promise.all([
    bounded(resolver.resolve4(host)).catch((error: unknown) => {
      if (isNoData(error) || isNotFound(error)) return [];
      throw error;
    }),
    bounded(resolver.resolve6(host)).catch((error: unknown) => {
      if (isNoData(error) || isNotFound(error)) return [];
      throw error;
    }),
  ]);
  const raw = [...ipv4.map((address) => ({ address, family: 4 as const })),
    ...ipv6.map((address) => ({ address, family: 6 as const }))];
  if (raw.length === 0) throw new EmailDnsError("mx_address_missing", true);
  const addresses = raw.map(({ address }) => validAddress(address));
  if (addresses.some((address) => address === null)) {
    throw new EmailDnsError("mx_address_not_public", false);
  }
  return addresses as Array<{ address: string; family: 4 | 6 }>;
}

export async function resolveSafeMxTargets(
  domainInput: string,
  resolver: EmailDnsResolver = systemResolver,
): Promise<SmtpTarget[]> {
  const domain = domainToASCII(domainInput.trim().replace(/\.$/, "").toLowerCase());
  if (!domain || domain.length > 253) {
    throw new EmailDnsError("recipient_domain_invalid", false);
  }

  let records: Array<{ exchange: string; priority: number }>;
  try {
    records = await bounded(resolver.resolveMx(domain));
  } catch (error) {
    if (!isNoData(error)) {
      throw new EmailDnsError(
        isNotFound(error) ? "recipient_domain_unresolvable" : "mx_lookup_failed",
        !isNotFound(error),
      );
    }
    records = [];
  }
  if (records.some((record) => record.exchange === ".")) {
    throw new EmailDnsError("recipient_domain_has_no_mail", false);
  }
  if (records.length === 0) {
    records = [{ exchange: domain, priority: 0 }];
  }
  records = records
    .filter((record) => typeof record.exchange === "string" &&
      Number.isInteger(record.priority) && record.priority >= 0)
    .sort((left, right) =>
      left.priority - right.priority ||
      left.exchange.localeCompare(right.exchange),
    )
    .slice(0, 10);
  if (records.length === 0) {
    throw new EmailDnsError("mx_records_invalid", false);
  }

  const targets: SmtpTarget[] = [];
  let unsafeTargetFound = false;
  for (const record of records) {
    const exchange = domainToASCII(record.exchange.replace(/\.$/, "").toLowerCase());
    if (!exchange || exchange.length > 253 || exchange.includes("@")) {
      continue;
    }
    try {
      const addresses = await lookupAddresses(resolver, exchange);
      targets.push(...addresses.slice(0, 8).map((resolved) => ({
        exchange,
        priority: record.priority,
        ...resolved,
      })));
    } catch (error) {
      if (error instanceof EmailDnsError && error.code === "mx_address_not_public") {
        unsafeTargetFound = true;
        continue;
      }
      if (error instanceof EmailDnsError && error.code === "mx_address_missing") {
        continue;
      }
      throw error;
    }
    if (targets.length >= 40) break;
  }
  if (targets.length === 0) {
    throw new EmailDnsError(
      unsafeTargetFound ? "mx_targets_unsafe" : "mx_targets_unavailable",
      !unsafeTargetFound,
    );
  }
  return targets;
}

export type DnsDiagnosticStatus = "PASS" | "MISSING" | "INVALID" | "ERROR";

export interface EmailDnsDiagnostics {
  readonly spf: DnsDiagnosticStatus;
  readonly spfEvaluation: SpfEvaluationStatus | "NOT_EVALUATED";
  readonly dkim: DnsDiagnosticStatus;
  readonly dmarc: DnsDiagnosticStatus;
  readonly spfRecords: number;
  readonly dmarcPolicy: "none" | "quarantine" | "reject" | null;
}

export async function resolveEmailTxt(host: string): Promise<string[][]> {
  try {
    return await bounded(systemResolver.resolveTxt(host));
  } catch (error) {
    if (isNoData(error) || isNotFound(error)) return [];
    if (error instanceof EmailDnsError) throw error;
    throw new EmailDnsError("txt_lookup_failed", true);
  }
}

function recordsText(records: string[][]): string[] {
  return records.map((record) => record.join(""));
}

function isValidSpfRecord(record: string): boolean {
  const [version, ...terms] = record.trim().split(/\s+/);
  if (version?.toLowerCase() !== "v=spf1") return false;
  const modifiers = new Set<string>();
  for (const rawTerm of terms) {
    const term = rawTerm.replace(/^[+\-~?]/, "");
    const ipv4 = term.match(/^ip4:([^/]+)(?:\/(\d{1,2}))?$/i);
    if (ipv4) {
      try {
        const address = ipaddr.parse(ipv4[1]!);
        const prefix = ipv4[2] === undefined ? 32 : Number(ipv4[2]);
        if (address.kind() !== "ipv4" || prefix > 32) return false;
        continue;
      } catch {
        return false;
      }
    }
    const ipv6 = term.match(/^ip6:([^/]+)(?:\/(\d{1,3}))?$/i);
    if (ipv6) {
      try {
        const address = ipaddr.parse(ipv6[1]!);
        const prefix = ipv6[2] === undefined ? 128 : Number(ipv6[2]);
        if (address.kind() !== "ipv6" || prefix > 128) return false;
        continue;
      } catch {
        return false;
      }
    }
    const modifier = term.match(/^(redirect|exp)=([A-Za-z0-9.-]+)$/i);
    if (modifier) {
      const name = modifier[1]!.toLowerCase();
      if (modifiers.has(name)) return false;
      modifiers.add(name);
      continue;
    }
    if (!/^(?:all|include:[A-Za-z0-9_.-]+|a(?::[A-Za-z0-9_.-]+)?(?:\/\d{1,2})?(?:\/\/\d{1,3})?|mx(?::[A-Za-z0-9_.-]+)?(?:\/\d{1,2})?(?:\/\/\d{1,3})?|exists:[A-Za-z0-9_.-]+|ptr(?::[A-Za-z0-9_.-]+)?)$/i.test(term)) {
      return false;
    }
  }
  return true;
}

export type SpfEvaluationStatus =
  | "PASS"
  | "FAIL"
  | "SOFTFAIL"
  | "NEUTRAL"
  | "TEMPERROR"
  | "PERMERROR";

export interface SpfEvaluationResult {
  readonly status: SpfEvaluationStatus;
  readonly dnsLookups: number;
  readonly redirectCount: number;
  readonly detail: string;
}

interface SpfEvaluationState {
  dnsLookups: number;
  redirectCount: number;
  voidLookups: number;
  detail: string;
}

function spfQualifierResult(qualifier: string): Exclude<SpfEvaluationStatus, "TEMPERROR" | "PERMERROR"> {
  if (qualifier === "-") return "FAIL";
  if (qualifier === "~") return "SOFTFAIL";
  if (qualifier === "?") return "NEUTRAL";
  return "PASS";
}

function ipPrefixMatches(senderAddress: string, mechanismAddress: string, prefixText?: string): boolean {
  try {
    const sender = ipaddr.process(senderAddress);
    const network = ipaddr.process(mechanismAddress);
    if (sender.kind() !== network.kind()) return false;
    const maximum = sender.kind() === "ipv4" ? 32 : 128;
    const prefix = prefixText === undefined ? maximum : Number(prefixText);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > maximum) return false;
    return sender.match(network, prefix);
  } catch {
    return false;
  }
}

async function resolveSpfTxt(
  resolver: EmailDnsResolver,
  host: string,
  state: SpfEvaluationState,
  countsLookup = true,
): Promise<{ readonly status: SpfEvaluationStatus; readonly record: string | null; readonly detail: string }> {
  if (countsLookup && state.dnsLookups >= 10) {
    state.detail = "dns_lookup_limit";
    return { status: "PERMERROR", record: null, detail: state.detail };
  }
  if (countsLookup) state.dnsLookups += 1;
  try {
    const records = await bounded(resolver.resolveTxt(host));
    const texts = recordsText(records).filter((record) => /^v=spf1(?:\s|$)/i.test(record));
    if (texts.length === 0) {
      state.voidLookups += 1;
      return { status: "NEUTRAL", record: null, detail: "no_spf_record" };
    }
    if (texts.length > 1) return { status: "PERMERROR", record: null, detail: "multiple_spf_records" };
    return { status: "NEUTRAL", record: texts[0]!, detail: "record_found" };
  } catch (error) {
    if (isNoData(error) || isNotFound(error)) {
      state.voidLookups += 1;
      return { status: "NEUTRAL", record: null, detail: "no_spf_record" };
    }
    state.detail = "dns_lookup_error";
    return { status: "TEMPERROR", record: null, detail: state.detail };
  }
}

async function resolveAddressMechanism(
  resolver: EmailDnsResolver,
  host: string,
  state: SpfEvaluationState,
): Promise<string[]> {
  if (state.dnsLookups >= 10) {
    state.detail = "dns_lookup_limit";
    throw new EmailDnsError("spf_dns_lookup_limit", false);
  }
  state.dnsLookups += 1;
  try {
    const [ipv4, ipv6] = await Promise.all([
      bounded(resolver.resolve4(host)).catch((error: unknown) =>
        isNoData(error) || isNotFound(error) ? [] : Promise.reject(error),
      ),
      bounded(resolver.resolve6(host)).catch((error: unknown) =>
        isNoData(error) || isNotFound(error) ? [] : Promise.reject(error),
      ),
    ]);
    if (ipv4.length === 0 && ipv6.length === 0) state.voidLookups += 1;
    return [...ipv4, ...ipv6];
  } catch {
    state.detail = "dns_lookup_error";
    throw new EmailDnsError("spf_dns_lookup_failed", true);
  }
}

async function evaluateSpfTerms(
  domain: string,
  senderIp: string,
  heloDomain: string,
  record: string,
  resolver: EmailDnsResolver,
  state: SpfEvaluationState,
  depth: number,
): Promise<SpfEvaluationStatus> {
  if (depth > 10) {
    state.detail = "include_recursion_limit";
    return "PERMERROR";
  }
  if (record.trim().split(/\s+/)[0]?.toLowerCase() !== "v=spf1") return "PERMERROR";
  const terms = record.trim().split(/\s+/).slice(1);
  let redirectDomain: string | null = null;
  const modifiers = new Set<string>();

  for (const rawTerm of terms) {
    const term = rawTerm.trim();
    if (!term) continue;
    if (term.includes("%")) {
      state.detail = "unsupported_spf_macro";
      return "PERMERROR";
    }
    const qualifier = term[0] === "+" || term[0] === "-" || term[0] === "~" || term[0] === "?"
      ? term[0]!
      : "+";
    const mechanism = qualifier === "+" ? term : term.slice(1);
    const lower = mechanism.toLowerCase();

    if (lower === "redirect" || lower.startsWith("redirect=")) {
      const match = /^redirect=([A-Za-z0-9_.-]+)$/i.exec(mechanism);
      if (!match || modifiers.has("redirect")) {
        state.detail = "invalid_redirect_modifier";
        return "PERMERROR";
      }
      modifiers.add("redirect");
      redirectDomain = domainToASCII(match[1]!.replace(/\.$/, "").toLowerCase());
      continue;
    }
    if (lower.startsWith("exp=")) {
      const match = /^exp=[A-Za-z0-9.-]+$/i.exec(mechanism);
      if (!match || modifiers.has("exp")) {
        state.detail = "invalid_exp_modifier";
        return "PERMERROR";
      }
      modifiers.add("exp");
      continue;
    }
    if (/^[A-Za-z][A-Za-z0-9]*=.*/.test(mechanism)) {
      state.detail = "unsupported_spf_modifier";
      return "PERMERROR";
    }

    if (lower === "all") return spfQualifierResult(qualifier);

    if (/^ip4:/i.test(mechanism)) {
      const match = /^ip4:([^/]+)(?:\/(\d{1,2}))?$/i.exec(mechanism);
      if (!match || !ipPrefixMatches(senderIp, match[1]!, match[2])) {
        if (!match) {
          state.detail = "invalid_ip4_mechanism";
          return "PERMERROR";
        }
        continue;
      }
      return spfQualifierResult(qualifier);
    }
    if (/^ip6:/i.test(mechanism)) {
      const match = /^ip6:([^/]+)(?:\/(\d{1,3}))?$/i.exec(mechanism);
      if (!match || !ipPrefixMatches(senderIp, match[1]!, match[2])) {
        if (!match) {
          state.detail = "invalid_ip6_mechanism";
          return "PERMERROR";
        }
        continue;
      }
      return spfQualifierResult(qualifier);
    }
    if (/^include:/i.test(mechanism)) {
      const match = /^include:([A-Za-z0-9_.-]+)$/i.exec(mechanism);
      if (!match) {
        state.detail = "invalid_include_mechanism";
        return "PERMERROR";
      }
      const includedDomain = domainToASCII(match[1]!.replace(/\.$/, "").toLowerCase());
      const lookedUp = await resolveSpfTxt(resolver, includedDomain, state);
      if (lookedUp.status === "TEMPERROR" || lookedUp.status === "PERMERROR") return lookedUp.status;
      if (lookedUp.record) {
        const included = await evaluateSpfTerms(
          includedDomain,
          senderIp,
          heloDomain,
          lookedUp.record,
          resolver,
          state,
          depth + 1,
        );
        if (included === "PASS") return spfQualifierResult(qualifier);
        if (included === "TEMPERROR" || included === "PERMERROR") return included;
      }
      continue;
    }
    if (/^exists:/i.test(mechanism)) {
      const match = /^exists:([A-Za-z0-9_.-]+)$/i.exec(mechanism);
      if (!match) {
        state.detail = "invalid_exists_mechanism";
        return "PERMERROR";
      }
      const existsDomain = domainToASCII(match[1]!.replace(/\.$/, "").toLowerCase());
      try {
        const addresses = await resolveAddressMechanism(resolver, existsDomain, state);
        if (addresses.length > 0) return spfQualifierResult(qualifier);
      } catch (error) {
        if (error instanceof EmailDnsError) {
          return error.retryable ? "TEMPERROR" : "PERMERROR";
        }
        return "TEMPERROR";
      }
      continue;
    }
    if (/^a(?::|\/|$)/i.test(mechanism)) {
      const match = /^a(?::([A-Za-z0-9_.-]+))?(?:\/(\d{1,3}))?(?:\/\/(\d{1,3}))?$/i.exec(mechanism);
      if (!match) {
        state.detail = "invalid_a_mechanism";
        return "PERMERROR";
      }
      const addressDomain = match[1]
        ? domainToASCII(match[1].replace(/\.$/, "").toLowerCase())
        : domain;
      if (!addressDomain) return "PERMERROR";
      let addresses: string[] = [];
      try {
        addresses = await resolveAddressMechanism(resolver, addressDomain, state);
      } catch (error) {
        if (error instanceof EmailDnsError) {
          return error.retryable ? "TEMPERROR" : "PERMERROR";
        }
        return "TEMPERROR";
      }
      const ipv4Prefix = match[2];
      const ipv6Prefix = match[3];
      if (addresses.some((address) => ipPrefixMatches(
        senderIp,
        address,
        ipaddr.process(address).kind() === "ipv4" ? ipv4Prefix : ipv6Prefix,
      ))) return spfQualifierResult(qualifier);
      continue;
    }
    if (/^mx(?::|\/|$)/i.test(mechanism)) {
      const match = /^mx(?::([A-Za-z0-9_.-]+))?(?:\/(\d{1,3}))?(?:\/\/(\d{1,3}))?$/i.exec(mechanism);
      if (!match) {
        state.detail = "invalid_mx_mechanism";
        return "PERMERROR";
      }
      const mxDomain = match[1]
        ? domainToASCII(match[1].replace(/\.$/, "").toLowerCase())
        : domain;
      if (state.dnsLookups >= 10) {
        state.detail = "dns_lookup_limit";
        return "PERMERROR";
      }
      state.dnsLookups += 1;
      try {
        const records = await bounded(resolver.resolveMx(mxDomain));
        if (records.length === 0) state.voidLookups += 1;
        let matched = false;
        for (const record of records.slice(0, 10)) {
          const addresses = await resolveAddressMechanism(resolver, record.exchange, state);
          const ipv4Prefix = match[2];
          const ipv6Prefix = match[3];
          if (addresses.some((address) => ipPrefixMatches(
            senderIp,
            address,
            ipaddr.process(address).kind() === "ipv4" ? ipv4Prefix : ipv6Prefix,
          ))) {
            matched = true;
            break;
          }
        }
        if (matched) return spfQualifierResult(qualifier);
      } catch (error) {
        if (error instanceof EmailDnsError) {
          return error.retryable ? "TEMPERROR" : "PERMERROR";
        }
        return "TEMPERROR";
      }
      continue;
    }
    if (/^ptr(?::[A-Za-z0-9.-]+)?$/i.test(mechanism)) {
      state.detail = "ptr_mechanism_not_evaluated";
      return "PERMERROR";
    }
    state.detail = "unsupported_spf_mechanism";
    return "PERMERROR";
  }

  if (redirectDomain) {
    if (state.redirectCount >= 10) {
      state.detail = "redirect_limit";
      return "PERMERROR";
    }
    state.redirectCount += 1;
    const redirected = await resolveSpfTxt(resolver, redirectDomain, state);
    if (redirected.status === "TEMPERROR" || redirected.status === "PERMERROR") return redirected.status;
    if (!redirected.record) {
      state.detail = "redirect_target_missing";
      return "PERMERROR";
    }
    return evaluateSpfTerms(
      redirectDomain,
      senderIp,
      heloDomain,
      redirected.record,
      resolver,
      state,
      depth + 1,
    );
  }
  state.detail = "implicit_neutral";
  return "NEUTRAL";
}

export async function evaluateSpfRecord(
  domainInput: string,
  senderIp: string,
  heloDomain: string,
  resolver: EmailDnsResolver = systemResolver,
): Promise<SpfEvaluationResult> {
  const domain = domainToASCII(domainInput.trim().replace(/\.$/, "").toLowerCase());
  let senderAddress: string;
  try {
    senderAddress = ipaddr.process(senderIp).toString();
  } catch {
    return { status: "PERMERROR", dnsLookups: 0, redirectCount: 0, detail: "invalid_sender_ip" };
  }
  if (!domain) {
    return { status: "PERMERROR", dnsLookups: 0, redirectCount: 0, detail: "invalid_domain" };
  }
  const state: SpfEvaluationState = {
    dnsLookups: 0,
    redirectCount: 0,
    voidLookups: 0,
    detail: "evaluated",
  };
  const record = await resolveSpfTxt(resolver, domain, state, false);
  if (record.status === "TEMPERROR" || record.status === "PERMERROR") {
    return { status: record.status, dnsLookups: state.dnsLookups, redirectCount: state.redirectCount, detail: record.detail };
  }
  if (!record.record) {
    return { status: "NEUTRAL", dnsLookups: state.dnsLookups, redirectCount: state.redirectCount, detail: record.detail };
  }
  const status = await evaluateSpfTerms(
    domain,
    senderAddress,
    heloDomain,
    record.record,
    resolver,
    state,
    0,
  );
  if (state.voidLookups > 2 && status !== "PERMERROR") {
    state.detail = "void_dns_lookup_limit";
    return { status: "PERMERROR", dnsLookups: state.dnsLookups, redirectCount: state.redirectCount, detail: state.detail };
  }
  return { status, dnsLookups: state.dnsLookups, redirectCount: state.redirectCount, detail: state.detail };
}

export async function inspectEmailDns(
  domain: string,
  selector: string,
  expectedDkimPublicKey: string,
  resolver: EmailDnsResolver = systemResolver,
  senderIp?: string,
): Promise<EmailDnsDiagnostics> {
  const [spfResult, dkimResult, dmarcResult] = await Promise.allSettled([
    bounded(resolver.resolveTxt(domain)),
    bounded(resolver.resolveTxt(`${selector}._domainkey.${domain}`)),
    bounded(resolver.resolveTxt(`_dmarc.${domain}`)),
  ]);
  const spfRecords = spfResult.status === "fulfilled"
    ? recordsText(spfResult.value).filter((record) => /^v=spf1(?:\s|$)/i.test(record))
    : [];
  const dkimRecords = dkimResult.status === "fulfilled"
    ? recordsText(dkimResult.value)
    : [];
  const dmarcRecords = dmarcResult.status === "fulfilled"
    ? recordsText(dmarcResult.value).filter((record) => /^v=DMARC1(?:;|$)/i.test(record))
    : [];
  const dkimRecord = dkimRecords.find((record) => /^v=DKIM1(?:;|$)/i.test(record));
  const keyMatch = dkimRecord?.match(/(?:^|;)\s*p=([^;\s]+)/i);
  const expectedKey = expectedDkimPublicKey.replace(/\s+/g, "");
  const dmarcRecord = dmarcRecords[0];
  const spfValid = spfRecords.length === 1 && isValidSpfRecord(spfRecords[0]!);
  const dmarcUnique = dmarcRecords.length === 1;
  const policy = dmarcRecord?.match(/(?:^|;)\s*p=(none|quarantine|reject)(?:;|$)/i)?.[1]?.toLowerCase() as
    | "none"
    | "quarantine"
    | "reject"
    | undefined;
  let spfEvaluation: SpfEvaluationStatus | "NOT_EVALUATED" = "NOT_EVALUATED";
  if (spfValid && senderIp) {
    try {
      spfEvaluation = (await evaluateSpfRecord(domain, senderIp, domain, resolver)).status;
    } catch {
      spfEvaluation = "TEMPERROR";
    }
  }
  return {
    spf: spfRecords.length === 0
      ? spfResult.status === "rejected" &&
        !isNoData(spfResult.reason) &&
        !isNotFound(spfResult.reason) ? "ERROR" : "MISSING"
      : spfValid ? "PASS" : "INVALID",
    spfEvaluation,
    dkim: !dkimRecord
      ? dkimResult.status === "rejected" &&
        !isNoData(dkimResult.reason) &&
        !isNotFound(dkimResult.reason) ? "ERROR" : "MISSING"
      : keyMatch?.[1] === expectedKey ? "PASS" : "INVALID",
    dmarc: !dmarcRecord
      ? dmarcResult.status === "rejected" &&
        !isNoData(dmarcResult.reason) &&
        !isNotFound(dmarcResult.reason) ? "ERROR" : "MISSING"
      : policy && dmarcUnique ? "PASS" : "INVALID",
    spfRecords: spfRecords.length,
    dmarcPolicy: policy ?? null,
  };
}
