import zonefile, { type DNSZone } from "dns-zonefile";
import {
  dnsRecordConflict,
  dnsRecordIdentity,
  dnsRecordInputSchema,
  DnsValidationError,
  normalizeHostname,
  normalizeRecordName,
  normalizeZoneDomain,
  validateDnsRecord,
  type DnsRecordInput,
  type ValidatedDnsRecord,
} from "./dns-validation.js";

const maximumZoneFileBytes = 1_048_576;
const maximumImportedRecords = 1_000;
const supportedTypes = new Set([
  "A",
  "AAAA",
  "CAA",
  "CNAME",
  "MX",
  "NS",
  "PTR",
  "SOA",
  "SRV",
  "TXT",
]);

export interface ImportedSoa {
  readonly mname: string;
  readonly rname: string;
  readonly serial: bigint;
  readonly refresh: bigint;
  readonly retry: bigint;
  readonly expire: bigint;
  readonly minimum: bigint;
  readonly ttl: number;
}

export interface BindZoneParseResult {
  readonly valid: boolean;
  readonly errors: readonly string[];
  readonly recordsTotal: number;
  readonly records: readonly ValidatedDnsRecord[];
  readonly soa: ImportedSoa | null;
}

function splitStatements(source: string): string[] {
  const statements: string[] = [];
  let start = 0;
  let depth = 0;
  let quoted = false;

  for (let index = 0; index < source.length; index += 1) {
    const character = source[index];
    if (character === "\\") {
      index += 1;
      continue;
    }
    if (character === '"') {
      quoted = !quoted;
      continue;
    }
    if (quoted) continue;
    if (character === ";") {
      while (index < source.length && source[index] !== "\n") index += 1;
      if (depth === 0) {
        const statement = source.slice(start, index).trimEnd();
        if (statement.trim()) statements.push(statement);
        start = index + 1;
      }
      continue;
    }
    if (character === "(") depth += 1;
    if (character === ")") depth = Math.max(0, depth - 1);
    if (character === "\n" && depth === 0) {
      const statement = source.slice(start, index).trimEnd();
      if (statement.trim()) statements.push(statement);
      start = index + 1;
    }
  }

  const last = source.slice(start).trim();
  if (last) statements.push(last);
  return statements;
}

function tokenize(statement: string): string[] {
  const tokens: string[] = [];
  let token = "";
  let quoted = false;
  for (let index = 0; index < statement.length; index += 1) {
    const character = statement[index] ?? "";
    if (character === "\\") {
      token += character;
      if (index + 1 < statement.length) token += statement[++index];
      continue;
    }
    if (character === '"') {
      quoted = !quoted;
      token += character;
      continue;
    }
    if (!quoted && /\s/.test(character)) {
      if (token) tokens.push(token);
      token = "";
      continue;
    }
    token += character;
  }
  if (token) tokens.push(token);
  return tokens;
}

function parseTtl(value: string): number | null {
  if (/^\d+$/.test(value)) {
    const seconds = Number(value);
    return Number.isSafeInteger(seconds) ? seconds : null;
  }
  if (!/^(\d+[wdhms])+$/i.test(value)) return null;
  const multipliers: Readonly<Record<string, number>> = {
    w: 604_800,
    d: 86_400,
    h: 3_600,
    m: 60,
    s: 1,
  };
  let total = 0;
  for (const [, amount, unit] of value.matchAll(/(\d+)([wdhms])/gi)) {
    if (!amount || !unit) return null;
    total += Number(amount) * (multipliers[unit.toLowerCase()] ?? 0);
    if (!Number.isSafeInteger(total)) return null;
  }
  return total;
}

function inspectStatements(source: string): {
  readonly errors: string[];
  readonly recordCount: number;
  readonly soaCount: number;
  readonly originCount: number;
} {
  const errors: string[] = [];
  let recordCount = 0;
  let soaCount = 0;
  let originCount = 0;

  for (const [index, statement] of splitStatements(source).entries()) {
    const tokens = tokenize(statement);
    const first = tokens[0];
    if (!first) continue;

    if (first.startsWith("$")) {
      const directive = first.toUpperCase();
      if (directive === "$ORIGIN") {
        originCount += 1;
        if (tokens.length !== 2) {
          errors.push("$ORIGIN must have exactly one domain value");
        }
      }
      if (directive === "$TTL" && (tokens.length !== 2 || parseTtl(tokens[1] ?? "") === null)) {
        errors.push("$TTL must have a valid duration");
      }
      if (directive !== "$ORIGIN" && directive !== "$TTL") {
        errors.push(`Unsupported zone-file directive ${first}`);
      }
      continue;
    }

    recordCount += 1;
    if (recordCount > maximumImportedRecords) {
      errors.push(`Zone files may contain at most ${maximumImportedRecords} records`);
      break;
    }

    const hasOwner = !/^\s/.test(statement);
    let cursor = hasOwner ? 1 : 0;
    while (cursor < tokens.length) {
      if (tokens[cursor]?.toUpperCase() === "IN") {
        cursor += 1;
        continue;
      }
      const possibleTtl = tokens[cursor];
      if (possibleTtl !== undefined && parseTtl(possibleTtl) !== null) {
        cursor += 1;
        continue;
      }
      break;
    }
    const type = tokens[cursor]?.toUpperCase();
    if (!type || !supportedTypes.has(type)) {
      errors.push(`Record ${index + 1} has an unsupported or invalid type`);
    } else if (type === "SOA") {
      soaCount += 1;
    }
  }

  if (originCount !== 1) {
    errors.push("Zone files must contain exactly one $ORIGIN directive");
  }
  if (soaCount !== 1) {
    errors.push("Zone files must contain exactly one SOA record");
  }
  return { errors, recordCount, soaCount, originCount };
}

function qualifyBindHostname(value: string, zoneDomain: string): string {
  const hostname = value.trim();
  return normalizeHostname(
    hostname.endsWith(".") ? hostname : `${hostname}.${zoneDomain}`,
  );
}

function decodeBindCharacterStrings(value: string): string {
  const segments: string[] = [];
  let cursor = 0;
  while (cursor < value.length) {
    while (/\s/.test(value[cursor] ?? "")) cursor += 1;
    if (cursor === value.length) break;
    if (value[cursor] !== '"') {
      throw new DnsValidationError(["TXT and CAA values must use quoted character strings"]);
    }
    cursor += 1;
    const segmentBytes: number[] = [];
    let closed = false;
    while (cursor < value.length) {
      const character = value[cursor] ?? "";
      cursor += 1;
      if (character === '"') {
        closed = true;
        break;
      }
      if (character !== "\\") {
        segmentBytes.push(...Buffer.from(character, "utf8"));
        continue;
      }
      const escaped = value[cursor];
      if (escaped === undefined) break;
      if (/^\d{3}$/.test(value.slice(cursor, cursor + 3))) {
        const octet = Number(value.slice(cursor, cursor + 3));
        if (octet > 255) {
          throw new DnsValidationError(["DNS character-string escapes must be between 000 and 255"]);
        }
        segmentBytes.push(octet);
        cursor += 3;
      } else {
        segmentBytes.push(...Buffer.from(escaped, "utf8"));
        cursor += 1;
      }
    }
    if (!closed) throw new DnsValidationError(["Unterminated quoted character string"]);
    try {
      segments.push(new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(segmentBytes)));
    } catch {
      throw new DnsValidationError(["DNS character-string data must be valid UTF-8"]);
    }
  }
  return segments.join("");
}

function parseSoa(
  parsed: DNSZone,
  zoneDomain: string,
  defaultTtl: number,
): ImportedSoa {
  const soa = parsed.soa;
  if (!soa || normalizeRecordName(soa.name, zoneDomain) !== "@") {
    throw new DnsValidationError(["The SOA record must be at the zone apex"]);
  }

  const serial = Number(soa.serial);
  const refresh = Number(soa.refresh);
  const retry = Number(soa.retry);
  const expire = Number(soa.expire);
  const minimum = Number(soa.minimum);
  const values = [serial, refresh, retry, expire, minimum];
  if (
    values.some(
      (value) =>
        !Number.isSafeInteger(value) ||
        value < 0 ||
        value > 4_294_967_295,
    )
  ) {
    throw new DnsValidationError(["SOA timers and serial must be unsigned 32-bit integers"]);
  }

  const ttl = soa.ttl ?? defaultTtl;
  if (!Number.isInteger(ttl) || ttl < 0 || ttl > 2_147_483_647) {
    throw new DnsValidationError(["SOA TTL must be between 0 and 2147483647 seconds"]);
  }

  return {
    mname: qualifyBindHostname(soa.mname, zoneDomain),
    rname: qualifyBindHostname(soa.rname, zoneDomain),
    serial: BigInt(serial),
    refresh: BigInt(refresh),
    retry: BigInt(retry),
    expire: BigInt(expire),
    minimum: BigInt(minimum),
    ttl,
  };
}

function recordInputs(parsed: DNSZone, zoneDomain: string): DnsRecordInput[] {
  const inputs: DnsRecordInput[] = [];
  const add = (
    type: DnsRecordInput["type"],
    entries: readonly object[] | undefined,
    toInput: (entry: Record<string, unknown>) => Omit<DnsRecordInput, "type">,
  ) => {
    for (const rawEntry of entries ?? []) {
      const entry = Object.fromEntries(Object.entries(rawEntry));
      inputs.push({ type, ...toInput(entry) });
    }
  };
  const name = (entry: Record<string, unknown>) =>
    typeof entry.name === "string" ? entry.name : "@";
  const ttl = (entry: Record<string, unknown>) =>
    typeof entry.ttl === "number" ? entry.ttl : undefined;
  const stringValue = (entry: Record<string, unknown>, key: string) => {
    const value = entry[key];
    if (typeof value !== "string") {
      throw new DnsValidationError([`Record ${key} value is invalid`]);
    }
    return value;
  };
  const numberValue = (entry: Record<string, unknown>, key: string) => {
    const value = entry[key];
    if (typeof value !== "number" || !Number.isInteger(value)) {
      throw new DnsValidationError([`Record ${key} value is invalid`]);
    }
    return value;
  };
  const target = (entry: Record<string, unknown>, key: string) =>
    qualifyBindHostname(stringValue(entry, key), zoneDomain);

  add("A", parsed.a, (entry) => ({
    name: name(entry),
    content: stringValue(entry, "ip"),
    ttl: ttl(entry),
  }));
  add("AAAA", parsed.aaaa, (entry) => ({
    name: name(entry),
    content: stringValue(entry, "ip"),
    ttl: ttl(entry),
  }));
  add("CNAME", parsed.cname, (entry) => ({
    name: name(entry),
    content: target(entry, "alias"),
    ttl: ttl(entry),
  }));
  add("MX", parsed.mx, (entry) => ({
    name: name(entry),
    content: target(entry, "host"),
    priority: numberValue(entry, "preference"),
    ttl: ttl(entry),
  }));
  add("TXT", parsed.txt, (entry) => ({
    name: name(entry),
    content: decodeBindCharacterStrings(stringValue(entry, "txt")),
    ttl: ttl(entry),
  }));
  add("NS", parsed.ns, (entry) => ({
    name: name(entry),
    content: target(entry, "host"),
    ttl: ttl(entry),
  }));
  add("SRV", parsed.srv, (entry) => ({
    name: name(entry),
    content: target(entry, "target"),
    priority: numberValue(entry, "priority"),
    weight: numberValue(entry, "weight"),
    port: numberValue(entry, "port"),
    ttl: ttl(entry),
  }));
  add("CAA", parsed.caa, (entry) => ({
    name: name(entry),
    content: decodeBindCharacterStrings(stringValue(entry, "value")),
    caaFlags: numberValue(entry, "flags"),
    caaTag: stringValue(entry, "tag").toLowerCase(),
    ttl: ttl(entry),
  }));
  add("PTR", parsed.ptr, (entry) => ({
    name: name(entry),
    content: target(entry, "host"),
    ttl: ttl(entry),
  }));
  return inputs;
}

export function parseBindZoneFile(
  source: string,
  expectedDomain: string,
  defaultTtl: number,
): BindZoneParseResult {
  const errors: string[] = [];
  if (Buffer.byteLength(source, "utf8") > maximumZoneFileBytes) {
    return {
      valid: false,
      errors: [`Zone files may not exceed ${maximumZoneFileBytes} bytes`],
      recordsTotal: 0,
      records: [],
      soa: null,
    };
  }

  const zoneDomain = normalizeZoneDomain(expectedDomain);
  const inspection = inspectStatements(source);
  errors.push(...inspection.errors);
  if (inspection.recordCount > maximumImportedRecords) {
    return {
      valid: false,
      errors,
      recordsTotal: Math.max(0, inspection.recordCount - inspection.soaCount),
      records: [],
      soa: null,
    };
  }

  let parsed: DNSZone;
  try {
    parsed = zonefile.parse(source);
  } catch {
    return {
      valid: false,
      errors: [...errors, "Zone-file syntax could not be parsed"],
      recordsTotal: Math.max(0, inspection.recordCount - inspection.soaCount),
      records: [],
      soa: null,
    };
  }

  let origin: string | null = null;
  if (typeof parsed.$origin === "string") {
    try {
      origin = normalizeZoneDomain(parsed.$origin);
    } catch (error) {
      if (error instanceof DnsValidationError) errors.push(...error.issues);
      else throw error;
    }
  }
  if (origin !== zoneDomain) {
    errors.push("The $ORIGIN must match the DNS zone domain");
  }

  const zoneTtl =
    typeof parsed.$ttl === "string"
      ? parseTtl(parsed.$ttl)
      : parsed.$ttl;
  const effectiveDefaultTtl = zoneTtl ?? defaultTtl;
  let soa: ImportedSoa | null = null;
  try {
    soa = parseSoa(parsed, zoneDomain, effectiveDefaultTtl);
  } catch (error) {
    if (error instanceof DnsValidationError) errors.push(...error.issues);
    else throw error;
  }

  const records: ValidatedDnsRecord[] = [];
  if (inspection.recordCount <= maximumImportedRecords) {
    try {
      for (const input of recordInputs(parsed, zoneDomain)) {
        const validatedInput = dnsRecordInputSchema.safeParse(input);
        if (!validatedInput.success) {
          errors.push(`Record ${records.length + 1} has invalid fields`);
          continue;
        }
        try {
          records.push(
            validateDnsRecord(
              validatedInput.data,
              zoneDomain,
              effectiveDefaultTtl,
            ),
          );
        } catch (error) {
          if (error instanceof DnsValidationError) {
            errors.push(
              `Record ${records.length + 1}: ${error.issues.join(", ")}`,
            );
          } else {
            throw error;
          }
        }
      }
    } catch (error) {
      if (error instanceof DnsValidationError) errors.push(...error.issues);
      else throw error;
    }
  }

  const identities = new Set<string>();
  const priorRecords: ValidatedDnsRecord[] = [];
  for (const record of records) {
    const identity = dnsRecordIdentity(record);
    if (identities.has(identity)) {
      errors.push(`Duplicate ${record.type} record at ${record.name}`);
    } else {
      identities.add(identity);
    }
    const conflict = dnsRecordConflict(record, priorRecords);
    if (conflict) errors.push(`${record.name}: ${conflict}`);
    priorRecords.push(record);
  }

  return {
    valid: errors.length === 0,
    errors,
    recordsTotal: Math.max(0, inspection.recordCount - inspection.soaCount),
    records: errors.length === 0 ? records : [],
    soa: errors.length === 0 ? soa : null,
  };
}
