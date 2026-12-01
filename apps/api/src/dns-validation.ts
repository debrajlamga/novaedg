import { isIP } from "node:net";
import { domainToASCII } from "node:url";
import { z } from "zod";

export const dnsRecordTypes = [
  "A",
  "AAAA",
  "CNAME",
  "MX",
  "TXT",
  "NS",
  "SRV",
  "CAA",
  "PTR",
] as const;

export type DnsRecordType = (typeof dnsRecordTypes)[number];

export const dnsRecordInputSchema = z
  .object({
    name: z.string().trim().min(1).max(253),
    type: z.enum(dnsRecordTypes),
    content: z.string().max(4096),
    ttl: z.number().int().min(0).max(2_147_483_647).optional(),
    priority: z.number().int().min(0).max(65_535).optional(),
    weight: z.number().int().min(0).max(65_535).optional(),
    port: z.number().int().min(0).max(65_535).optional(),
    caaFlags: z.number().int().min(0).max(255).optional(),
    caaTag: z.string().trim().toLowerCase().max(15).optional(),
  })
  .strict();

export type DnsRecordInput = z.infer<typeof dnsRecordInputSchema>;

export interface ValidatedDnsRecord {
  readonly name: string;
  readonly type: DnsRecordType;
  readonly content: string;
  readonly ttl: number;
  readonly priority: number;
  readonly weight: number;
  readonly port: number;
  readonly caaFlags: number;
  readonly caaTag: string;
}

export class DnsValidationError extends Error {
  constructor(readonly issues: readonly string[]) {
    super(issues.join("; "));
    this.name = "DnsValidationError";
  }
}

const maximumDomainLength = 253;
const maximumLabelLength = 63;
const maximumTtl = 2_147_483_647;

function toAsciiDomain(value: string): string {
  const withoutFinalDot = value.endsWith(".") ? value.slice(0, -1) : value;
  const ascii = domainToASCII(withoutFinalDot).toLowerCase();
  if (
    !ascii ||
    ascii.length > maximumDomainLength ||
    ascii.split(".").some(
      (label) =>
        label.length === 0 ||
        label.length > maximumLabelLength ||
        !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label),
    )
  ) {
    throw new DnsValidationError(["A valid DNS domain name is required"]);
  }
  return ascii;
}

export function normalizeZoneDomain(value: string): string {
  const normalized = toAsciiDomain(value.trim());
  if (isIP(normalized)) {
    throw new DnsValidationError(["A zone name must be a domain, not an IP address"]);
  }
  return normalized;
}

export function normalizeHostname(value: string): string {
  const trimmed = value.trim();
  if (trimmed === "." || isIP(trimmed)) {
    throw new DnsValidationError(["A valid hostname is required"]);
  }
  return toAsciiDomain(trimmed);
}

export function normalizeRecordName(value: string, zoneDomain: string): string {
  const trimmed = value.trim();
  if (trimmed === "@") return "@";

  const hasFinalDot = trimmed.endsWith(".");
  let relative = trimmed;
  if (hasFinalDot) {
    const absolute = toAsciiDomain(trimmed);
    if (absolute === zoneDomain) return "@";
    if (!absolute.endsWith(`.${zoneDomain}`)) {
      throw new DnsValidationError(["Record name must be inside its DNS zone"]);
    }
    relative = absolute.slice(0, -(zoneDomain.length + 1));
  }

  const normalized = domainToASCII(relative).toLowerCase();
  const labels = normalized.split(".");
  if (
    !normalized ||
    normalized.length + zoneDomain.length + 1 > maximumDomainLength ||
    labels.some(
      (label, index) =>
        label.length === 0 ||
        label.length > maximumLabelLength ||
        (label === "*" && index !== 0) ||
        !/^(?:\*|[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)$/.test(label),
    )
  ) {
    throw new DnsValidationError(["A valid zone-relative DNS record name is required"]);
  }
  return normalized;
}

function requireNoUnusedFields(
  input: DnsRecordInput,
  allowed: readonly (keyof DnsRecordInput)[],
  issues: string[],
): void {
  for (const field of [
    "priority",
    "weight",
    "port",
    "caaFlags",
    "caaTag",
  ] as const) {
    if (input[field] !== undefined && !allowed.includes(field)) {
      issues.push(`${field} is not valid for ${input.type} records`);
    }
  }
}

function requireHostname(
  value: string,
  label: string,
  issues: string[],
): string {
  try {
    return normalizeHostname(value);
  } catch {
    issues.push(`${label} must be a valid hostname`);
    return value.trim();
  }
}

export function validateDnsRecord(
  input: DnsRecordInput,
  zoneDomain: string,
  defaultTtl: number,
): ValidatedDnsRecord {
  const issues: string[] = [];
  let name = input.name;
  let content = input.content;
  let priority = 0;
  let weight = 0;
  let port = 0;
  let caaFlags = 0;
  let caaTag = "";

  try {
    name = normalizeRecordName(input.name, zoneDomain);
  } catch (error) {
    if (error instanceof DnsValidationError) issues.push(...error.issues);
    else throw error;
  }

  if (input.ttl !== undefined && (input.ttl < 0 || input.ttl > maximumTtl)) {
    issues.push("TTL must be between 0 and 2147483647 seconds");
  }
  if (
    input.priority !== undefined &&
    (!Number.isInteger(input.priority) || input.priority < 0 || input.priority > 65_535)
  ) {
    issues.push("Priority must be between 0 and 65535");
  }
  if (
    input.weight !== undefined &&
    (!Number.isInteger(input.weight) || input.weight < 0 || input.weight > 65_535)
  ) {
    issues.push("Weight must be between 0 and 65535");
  }
  if (
    input.port !== undefined &&
    (!Number.isInteger(input.port) || input.port < 0 || input.port > 65_535)
  ) {
    issues.push("Port must be between 0 and 65535");
  }
  if (
    input.caaFlags !== undefined &&
    (!Number.isInteger(input.caaFlags) || input.caaFlags < 0 || input.caaFlags > 255)
  ) {
    issues.push("CAA flags must be between 0 and 255");
  }
  if (input.content.length > 4096) {
    issues.push("Record content must not exceed 4096 characters");
  }

  switch (input.type) {
    case "A":
      requireNoUnusedFields(input, [], issues);
      if (isIP(content.trim()) !== 4) issues.push("A record content must be a valid IPv4 address");
      content = content.trim();
      break;
    case "AAAA":
      requireNoUnusedFields(input, [], issues);
      if (isIP(content.trim()) !== 6) issues.push("AAAA record content must be a valid IPv6 address");
      content = content.trim().toLowerCase();
      break;
    case "CNAME":
      requireNoUnusedFields(input, [], issues);
      if (name === "@") issues.push("CNAME records are not allowed at the zone apex");
      content = requireHostname(content, "CNAME target", issues);
      break;
    case "MX":
      requireNoUnusedFields(input, ["priority"], issues);
      if (input.priority === undefined) issues.push("MX records require a priority");
      priority = input.priority ?? 0;
      content = requireHostname(content, "MX target", issues);
      break;
    case "TXT":
      requireNoUnusedFields(input, [], issues);
      if (/[\u0000-\u0008\u000b-\u001f\u007f]/.test(content)) {
        issues.push("TXT content must not contain control characters");
      }
      if (Buffer.byteLength(content, "utf8") > 4096) {
        issues.push("TXT content must not exceed 4096 UTF-8 bytes");
      }
      break;
    case "NS":
      requireNoUnusedFields(input, [], issues);
      content = requireHostname(content, "Nameserver target", issues);
      break;
    case "SRV":
      requireNoUnusedFields(input, ["priority", "weight", "port"], issues);
      if (input.priority === undefined) issues.push("SRV records require a priority");
      if (input.weight === undefined) issues.push("SRV records require a weight");
      if (input.port === undefined) issues.push("SRV records require a port");
      if (!/^_[a-z0-9-]+\._(?:tcp|udp|sctp)(?:\.[a-z0-9_*-]+)*$/i.test(name)) {
        issues.push("SRV record names must use the _service._tcp, _udp or _sctp form");
      }
      priority = input.priority ?? 0;
      weight = input.weight ?? 0;
      port = input.port ?? 0;
      content = requireHostname(content, "SRV target", issues);
      break;
    case "CAA":
      requireNoUnusedFields(input, ["caaFlags", "caaTag"], issues);
      if (input.caaFlags === undefined) issues.push("CAA records require flags");
      if (!input.caaTag || !["issue", "issuewild", "iodef"].includes(input.caaTag)) {
        issues.push("CAA tag must be issue, issuewild or iodef");
      }
      caaFlags = input.caaFlags ?? 0;
      caaTag = input.caaTag ?? "";
      if (/[\u0000-\u001f\u007f]/.test(content)) {
        issues.push("CAA content must not contain control characters");
      }
      if (Buffer.byteLength(content, "utf8") > 255) {
        issues.push("CAA content must not exceed 255 UTF-8 bytes");
      }
      if (caaTag === "iodef" && content) {
        try {
          const uri = new URL(content);
          if (!["http:", "https:", "mailto:"].includes(uri.protocol)) {
            issues.push("CAA iodef content must use http, https or mailto");
          }
        } catch {
          issues.push("CAA iodef content must be a valid http, https or mailto URI");
        }
      }
      break;
    case "PTR":
      requireNoUnusedFields(input, [], issues);
      content = requireHostname(content, "PTR target", issues);
      break;
  }

  if (issues.length > 0) throw new DnsValidationError(issues);

  return {
    name,
    type: input.type,
    content,
    ttl: input.ttl ?? defaultTtl,
    priority,
    weight,
    port,
    caaFlags,
    caaTag,
  };
}

export function dnsRecordConflict(
  candidate: Pick<ValidatedDnsRecord, "name" | "type">,
  existing: readonly Pick<ValidatedDnsRecord, "name" | "type">[],
): string | null {
  for (const record of existing) {
    if (record.name !== candidate.name) continue;
    if (record.type === "CNAME" || candidate.type === "CNAME") {
      return "CNAME records cannot coexist with other record types at the same name";
    }
  }
  return null;
}

export function dnsRecordIdentity(record: ValidatedDnsRecord): string {
  return JSON.stringify([
    record.name,
    record.type,
    record.content,
    record.priority,
    record.weight,
    record.port,
    record.caaFlags,
    record.caaTag,
  ]);
}
