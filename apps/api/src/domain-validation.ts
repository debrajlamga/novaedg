import { isIP } from "node:net";
import { domainToASCII } from "node:url";
import { z } from "zod";
import { DnsValidationError, normalizeHostname } from "./dns-validation.js";

const maximumDomainLength = 253;
const maximumLabelLength = 63;

export function normalizeManagedDomain(value: string): string {
  const trimmed = value.trim();
  const withoutFinalDot = trimmed.endsWith(".") ? trimmed.slice(0, -1) : trimmed;
  const ascii = domainToASCII(withoutFinalDot).toLowerCase();
  const labels = ascii.split(".");
  if (
    !ascii ||
    ascii.length > maximumDomainLength ||
    isIP(ascii) !== 0 ||
    labels.length < 2 ||
    labels.some(
      (label) =>
        label.length === 0 ||
        label.length > maximumLabelLength ||
        !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label),
    )
  ) {
    throw new DnsValidationError(["A valid fully qualified domain name is required"]);
  }
  return ascii;
}

export function normalizeDomainNameserver(value: string): string {
  return normalizeHostname(value);
}

export function domainBelongsToZone(domain: string, zoneDomain: string): boolean {
  return domain === zoneDomain || domain.endsWith(`.${zoneDomain}`);
}

export const managedDomainInputSchema = z
  .string()
  .trim()
  .min(1)
  .max(maximumDomainLength)
  .transform((value) => normalizeManagedDomain(value));

export const verificationMethods = ["TXT", "CNAME", "HTTP", "HTTPS"] as const;
export type DomainVerificationMethod = (typeof verificationMethods)[number];
