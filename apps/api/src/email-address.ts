import { domainToASCII } from "node:url";

const localPart = /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/;
const domainLabel = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

export function normalizeEmailAddress(input: string): string {
  if (
    input.length > 320 ||
    /[\r\n\0<>(),;:\\"[\]\s]/.test(input) ||
    input.indexOf("@") <= 0 ||
    input.indexOf("@") !== input.lastIndexOf("@")
  ) {
    throw new Error("invalid_email_address");
  }
  const [local, rawDomain] = input.split("@") as [string, string];
  const domain = domainToASCII(rawDomain.toLowerCase());
  if (
    Buffer.byteLength(local, "utf8") > 64 ||
    !localPart.test(local) ||
    !domain ||
    domain.length > 253 ||
    domain.split(".").length < 2 ||
    domain.split(".").some((label) => !domainLabel.test(label))
  ) {
    throw new Error("invalid_email_address");
  }
  return `${local}@${domain}`;
}

export function normalizeEmailDomain(input: string): string {
  const domain = domainToASCII(input.trim().replace(/\.$/, "").toLowerCase());
  if (
    !domain ||
    domain.length > 253 ||
    domain.split(".").length < 2 ||
    domain.split(".").some((label) => !domainLabel.test(label))
  ) {
    throw new Error("invalid_email_domain");
  }
  return domain;
}

export function emailDomain(address: string): string {
  return normalizeEmailAddress(address).split("@")[1]!;
}
