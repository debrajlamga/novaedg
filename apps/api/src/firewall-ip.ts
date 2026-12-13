import { isIP } from "node:net";
import ipaddr from "ipaddr.js";

export interface NormalizedFirewallNetwork {
  readonly value: string;
  readonly family: 4 | 6;
  readonly prefixLength: number;
}

function canonicalNetworkAddress(address: ipaddr.IPv4 | ipaddr.IPv6, prefixLength: number): string {
  const bytes = address.toByteArray();
  for (let index = 0; index < bytes.length; index += 1) {
    const remainingBits = prefixLength - index * 8;
    const mask = remainingBits >= 8
      ? 0xff
      : remainingBits <= 0
        ? 0
        : (0xff << (8 - remainingBits)) & 0xff;
    bytes[index] = bytes[index]! & mask;
  }
  return ipaddr.fromByteArray(bytes).toString().toLowerCase();
}

function normalizeAddress(address: string): ipaddr.IPv4 | ipaddr.IPv6 {
  if (isIP(address) === 0 || address.includes("%")) {
    throw new Error("Firewall source must be a valid IPv4 or IPv6 address");
  }
  let parsed: ipaddr.IPv4 | ipaddr.IPv6;
  try {
    parsed = ipaddr.parse(address);
  } catch {
    throw new Error("Firewall source must be a valid IPv4 or IPv6 address");
  }
  if (parsed.kind() === "ipv6") {
    const ipv6 = parsed as ipaddr.IPv6;
    if (ipv6.isIPv4MappedAddress()) return ipv6.toIPv4Address();
  }
  return parsed;
}

export function normalizeFirewallNetwork(value: string): NormalizedFirewallNetwork {
  const parts = value.trim().split("/");
  if (parts.length > 2 || !parts[0]) {
    throw new Error("Firewall network must be an IP address or CIDR");
  }
  if (isIP(parts[0]) === 0 || parts[0].includes("%")) {
    throw new Error("Firewall network must be a valid IPv4 or IPv6 address");
  }
  const parsed = ipaddr.parse(parts[0]);
  const originalFamily = parsed.kind() === "ipv4" ? 4 : 6;
  const maximumPrefix = originalFamily === 4 ? 32 : 128;
  let prefixLength = parts[1] === undefined
    ? maximumPrefix
    : Number(parts[1]);
  if (
    !Number.isInteger(prefixLength) ||
    prefixLength < 0 ||
    prefixLength > maximumPrefix ||
    (parts[1] !== undefined && !/^(?:0|[1-9]\d{0,2})$/.test(parts[1]))
  ) {
    throw new Error("Firewall CIDR prefix is invalid");
  }
  let address = parsed;
  if (parsed.kind() === "ipv6") {
    const ipv6 = parsed as ipaddr.IPv6;
    if (ipv6.isIPv4MappedAddress()) {
      if (prefixLength < 96) {
        throw new Error("IPv4-mapped IPv6 CIDRs must use a prefix of at least 96");
      }
      address = ipv6.toIPv4Address();
      prefixLength -= 96;
    }
  }
  const family = address.kind() === "ipv4" ? 4 : 6;
  const networkAddress = canonicalNetworkAddress(address, prefixLength);
  const valueIsAddress = prefixLength === (family === 4 ? 32 : 128);
  return {
    value: valueIsAddress ? networkAddress : `${networkAddress}/${prefixLength}`,
    family,
    prefixLength,
  };
}

export function firewallNetworkMatches(sourceAddress: string, network: string): boolean {
  const source = normalizeAddress(sourceAddress);
  const normalized = normalizeFirewallNetwork(network);
  if ((source.kind() === "ipv4" ? 4 : 6) !== normalized.family) return false;
  const [networkAddress, prefixLength] = normalized.value.includes("/")
    ? ipaddr.parseCIDR(normalized.value)
    : [ipaddr.parse(normalized.value), normalized.prefixLength];
  return source.match(networkAddress, prefixLength);
}
