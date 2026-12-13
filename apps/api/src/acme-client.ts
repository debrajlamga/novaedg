import { lookup as dnsLookup } from "node:dns";
import https from "node:https";
import * as acme from "acme-client";
import ipaddr from "ipaddr.js";
import type { AppConfig } from "./config.js";

const stagingDirectories = new Set(
  Object.values(acme.directory).flatMap((provider) =>
    Object.entries(provider)
      .filter(([name]) => name === "staging")
      .map(([, url]) => url),
  ),
);
const approvedHosts = new Set(
  [...stagingDirectories].map((directoryUrl) => new URL(directoryUrl).hostname),
);
let transportGuardInstalled = false;
let configuredHost: string | null = null;

export function configuredAcmeDirectoryUrl(config: AppConfig): string {
  const directoryUrl =
    config.acmeStagingDirectoryUrl ??
    config.acmeDirectoryUrl ??
    acme.directory.letsencrypt.staging;
  if (!stagingDirectories.has(directoryUrl)) {
    throw new Error("ACME directory must be an approved staging provider endpoint");
  }
  return directoryUrl;
}

export function assertSupportedAcmeDirectoryUrl(directoryUrl: string): void {
  if (!stagingDirectories.has(directoryUrl)) {
    throw new Error("ACME directory must be an approved staging provider endpoint");
  }
}

export function isPublicAcmeAddress(address: string): boolean {
  try {
    return ipaddr.process(address).range() === "unicast";
  } catch {
    return false;
  }
}

export function assertAcmeTransportUrl(
  requestUrl: string,
  baseUrl: string | undefined,
  expectedHost: string,
): URL {
  const url = new URL(requestUrl, baseUrl);
  if (
    url.protocol !== "https:" ||
    url.hostname !== expectedHost ||
    url.port !== "" ||
    url.username ||
    url.password
  ) {
    throw new Error("ACME request endpoint is not an approved HTTPS provider");
  }
  return url;
}

function createApprovedPublicLookup(host: string): NonNullable<https.AgentOptions["lookup"]> {
  return (hostname, options, callback) => {
    if (hostname !== host || !approvedHosts.has(hostname)) {
      callback(Object.assign(new Error("ACME endpoint hostname is not approved"), {
        code: "EACCES",
      }), "", 0);
      return;
    }
    dnsLookup(hostname, { all: true, verbatim: true }, (error, addresses) => {
      if (error) {
        callback(error, "", 0);
        return;
      }
      if (
        addresses.length === 0 ||
        addresses.some((entry) => !isPublicAcmeAddress(entry.address))
      ) {
        callback(Object.assign(new Error("ACME endpoint resolved to a non-public address"), {
          code: "EACCES",
        }), "", 0);
        return;
      }
      const family = typeof options === "number"
        ? options
        : options?.family ?? 0;
      const eligible = family === 0
        ? addresses
        : addresses.filter((entry) => entry.family === family);
      if (eligible.length === 0) {
        callback(Object.assign(new Error("ACME endpoint has no address for requested family"), {
          code: "ENOTFOUND",
        }), "", 0);
        return;
      }
      const selected = eligible[0]!;
      if (typeof options === "object" && options !== null && options.all) {
        callback(null, eligible);
      } else {
        callback(null, selected.address, selected.family);
      }
    });
  };
}

export function installAcmeTransportGuard(directoryUrl: string): void {
  assertSupportedAcmeDirectoryUrl(directoryUrl);
  const host = new URL(directoryUrl).hostname;
  if (transportGuardInstalled) {
    if (configuredHost !== host) {
      throw new Error("ACME transport is already configured for another provider");
    }
    return;
  }

  const parsedDirectoryUrl = new URL(directoryUrl);
  if (parsedDirectoryUrl.protocol !== "https:" || parsedDirectoryUrl.port !== "") {
    throw new Error("ACME provider endpoint must use HTTPS on its approved port");
  }
  acme.axios.defaults.maxRedirects = 0;
  acme.axios.defaults.proxy = false;
  acme.axios.defaults.httpsAgent = new https.Agent({
    rejectUnauthorized: true,
    minVersion: "TLSv1.2",
    lookup: createApprovedPublicLookup(host),
  });
  acme.axios.interceptors.request.use((request) => {
    assertAcmeTransportUrl(
      request.url ?? "",
      request.baseURL,
      host,
    );
    return request;
  });
  configuredHost = host;
  transportGuardInstalled = true;
}
