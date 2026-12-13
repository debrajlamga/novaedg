import { createHmac, timingSafeEqual } from "node:crypto";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import ipaddr from "ipaddr.js";

/**
 * Alert webhook delivery (L3-03).
 *
 * Operator-configured HTTPS endpoints receive signed JSON payloads.
 * SSRF policy mirrors the proxy origin policy: only public unicast
 * addresses are allowed in production; loopback/private targets are
 * accepted only in test mode (NODE_ENV=test) so integration tests can
 * exercise a local receiver. DNS is resolved and every answer is
 * validated before connecting; redirects are never followed.
 */

export interface AlertWebhookEndpoint {
  readonly url: string;
  readonly secret: string;
}

export interface AlertWebhookPayload {
  readonly notificationId: string;
  readonly incidentId: string;
  readonly kind: string;
  readonly title: string;
  readonly details: string;
  readonly scope: string;
  readonly organizationId: string | null;
  readonly severity: string;
  readonly signal: string;
  readonly status: string;
  readonly escalationLevel: number;
  readonly occurredAt: string;
}

export type AlertWebhookResolver = (
  hostname: string,
) => Promise<readonly string[]>;

export const systemAlertWebhookResolver: AlertWebhookResolver = async (
  hostname,
) => {
  const addresses = await lookup(hostname, { all: true, verbatim: true });
  return addresses.map((entry) => entry.address);
};

const metadataAddresses = new Set([
  "100.100.100.200",
  "168.63.129.16",
  "fd00:ec2::254",
]);

function parseAddress(address: string): { normalized: string; range: string } | null {
  if (isIP(address) === 0 || address.includes("%")) return null;
  try {
    const parsed = ipaddr.process(address);
    return {
      normalized: parsed.toString().toLowerCase(),
      range: parsed.range(),
    };
  } catch {
    return null;
  }
}

export function isAlertWebhookAddressAllowed(
  address: string,
  allowLocal: boolean,
): boolean {
  const parsed = parseAddress(address);
  if (!parsed || metadataAddresses.has(parsed.normalized)) return false;
  if (parsed.range === "unicast") return true;
  if (!allowLocal) return false;
  return (
    parsed.range === "loopback" ||
    parsed.range === "private" ||
    parsed.range === "uniqueLocal"
  );
}

export function validateAlertWebhookUrl(
  rawUrl: string,
  allowLocal: boolean,
): string {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new Error("alert_webhook_url_invalid");
  }
  if (url.username || url.password) {
    throw new Error("alert_webhook_url_invalid");
  }
  if (url.protocol !== "https:" && !(allowLocal && url.protocol === "http:")) {
    throw new Error("alert_webhook_url_invalid");
  }
  if (!url.hostname) throw new Error("alert_webhook_url_invalid");
  return url.toString();
}

export async function validateAlertWebhookTarget(
  rawUrl: string,
  allowLocal: boolean,
  resolver: AlertWebhookResolver = systemAlertWebhookResolver,
): Promise<string> {
  const normalizedUrl = validateAlertWebhookUrl(rawUrl, allowLocal);
  const hostname = new URL(normalizedUrl).hostname;
  let addresses: readonly string[];
  if (isIP(hostname) !== 0) {
    addresses = [hostname];
  } else {
    try {
      addresses = await resolver(hostname);
    } catch {
      throw new Error("alert_webhook_dns_failed");
    }
  }
  if (addresses.length === 0 || addresses.length > 16) {
    throw new Error("alert_webhook_dns_failed");
  }
  for (const address of addresses) {
    if (!isAlertWebhookAddressAllowed(address, allowLocal)) {
      throw new Error("alert_webhook_target_blocked");
    }
  }
  return normalizedUrl;
}

export function signAlertWebhookPayload(secret: string, body: string): string {
  return createHmac("sha256", secret).update(body, "utf8").digest("hex");
}

export function verifyAlertWebhookSignature(
  secret: string,
  body: string,
  signatureHex: string,
): boolean {
  const expected = Buffer.from(signAlertWebhookPayload(secret, body), "utf8");
  const provided = Buffer.from(signatureHex, "utf8");
  if (expected.length !== provided.length) return false;
  return timingSafeEqual(expected, provided);
}

export interface AlertWebhookDeliveryResult {
  readonly statusCode: number;
}

export type AlertWebhookPoster = (
  url: string,
  body: string,
  headers: Readonly<Record<string, string>>,
  timeoutMs: number,
) => Promise<AlertWebhookDeliveryResult>;

export const systemAlertWebhookPoster: AlertWebhookPoster = async (
  url,
  body,
  headers,
  timeoutMs,
) => {
  const response = await fetch(url, {
    method: "POST",
    headers,
    body,
    redirect: "error",
    signal: AbortSignal.timeout(timeoutMs),
  });
  // Drain the body so the connection can be reused/closed cleanly.
  await response.arrayBuffer().catch(() => undefined);
  return { statusCode: response.status };
};

export async function deliverAlertWebhook(
  endpoint: AlertWebhookEndpoint,
  payload: AlertWebhookPayload,
  options: {
    readonly allowLocal: boolean;
    readonly timeoutMs?: number;
    readonly resolver?: AlertWebhookResolver;
    readonly poster?: AlertWebhookPoster;
  },
): Promise<{ readonly statusCode: number }> {
  const url = await validateAlertWebhookTarget(
    endpoint.url,
    options.allowLocal,
    options.resolver,
  );
  const body = JSON.stringify(payload);
  const signature = signAlertWebhookPayload(endpoint.secret, body);
  const poster = options.poster ?? systemAlertWebhookPoster;
  return poster(
    url,
    body,
    {
      "content-type": "application/json",
      "x-novaedge-alert-signature": `sha256=${signature}`,
      "x-novaedge-alert-notification": payload.notificationId,
    },
    options.timeoutMs ?? 10_000,
  );
}
