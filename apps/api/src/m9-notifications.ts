import net from "node:net";
import tls from "node:tls";
import type { FastifyInstance } from "fastify";
import type { Prisma } from "./generated/prisma/client.js";
import type { AppConfig } from "./config.js";

export type TlsLifecycleNotificationEvent =
  | "certificate_issued"
  | "certificate_issuance_failed"
  | "certificate_renewal_approaching"
  | "certificate_renewed"
  | "certificate_renewal_failed"
  | "certificate_expired"
  | "certificate_activation_failed";

export interface TlsSupportContext {
  readonly supportModel: "internal_staff_only";
  readonly supportSystemImplemented: false;
  readonly ticketCompatible: true;
  readonly category: "tls_certificate";
  readonly organizationId: string;
  readonly certificateId: string;
  readonly primaryHostname: string;
  readonly status: string;
  readonly activationStatus: string;
  readonly failureCode: string | null;
  readonly failureMessageRedacted: string | null;
  readonly severity: "info" | "warning" | "high";
  readonly staffEscalationFields: readonly string[];
}

export function buildTlsSupportContext(input: {
  readonly organizationId: string;
  readonly certificateId: string;
  readonly primaryHostname: string;
  readonly status: string;
  readonly activationStatus: string;
  readonly failureCode: string | null;
  readonly failureMessageRedacted: string | null;
}): TlsSupportContext {
  const severity: "info" | "warning" | "high" =
    input.status === "EXPIRED" || input.status === "FAILED" ||
      input.activationStatus === "FAILED"
      ? "high"
      : input.status === "REPLACEMENT_PENDING" || input.status === "PENDING"
        ? "warning"
        : "info";

  return {
    supportModel: "internal_staff_only",
    supportSystemImplemented: false,
    ticketCompatible: true,
    category: "tls_certificate",
    organizationId: input.organizationId,
    certificateId: input.certificateId,
    primaryHostname: input.primaryHostname,
    status: input.status,
    activationStatus: input.activationStatus,
    failureCode: input.failureCode,
    failureMessageRedacted: input.failureMessageRedacted,
    severity,
    staffEscalationFields: [
      "organizationId",
      "certificateId",
      "primaryHostname",
      "status",
      "activationStatus",
      "failureCode",
    ],
  };
}

export interface SmtpDeliveryResult {
  readonly attempted: boolean;
  readonly delivered: boolean;
  readonly reason: string;
}

function sanitizeHeaderValue(value: string): string {
  return value.replace(/[\r\n\0]+/g, " ").trim();
}

function dotStuffBody(text: string): string {
  return text
    .replaceAll("\r\n", "\n")
    .replaceAll("\r", "\n")
    .split("\n")
    .map((line) => (line.startsWith(".") ? `.${line}` : line))
    .join("\r\n");
}

function createSmtpReader(socket: net.Socket | tls.TLSSocket) {
  let buffer = "";
  let waiting: ((line: string) => void) | null = null;
  let waitingReject: ((error: Error) => void) | null = null;
  const lines: string[] = [];

  const onData = (chunk: Buffer): void => {
    buffer += chunk.toString("utf8");
    for (;;) {
      const idx = buffer.indexOf("\r\n");
      if (idx === -1) break;
      const line = buffer.slice(0, idx);
      buffer = buffer.slice(idx + 2);
      if (waiting) {
        const resolve = waiting;
        waiting = null;
        waitingReject = null;
        resolve(line);
      } else {
        lines.push(line);
      }
    }
  };

  const onError = (error: Error): void => {
    if (waitingReject) {
      const reject = waitingReject;
      waiting = null;
      waitingReject = null;
      reject(error);
    }
  };

  socket.on("data", onData);
  socket.once("error", onError);

  const readLine = async (): Promise<string> => {
    if (lines.length > 0) return lines.shift()!;
    return await new Promise<string>((resolve, reject) => {
      waiting = resolve;
      waitingReject = reject;
    });
  };

  return {
    async readResponse(): Promise<{ readonly code: number; readonly lines: readonly string[] }> {
      const responseLines: string[] = [];
      for (;;) {
        const line = await readLine();
        responseLines.push(line);
        const match = /^(\d{3})([ -])/.exec(line);
        if (!match) {
          throw new Error("Invalid SMTP server response");
        }
        if (match[2] === " ") {
          return { code: Number(match[1]), lines: responseLines };
        }
      }
    },
  };
}

export async function sendRealSmtpEmail(
  config: AppConfig,
  input: {
    readonly to: string;
    readonly subject: string;
    readonly text: string;
  },
): Promise<SmtpDeliveryResult> {
  if (!config.smtpHost || !config.smtpPort || !config.smtpFrom) {
    return {
      attempted: false,
      delivered: false,
      reason: "smtp_not_configured",
    };
  }

  const host = config.smtpHost;
  const port = config.smtpPort;
  const from = sanitizeHeaderValue(config.smtpFrom);
  const to = sanitizeHeaderValue(input.to);
  const subject = sanitizeHeaderValue(input.subject);
  if (!to.includes("@") || !from.includes("@")) {
    return { attempted: false, delivered: false, reason: "invalid_email_address" };
  }

  let socket: net.Socket | tls.TLSSocket = config.smtpSecure
    ? tls.connect({ host, port, servername: host, rejectUnauthorized: true })
    : net.connect({ host, port });

  socket.setTimeout(10_000);
  const closeSocket = (): void => {
    if (!socket.destroyed) socket.destroy();
  };

  try {
    await new Promise<void>((resolve, reject) => {
      const event = config.smtpSecure ? "secureConnect" : "connect";
      socket.once(event, () => resolve());
      socket.once("error", reject);
      socket.once("timeout", () => reject(new Error("SMTP connection timed out")));
    });

    let reader = createSmtpReader(socket);
    const greeting = await reader.readResponse();
    if (greeting.code !== 220) {
      throw new Error(`Unexpected SMTP greeting ${greeting.code}`);
    }

    const sendCommand = async (command: string, expectedCodes: readonly number[]): Promise<void> => {
      socket.write(`${command}\r\n`);
      const response = await reader.readResponse();
      if (!expectedCodes.includes(response.code)) {
        throw new Error(`SMTP command failed with status ${response.code}`);
      }
    };

    const ehloDomain = sanitizeHeaderValue(config.apiDomain ?? "novaedge.local");
    await sendCommand(`EHLO ${ehloDomain}`, [250]);

    if (!config.smtpSecure) {
      await sendCommand("STARTTLS", [220]);
      const plainSocket = socket;
      const upgraded = tls.connect({
        socket: plainSocket,
        servername: host,
        rejectUnauthorized: true,
      });
      await new Promise<void>((resolve, reject) => {
        upgraded.once("secureConnect", () => resolve());
        upgraded.once("error", reject);
      });
      socket = upgraded;
      socket.setTimeout(10_000);
      reader = createSmtpReader(socket);
      await sendCommand(`EHLO ${ehloDomain}`, [250]);
    }

    if (config.smtpUser && config.smtpPass) {
      const credentials = Buffer.from(`\0${config.smtpUser}\0${config.smtpPass}`, "utf8").toString("base64");
      await sendCommand(`AUTH PLAIN ${credentials}`, [235]);
    }

    await sendCommand(`MAIL FROM:<${from}>`, [250]);
    await sendCommand(`RCPT TO:<${to}>`, [250, 251]);
    await sendCommand("DATA", [354]);
    const payload = [
      `From: <${from}>`,
      `To: <${to}>`,
      `Subject: ${subject}`,
      "MIME-Version: 1.0",
      "Content-Type: text/plain; charset=utf-8",
      "",
      dotStuffBody(input.text),
      ".",
    ].join("\r\n");
    socket.write(`${payload}\r\n`);
    const dataResponse = await reader.readResponse();
    if (dataResponse.code !== 250) {
      throw new Error(`SMTP DATA rejected with status ${dataResponse.code}`);
    }
    await sendCommand("QUIT", [221, 250]).catch(() => undefined);
    return { attempted: true, delivered: true, reason: "delivered" };
  } catch (error) {
    return {
      attempted: true,
      delivered: false,
      reason: error instanceof Error ? error.name : "smtp_delivery_failed",
    };
  } finally {
    closeSocket();
  }
}

export async function dispatchTlsLifecycleNotification(
  server: FastifyInstance,
  input: {
    readonly organizationId: string;
    readonly certificateId: string;
    readonly primaryHostname: string;
    readonly event: TlsLifecycleNotificationEvent;
    readonly status: string;
    readonly activationStatus: string;
    readonly failureCode?: string | null;
    readonly failureMessageRedacted?: string | null;
    readonly fingerprintSha256?: string | null;
    readonly notAfter?: Date | null;
    readonly requestId: string;
  },
): Promise<SmtpDeliveryResult> {
  const recipients = await server.prisma.organizationMember.findMany({
    where: {
      organizationId: input.organizationId,
      role: { in: ["OWNER", "ADMIN"] },
    },
    select: {
      user: { select: { email: true } },
    },
    take: 5,
  });

  const primaryRecipient = recipients[0]?.user.email ?? null;
  let delivery: SmtpDeliveryResult;
  if (!primaryRecipient) {
    delivery = { attempted: false, delivered: false, reason: "no_admin_recipient" };
  } else {
    const subject = `[NOVAEDGE TLS] ${input.event.replaceAll("_", " ")} (${input.primaryHostname})`;
    const text = [
      `Event: ${input.event}`,
      `Hostname: ${input.primaryHostname}`,
      `Certificate ID: ${input.certificateId}`,
      `Status: ${input.status}`,
      `Runtime Activation: ${input.activationStatus}`,
      input.notAfter ? `Expires At: ${input.notAfter.toISOString()}` : null,
      input.failureCode ? `Failure Code: ${input.failureCode}` : null,
      input.failureMessageRedacted ? `Details: ${input.failureMessageRedacted}` : null,
      "",
      "For assistance, contact NOVAEDGE internal staff support with the Certificate ID above.",
    ].filter(Boolean).join("\n");
    delivery = await sendRealSmtpEmail(server.appConfig, {
      to: primaryRecipient,
      subject,
      text,
    });
  }

  const supportContext = buildTlsSupportContext({
    organizationId: input.organizationId,
    certificateId: input.certificateId,
    primaryHostname: input.primaryHostname,
    status: input.status,
    activationStatus: input.activationStatus,
    failureCode: input.failureCode ?? null,
    failureMessageRedacted: input.failureMessageRedacted ?? null,
  });

  await server.prisma.tlsCertificateHistory.create({
    data: {
      organizationId: input.organizationId,
      certificateId: input.certificateId,
      action: `notification.${input.event}`,
      status: delivery.delivered ? "DELIVERED" : delivery.attempted ? "DELIVERY_FAILED" : "SKIPPED",
      requestId: input.requestId,
      fingerprintSha256: input.fingerprintSha256 ?? null,
      errorCode: delivery.delivered ? null : delivery.reason.slice(0, 80),
      metadata: {
        channel: "email",
        attempted: delivery.attempted,
        delivered: delivery.delivered,
        reason: delivery.reason,
        supportContext: supportContext as unknown as Prisma.InputJsonObject,
      },
    },
  }).catch((error: unknown) => {
    server.log.error({
      certificateId: input.certificateId,
      errorType: error instanceof Error ? error.name : "UnknownError",
    }, "Failed to record TLS notification history");
  });

  return delivery;
}
