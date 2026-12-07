import { createConnection, type Socket } from "node:net";

export interface ClamAvOptions {
  readonly host: string;
  readonly port: number;
  readonly timeoutMs: number;
}

export type ClamAvResult =
  | { readonly clean: true; readonly result: "OK" }
  | { readonly clean: false; readonly result: string };

export class ClamAvError extends Error {
  readonly code: string;
  readonly retryable: boolean;

  constructor(code: string, retryable = false) {
    super(code);
    this.name = "ClamAvError";
    this.code = code;
    this.retryable = retryable;
  }
}

function validateOptions(options: ClamAvOptions): void {
  if (
    !options.host ||
    !Number.isInteger(options.port) ||
    options.port < 1 ||
    options.port > 65_535 ||
    !Number.isInteger(options.timeoutMs) ||
    options.timeoutMs < 100 ||
    options.timeoutMs > 30_000
  ) {
    throw new ClamAvError("clamav_configuration_invalid");
  }
}

function connectionError(error: NodeJS.ErrnoException): ClamAvError {
  const transientCodes = new Set([
    "ECONNREFUSED",
    "ECONNRESET",
    "EHOSTUNREACH",
    "ENETUNREACH",
    "EPIPE",
    "EAI_AGAIN",
  ]);
  if (error.code && transientCodes.has(error.code)) {
    return new ClamAvError("clamav_unavailable", true);
  }
  return new ClamAvError("clamav_connection_failed");
}

function requestClamAv(
  options: ClamAvOptions,
  request: Buffer,
  parseResponse: (response: Buffer) => ClamAvResult | undefined,
): Promise<ClamAvResult> {
  try {
    validateOptions(options);
  } catch (error) {
    return Promise.reject(error);
  }
  return new Promise((resolve, reject) => {
    const socket: Socket = createConnection({ host: options.host, port: options.port });
    let response = Buffer.alloc(0);
    let settled = false;
    const timer = setTimeout(
      () => finish(new ClamAvError("clamav_timeout", true)),
      options.timeoutMs,
    );
    const finish = (error?: Error, result?: ClamAvResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (error) reject(error);
      else if (result) resolve(result);
      else reject(new ClamAvError("clamav_response_invalid"));
    };

    socket.once("error", (error: NodeJS.ErrnoException) => {
      finish(connectionError(error));
    });
    socket.once("end", () => {
      if (!settled) finish(new ClamAvError("clamav_connection_interrupted", true));
    });
    socket.once("connect", () => socket.write(request));
    socket.on("data", (chunk: Buffer) => {
      response = Buffer.concat([response, chunk]);
      if (response.length > 1_024) {
        finish(new ClamAvError("clamav_response_too_large"));
        return;
      }
      const terminator = response.indexOf(0);
      if (terminator < 0) return;
      if (terminator !== response.length - 1) {
        finish(new ClamAvError("clamav_response_invalid"));
        return;
      }
      const result = parseResponse(response.subarray(0, terminator));
      if (result) finish(undefined, result);
      else finish(new ClamAvError("clamav_scan_failed"));
    });
  });
}

export function pingClamAv(options: ClamAvOptions): Promise<void> {
  return requestClamAv(
    options,
    Buffer.from("zPING\0", "ascii"),
    (response) =>
      response.toString("ascii") === "PONG"
        ? { clean: true, result: "OK" }
        : undefined,
  ).then(() => undefined);
}

export async function isClamAvReady(options: ClamAvOptions): Promise<boolean> {
  try {
    await pingClamAv(options);
    return true;
  } catch (error) {
    if (error instanceof ClamAvError) return false;
    throw error;
  }
}

export function scanWithClamAv(
  content: Buffer,
  options: ClamAvOptions,
): Promise<ClamAvResult> {
  if (content.length === 0 || content.length > 512_000) {
    return Promise.reject(new ClamAvError("clamav_input_size_invalid"));
  }
  const chunks: Buffer[] = [Buffer.from("zINSTREAM\0", "ascii")];
  for (let offset = 0; offset < content.length; offset += 64 * 1024) {
    const chunk = content.subarray(offset, Math.min(offset + 64 * 1024, content.length));
    const frame = Buffer.allocUnsafe(4 + chunk.length);
    frame.writeUInt32BE(chunk.length, 0);
    chunk.copy(frame, 4);
    chunks.push(frame);
  }
  chunks.push(Buffer.alloc(4));
  const request = Buffer.concat(chunks);
  return requestClamAv(options, request, (response) => {
    const line = response.toString("utf8");
    if (/^stream: OK$/.test(line)) {
      return { clean: true, result: "OK" };
    }
    const found = /^stream: ([A-Za-z0-9_.-]{1,200}) FOUND$/.exec(line);
    return found?.[1] ? { clean: false, result: found[1] } : undefined;
  });
}
