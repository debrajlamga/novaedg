const transientCodes = new Set([
  "08000",
  "08003",
  "08006",
  "28000",
  "57P01",
  "57P02",
  "57P03",
  "ECONNABORTED",
  "ECONNREFUSED",
  "ECONNRESET",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "ETIMEDOUT",
  "P1001",
  "P1002",
  "P1017",
]);

const transientAdapterKinds = new Set([
  "ConnectionClosed",
  "DatabaseNotReachable",
  "SocketTimeout",
]);

export interface QueueDatabaseRetryOptions {
  readonly maxAttempts?: number;
  readonly baseDelayMs?: number;
  readonly maxDelayMs?: number;
  readonly random?: () => number;
  readonly sleep?: (milliseconds: number) => Promise<void>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isTransientDatabaseError(error: unknown): boolean {
  const pending: unknown[] = [error];
  const visited = new Set<unknown>();
  while (pending.length > 0 && visited.size < 8) {
    const current = pending.shift();
    if (!current || visited.has(current)) continue;
    visited.add(current);
    if (typeof current === "object") {
      const candidate = current as { code?: unknown; cause?: unknown; meta?: unknown };
      if (typeof candidate.code === "string" && transientCodes.has(candidate.code)) {
        return true;
      }
      if ((candidate.code === "P2010" || candidate.code === "P1010") && isRecord(candidate.meta)) {
        if (
          typeof candidate.meta.code === "string" &&
          transientCodes.has(candidate.meta.code)
        ) {
          return true;
        }
        const adapterError = candidate.meta.driverAdapterError;
        const adapterCause = isRecord(adapterError) ? adapterError.cause : undefined;
        if (
          isRecord(adapterCause) &&
          ((typeof adapterCause.kind === "string" &&
            transientAdapterKinds.has(adapterCause.kind)) ||
            (typeof adapterCause.code === "string" &&
              transientCodes.has(adapterCause.code)) ||
            (typeof adapterCause.originalCode === "string" &&
              transientCodes.has(adapterCause.originalCode)))
        ) {
          return true;
        }
      }
      if (candidate.cause) pending.push(candidate.cause);
    }
    if (
      current instanceof Error &&
      /\b(ECONNABORTED|ECONNREFUSED|ECONNRESET|EHOSTUNREACH|ENETUNREACH|ETIMEDOUT)\b/.test(
        current.message,
      )
    ) {
      return true;
    }
  }
  return false;
}

const defaultSleep = (milliseconds: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, milliseconds));

export async function withQueueDatabaseRetry<T>(
  operation: () => Promise<T>,
  options: QueueDatabaseRetryOptions = {},
): Promise<T> {
  const maxAttempts = options.maxAttempts ?? 3;
  const baseDelayMs = options.baseDelayMs ?? 100;
  const maxDelayMs = options.maxDelayMs ?? 500;
  const random = options.random ?? Math.random;
  const sleep = options.sleep ?? defaultSleep;
  if (
    !Number.isInteger(maxAttempts) ||
    maxAttempts < 1 ||
    maxAttempts > 5 ||
    !Number.isInteger(baseDelayMs) ||
    baseDelayMs < 0 ||
    !Number.isInteger(maxDelayMs) ||
    maxDelayMs < baseDelayMs
  ) {
    throw new Error("Queue database retry limits are invalid");
  }
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      return await operation();
    } catch (error) {
      if (attempt === maxAttempts || !isTransientDatabaseError(error)) {
        throw error;
      }
      const exponential = Math.min(maxDelayMs, baseDelayMs * (2 ** (attempt - 1)));
      const jitter = Math.min(1, Math.max(0, random()));
      await sleep(Math.round(exponential * (0.8 + jitter * 0.4)));
    }
  }
  throw new Error("Queue database retry exhausted without a result");
}
