import http, { type Server } from "node:http";
import { cpus, freemem, totalmem } from "node:os";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { execFileSync } from "node:child_process";
import { createProxyHttpServer } from "../src/proxy-runtime.js";
import { parseProxyConfiguration } from "../src/proxy-config.js";
import { ProxyCacheStorage } from "../src/proxy-cache-store.js";

export function percentile(values: readonly number[], percentileValue: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((left, right) => left - right);
  const index = Math.max(0, Math.ceil((percentileValue / 100) * sorted.length) - 1);
  return sorted[Math.min(index, sorted.length - 1)]!;
}

export function sanitizePerformanceTarget(value: string): string {
  const url = new URL(value);
  if (!["localhost", "127.0.0.1", "::1"].includes(url.hostname) &&
      url.hostname !== "[::1]") {
    throw new Error("M16 performance targets must use a local loopback host");
  }
  return `${url.protocol}//${url.host}${url.pathname === "/" ? "" : url.pathname}`;
}

function tryGitRevision(): string {
  try {
    return execFileSync("git", ["rev-parse", "--short", "HEAD"], {
      cwd: resolve("../../"),
      encoding: "utf8",
    }).trim();
  } catch {
    return "unavailable";
  }
}

interface Measurement {
  readonly latencyMs: number;
  readonly status: number;
  readonly error: string | null;
}

function httpErrorCount(measurements: readonly Measurement[]): number {
  return measurements.filter((item) => item.status === 0 || item.status >= 400).length;
}

interface CategoryOptions {
  readonly durationMs: number;
  readonly concurrency: number;
  readonly target: string;
  readonly host: string;
  readonly method: string;
  readonly body: string | undefined;
  readonly hardRequestCeiling: number;
  readonly origin?: string;
}

async function listen(server: Server): Promise<number> {
  await new Promise<void>((resolveListen, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolveListen);
  });
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Unable to determine local listen port");
  return address.port;
}

async function close(server: Server): Promise<void> {
  await new Promise<void>((resolveClose, reject) => {
    server.close((error) => error ? reject(error) : resolveClose());
  });
}

async function sendRequest(
  target: string,
  host: string,
  method: string,
  body: string | undefined,
  timeoutMs = 5_000,
  origin?: string,
): Promise<{ readonly status: number; readonly body: Buffer; readonly headers: http.IncomingHttpHeaders }> {
  return await new Promise((resolveRequest, reject) => {
    const url = new URL(target);
    const request = http.request({
      protocol: url.protocol,
      hostname: url.hostname,
      port: url.port,
      path: `${url.pathname}${url.search}`,
      method,
      headers: {
        host,
        ...(body ? { "content-type": "application/json", "content-length": Buffer.byteLength(body) } : {}),
        ...(origin ? { origin } : {}),
      },
    }, (response) => {
      const chunks: Buffer[] = [];
      response.on("data", (chunk: Buffer) => chunks.push(chunk));
      response.once("end", () => resolveRequest({
        status: response.statusCode ?? 0,
        body: Buffer.concat(chunks),
        headers: response.headers,
      }));
    });
    request.setTimeout(timeoutMs, () => request.destroy(new Error("timeout")));
    request.once("error", reject);
    if (body) request.write(body);
    request.end();
  });
}

async function runCategory(category: "load"|"stress"|"soak", options: CategoryOptions) {
  const measurements: Measurement[] = [];
  let stopped = false;
  const startedAt = performance.now();
  const deadline = startedAt + options.durationMs;
  let requests = 0;
  let inFlight = 0;

  async function worker(): Promise<void> {
    while (!stopped && performance.now() < deadline && requests < options.hardRequestCeiling) {
      inFlight += 1;
      requests += 1;
      const requestStarted = performance.now();
      try {
        const response = await sendRequest(
          options.target,
          options.host,
          options.method,
          options.body,
          5_000,
          options.origin,
        );
        measurements.push({
          latencyMs: performance.now() - requestStarted,
          status: response.status,
          error: null,
        });
      } catch (error) {
        measurements.push({
          latencyMs: performance.now() - requestStarted,
          status: 0,
          error: error instanceof Error ? error.name : "unknown",
        });
      } finally {
        inFlight -= 1;
      }
    }
  }

  await Promise.all(Array.from({ length: options.concurrency }, worker));
  stopped = true;
  const elapsedSeconds = (performance.now() - startedAt) / 1000;
  const latencies = measurements.map((item) => item.latencyMs);
  const successes = measurements.filter((item) => item.status >= 200 && item.status < 400).length;
  const errors = measurements.filter((item) => item.status === 0).length;
  const httpErrors = httpErrorCount(measurements);
  const statusCounts = new Map<number, number>();
  for (const item of measurements) statusCounts.set(item.status, (statusCounts.get(item.status) ?? 0) + 1);

  return {
    category,
    concurrency: options.concurrency,
    durationSeconds: Number(elapsedSeconds.toFixed(3)),
    requests: measurements.length,
    successfulRequests: successes,
    transportErrors: errors,
    httpErrors,
    errorRate: measurements.length === 0 ? 0 : httpErrors / measurements.length,
    throughputRps: elapsedSeconds === 0 ? 0 : measurements.length / elapsedSeconds,
    p50Ms: percentile(latencies, 50),
    p95Ms: percentile(latencies, 95),
    p99Ms: percentile(latencies, 99),
    maxLatencyMs: latencies.length === 0 ? 0 : Math.max(...latencies),
    statusCounts: Object.fromEntries([...statusCounts.entries()].sort()),
  };
}

async function main(): Promise<void> {
  const category = (process.env.M16_CATEGORY ?? "load") as "load"|"stress"|"soak";
  if (!["load","stress","soak"].includes(category)) throw new Error("M16_CATEGORY must be load, stress, or soak");
  const durationSeconds = Math.min(300, Math.max(1, Number(process.env.M16_DURATION_SECONDS ?? "10")));
  const maxConcurrency = Math.min(128, Math.max(1, Number(process.env.M16_MAX_CONCURRENCY ?? "32")));
  const hardRequestCeiling = Math.min(2_000_000, Math.max(1, Number(process.env.M16_REQUEST_CEILING ?? "100000")));
  const apiBaseUrl = process.env.M16_API_BASE_URL ? sanitizePerformanceTarget(process.env.M16_API_BASE_URL) : null;
  const outputDirectory = resolve(process.env.M16_OUTPUT_DIR ?? "../../.m16-local/current");

  await mkdir(outputDirectory, { recursive: true });
  const cacheDirectory = await mkdtemp(join(tmpdir(), "novaedge-m16-cache-"));
  const cacheStorage = new ProxyCacheStorage({
    directory: join(cacheDirectory, "cache"),
    maximumBytes: 64 * 1024 * 1024,
    maximumObjectBytes: 1024 * 1024,
  });

  const origin = http.createServer((_request, response) => {
    const body = JSON.stringify({ ok: true, source: "m16-loopback-origin" });
    response.writeHead(200, {
      "content-type": "application/json",
      "cache-control": "public, max-age=1",
      "content-length": Buffer.byteLength(body),
    });
    response.end(body);
  });
  const originPort = await listen(origin);

  const proxyConfiguration = parseProxyConfiguration({
    mode: "local-development",
    allowedLocalOriginAddresses: ["127.0.0.1"],
    maxRequestBodyBytes: 1024 * 1024,
    maxConcurrentRequests: maxConcurrency,
    routes: [{
      hostname: "app.example.test",
      originProtocol: "http",
      originHostname: "127.0.0.1",
      originPort,
      enabled: true,
      requestTimeoutMs: 5_000,
      applicationId: "22222222-2222-4222-8222-222222222222",
      organizationId: "11111111-1111-4111-8111-111111111111",
      cache: {
        enabled: true,
        defaultTtlSeconds: 1,
        maxTtlSeconds: 1,
        bypassPathPrefixes: [],
        bypassQueryKeys: ["bypass"],
      },
    }],
  });
  const proxy = await createProxyHttpServer(proxyConfiguration, {
    cacheStorage,
    logger: {
      debug() {},
      info() {},
      warn() {},
      error() {},
    },
  });
  const proxyPort = await listen(proxy);
  const proxyTarget = `http://127.0.0.1:${proxyPort}/m16/load`;

  const cacheMiss = await sendRequest(proxyTarget, "app.example.test", "GET", undefined);
  const cacheHit = await sendRequest(proxyTarget, "app.example.test", "GET", undefined);
  await new Promise((resolveSleep) => setTimeout(resolveSleep, 1_100));
  const cacheExpired = await sendRequest(proxyTarget, "app.example.test", "GET", undefined);
  const cacheBypass = await sendRequest(`${proxyTarget}?bypass=true`, "app.example.test", "GET", undefined);
  const directLookup = await cacheStorage.lookup(
    {
      organizationId: "11111111-1111-4111-8111-111111111111",
      applicationId: "22222222-2222-4222-8222-222222222222",
      hostname: "app.example.test",
    },
    "/m16/load",
    {},
    1,
  );

  const stages = category === "stress"
    ? [1, 4, 8, Math.min(16, maxConcurrency), maxConcurrency]
    : [maxConcurrency];
  const stageDurationSeconds = category === "stress"
    ? Math.max(1, Math.floor(durationSeconds / stages.length))
    : durationSeconds;
  const stageResults = [];
  for (const concurrency of stages) {
    stageResults.push(await runCategory(category, {
      durationMs: stageDurationSeconds * 1000,
      concurrency,
      target: proxyTarget,
      host: "app.example.test",
      method: "GET",
      body: undefined,
      hardRequestCeiling,
    }));
  }

  const purge = await cacheStorage.purge(
    {
      organizationId: "11111111-1111-4111-8111-111111111111",
      applicationId: "22222222-2222-4222-8222-222222222222",
    },
    { scope: "URL", hostname: "app.example.test", requestTarget: "/m16/load" },
  );

  let apiMeasurement = null;
  if (apiBaseUrl) {
    const apiMode = process.env.M16_API_MODE ?? "health";
    let apiTarget = `${apiBaseUrl}/health/live`;
    let apiMethod = "GET";
    let apiBody: string | undefined;
    let apiOrigin: string | undefined;
    if (apiMode === "auth") {
      const email = `m16-${process.pid}@example.test`;
      const password = "M16-local-only-password";
      apiOrigin = apiBaseUrl;
      const registration = await sendRequest(
        `${apiBaseUrl}/api/v1/auth/register`,
        "127.0.0.1",
        "POST",
        JSON.stringify({ email, password }),
        5_000,
        apiOrigin,
      );
      if (registration.status !== 201) {
        throw new Error(`M16 auth setup registration failed with status ${registration.status}`);
      }
      apiTarget = `${apiBaseUrl}/api/v1/auth/login`;
      apiMethod = "POST";
      apiBody = JSON.stringify({ email, password });
    }
    apiMeasurement = await runCategory(category, {
      durationMs: stageDurationSeconds * 1000,
      concurrency: maxConcurrency,
      target: apiTarget,
      host: "127.0.0.1",
      method: apiMethod,
      body: apiBody,
      hardRequestCeiling,
      origin: apiOrigin,
    });
  }

  const cpu = process.cpuUsage();
  const report = {
    schemaVersion: 1,
    category,
    codeVersion: process.env.M16_CODE_VERSION ?? tryGitRevision(),
    measuredAt: new Date().toISOString(),
    environment: {
      node: process.version,
      platform: process.platform,
      arch: process.arch,
      logicalCpuCount: cpus().length,
      totalMemoryBytes: totalmem(),
      freeMemoryBytes: freemem(),
      hostOnlyLoopback: true,
    },
    workload: {
      durationSeconds,
      maxConcurrency,
      hardRequestCeiling,
      apiBaseUrl,
      apiMode: process.env.M16_API_MODE ?? "health",
      proxyTarget,
    },
    cacheStates: {
      missStatus: cacheMiss.status,
      hitStatus: cacheHit.status,
      expiredStatus: cacheExpired.status,
      bypassStatus: cacheBypass.status,
      missCacheHeader: cacheMiss.headers["x-cache"] ?? null,
      hitCacheHeader: cacheHit.headers["x-cache"] ?? null,
      expiredCacheHeader: cacheExpired.headers["x-cache"] ?? null,
      bypassCacheHeader: cacheBypass.headers["x-cache"] ?? null,
      purge,
      directLookupKind: directLookup.kind,
      metricsBeforePurge: cacheStorage.metrics({
        organizationId: "11111111-1111-4111-8111-111111111111",
        applicationId: "22222222-2222-4222-8222-222222222222",
      }),
    },
    stages: stageResults,
    api: apiMeasurement,
    process: {
      cpuUserMicroseconds: cpu.user,
      cpuSystemMicroseconds: cpu.system,
      rssBytes: process.memoryUsage().rss,
      heapUsedBytes: process.memoryUsage().heapUsed,
    },
  };

  await writeFile(join(outputDirectory, `${category}.json`), `${JSON.stringify(report, null, 2)}\n`);
  await close(proxy);
  await close(origin);
}

main().catch((error) => {
  console.error(error instanceof Error ? error.stack : String(error));
  process.exitCode = 1;
});
