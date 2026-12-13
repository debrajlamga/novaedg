import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { runCacheNodeAgent } from "./cache-node-runtime.js";
import { parseProxyConfiguration } from "./proxy-config.js";
import { ProxyCacheStorage } from "./proxy-cache-store.js";
import { startProxyRuntime } from "./proxy-runtime.js";

async function main(): Promise<void> {
  const apiBaseUrl = process.env.EDGE_CONTROL_PLANE_URL;
  const organizationId = process.env.EDGE_ORGANIZATION_ID;
  const nodeId = process.env.EDGE_NODE_ID;
  const credential = process.env.EDGE_NODE_CREDENTIAL;
  const cacheDirectory = process.env.PROXY_CACHE_DIR;
  const port = Number(process.env.CACHE_NODE_TEST_PORT);
  const pauseAfterClaimMs = Number(process.env.CACHE_NODE_TEST_PAUSE_AFTER_CLAIM_MS ?? "0");
  if (!apiBaseUrl || !organizationId || !nodeId || !credential || !cacheDirectory ||
    !Number.isInteger(port) || port < 1 || port > 65_535 ||
    !Number.isInteger(pauseAfterClaimMs) || pauseAfterClaimMs < 0 || pauseAfterClaimMs > 30_000) {
    throw new Error("Cache-node fixture configuration is incomplete");
  }
  const cacheStorage = new ProxyCacheStorage({ directory: cacheDirectory });
  const configuration = parseProxyConfiguration({
    mode: "local-development",
    listen: { host: "127.0.0.1", port },
    allowedLocalOriginAddresses: ["127.0.0.1"],
    routes: [{
      hostname: "cache-node.invalid",
      originProtocol: "http",
      originHostname: "127.0.0.1",
      originPort: 9,
      enabled: true,
      requestTimeoutMs: 1_000,
    }],
  });
  const runtime = await startProxyRuntime(configuration, {
    cacheStorage,
    logger: { info: () => undefined, error: () => undefined },
  });
  const controller = new AbortController();
  const purgeCache = async (
    requestedOrganizationId: string,
    applicationId: string,
    target: Parameters<typeof runtime.purgeCache>[2],
  ) => {
    if (pauseAfterClaimMs > 0) {
      await new Promise<void>((resolve) => {
        const timer = setTimeout(finish, pauseAfterClaimMs);
        controller.signal.addEventListener("abort", finish, { once: true });
        function finish(): void {
          clearTimeout(timer);
          controller.signal.removeEventListener("abort", finish);
          resolve();
        }
      });
    }
    if (controller.signal.aborted) throw new Error("Cache node stopped before applying the purge");
    return runtime.purgeCache(requestedOrganizationId, applicationId, target);
  };
  const stop = (): void => controller.abort();
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  try {
    await runCacheNodeAgent({
      apiBaseUrl,
      organizationId,
      nodeId,
      credential,
      purgeCache,
      signal: controller.signal,
      pollIntervalMs: 250,
      requestTimeoutMs: 2_000,
      maximumBackoffMs: 2_000,
    });
  } finally {
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
    await runtime.close();
  }
}

const entryPath = process.argv[1];
if (entryPath && import.meta.url === pathToFileURL(resolve(entryPath)).href) {
  void main().catch((error: unknown) => {
    process.stderr.write(
      `${JSON.stringify({
        event: "cache_node_process_stopped",
        errorType: error instanceof Error ? error.name : "UnknownError",
        errorCode: error instanceof Error ? error.message.slice(0, 120) : "unknown_error",
      })}\n`,
    );
    process.exitCode = 1;
  });
}
