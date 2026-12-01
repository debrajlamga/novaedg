import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { loadProxyConfiguration } from "./proxy-config.js";
import { log } from "./logger.js";
import { startProxyRuntime } from "./proxy-runtime.js";
import { startProxyRuntimeSynchronization } from "./proxy-runtime-sync.js";
import {
  ProxyCacheStorage,
  proxyCacheStorageOptionsFromEnvironment,
} from "./proxy-cache-store.js";

async function runProxyProcess(): Promise<void> {
  let runtime: Awaited<ReturnType<typeof startProxyRuntime>>;
  try {
    const configuration = await loadProxyConfiguration();
    const cacheOptions = proxyCacheStorageOptionsFromEnvironment(process.env);
    const cacheStorage = cacheOptions
      ? new ProxyCacheStorage(cacheOptions)
      : undefined;
    runtime = await startProxyRuntime(configuration, {
      ...(cacheStorage ? { cacheStorage } : {}),
    });
  } catch (error) {
    log("error", "Proxy runtime failed to start", {
      errorType: error instanceof Error ? error.name : "UnknownError",
    });
    process.exitCode = 1;
    return;
  }

  const syncDirectory = process.env.PROXY_SYNC_DIR?.trim();
  const synchronization = syncDirectory
    ? startProxyRuntimeSynchronization(runtime, syncDirectory)
    : null;
  if (!synchronization) {
    log("info", "Proxy runtime synchronization is disabled", {});
  }

  let shuttingDown = false;
  const shutdown = (): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    void Promise.resolve(synchronization?.stop())
      .then(() => runtime.close())
      .then(
      () => log("info", "Proxy runtime stopped", {}),
      (error: unknown) => {
        log("error", "Proxy runtime shutdown failed", {
          errorType: error instanceof Error ? error.name : "UnknownError",
        });
        process.exitCode = 1;
      },
      );
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
}

const entryPath = process.argv[1];
if (
  entryPath &&
  import.meta.url === pathToFileURL(resolve(entryPath)).href
) {
  void runProxyProcess();
}
