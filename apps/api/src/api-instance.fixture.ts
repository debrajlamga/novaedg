import { readConfig } from "./config.js";
import { markServerDraining } from "./app.js";
import { startServer } from "./server.js";

async function main(): Promise<void> {
  const config = readConfig();
  const server = await startServer(config);
  process.stdout.write(`READY ${config.instanceId}\n`);

  let stopping = false;
  const shutdown = (): void => {
    if (stopping) return;
    stopping = true;
    markServerDraining(server);
    setTimeout(() => {
      void server.close().catch(() => {
        process.exitCode = 1;
      });
    }, config.serverDrainDelayMs);
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
}

main().catch((error: unknown) => {
  process.stderr.write(`fixture startup failed: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
});
