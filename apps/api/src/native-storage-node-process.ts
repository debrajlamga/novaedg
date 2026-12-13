import { startNativeStorageNode } from "./native-storage-node-runtime.js";

const running = await startNativeStorageNode();
const address = running.node.address();
const port = address && typeof address !== "string"
  ? address.port
  : Number(process.env.STORAGE_NODE_PORT);
process.stdout.write(`READY ${running.node.nodeId} ${port}\n`);

let stopping: Promise<void> | undefined;
const stop = (): void => {
  stopping ??= running.close().then(() => {
    process.exitCode = 0;
  });
};
process.once("SIGTERM", stop);
process.once("SIGINT", stop);
