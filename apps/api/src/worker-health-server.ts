import { createServer, type Server } from "node:http";

export interface WorkerHealthStatus {
  readonly state: "STARTING" | "RUNNING" | "DRAINING" | "FAILED";
  readonly activeJobs: number;
  readonly lastHeartbeatAt: number | null;
}

export function startWorkerHealthServer(options: {
  readonly host: string;
  readonly port: number;
  readonly instanceId: string;
  readonly getStatus: () => WorkerHealthStatus;
  readonly isAttachmentScannerReady: () => Promise<boolean>;
  readonly onReadinessError: (error: unknown) => void;
}): Promise<Server> {
  return new Promise((resolve, reject) => {
    const server = createServer((request, response) => {
      if (request.method !== "GET") {
        response.writeHead(405, { Allow: "GET" }).end();
        return;
      }
      if (request.url === "/health/live") {
        response.writeHead(200, { "Content-Type": "application/json" });
        response.end(JSON.stringify({
          status: "ok",
          instanceId: options.instanceId,
        }));
        return;
      }
      if (request.url === "/health/ready") {
        void (async () => {
          const status = options.getStatus();
          const attachmentScannerReady = await options.isAttachmentScannerReady();
          const ready = status.state === "RUNNING" && attachmentScannerReady;
          response.writeHead(ready ? 200 : 503, {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
          });
          response.end(JSON.stringify({
            status: ready ? "ready" : "not_ready",
            instanceId: options.instanceId,
            workerState: status.state,
            attachmentScanner: attachmentScannerReady ? "ready" : "unavailable",
            activeJobs: status.activeJobs,
            lastHeartbeatAt: status.lastHeartbeatAt,
          }));
        })().catch((error: unknown) => {
          options.onReadinessError(error);
          if (response.headersSent || response.destroyed) return;
          response.writeHead(500, {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
          });
          response.end(JSON.stringify({
            status: "health_check_error",
            instanceId: options.instanceId,
          }));
        });
        return;
      }
      response.writeHead(404).end();
    });
    server.once("error", reject);
    server.listen(options.port, options.host, () => {
      server.off("error", reject);
      resolve(server);
    });
  });
}

export async function closeWorkerHealthServer(server: Server): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
}
