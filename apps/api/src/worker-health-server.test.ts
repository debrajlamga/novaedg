import assert from "node:assert/strict";
import { once } from "node:events";
import { AddressInfo } from "node:net";
import test from "node:test";
import {
  closeWorkerHealthServer,
  startWorkerHealthServer,
  type WorkerHealthStatus,
} from "./worker-health-server.js";

test("worker readiness follows heartbeat state and reports drain", async () => {
  let status: WorkerHealthStatus = {
    state: "STARTING",
    activeJobs: 0,
    lastHeartbeatAt: null,
  };
  let attachmentScannerReady = true;
  let readinessError: unknown;
  const server = await startWorkerHealthServer({
    host: "127.0.0.1",
    port: 0,
    instanceId: "worker-a",
    getStatus: () => status,
    isAttachmentScannerReady: async () => attachmentScannerReady,
    onReadinessError: (error) => { readinessError = error; },
  });
  const address = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${address.port}`;
  try {
    const live = await fetch(`${baseUrl}/health/live`);
    assert.equal(live.status, 200);
    assert.equal((await live.json()).instanceId, "worker-a");
    assert.equal((await fetch(`${baseUrl}/health/ready`)).status, 503);

    status = {
      state: "RUNNING",
      activeJobs: 2,
      lastHeartbeatAt: Date.now(),
    };
    const ready = await fetch(`${baseUrl}/health/ready`);
    assert.equal(ready.status, 200);
    assert.equal((await ready.json()).attachmentScanner, "ready");

    attachmentScannerReady = false;
    const scannerUnavailable = await fetch(`${baseUrl}/health/ready`);
    assert.equal(scannerUnavailable.status, 503);
    assert.equal((await scannerUnavailable.json()).attachmentScanner, "unavailable");
    attachmentScannerReady = true;

    const failure = new Error("readiness probe failed");
    readinessError = undefined;
    status = { ...status, state: "RUNNING" };
    const scannerProbeErrorServer = await startWorkerHealthServer({
      host: "127.0.0.1",
      port: 0,
      instanceId: "worker-error",
      getStatus: () => status,
      isAttachmentScannerReady: async () => { throw failure; },
      onReadinessError: (error) => { readinessError = error; },
    });
    const errorAddress = scannerProbeErrorServer.address() as AddressInfo;
    try {
      const errorResponse = await fetch(`http://127.0.0.1:${errorAddress.port}/health/ready`);
      assert.equal(errorResponse.status, 500);
      assert.equal((await errorResponse.json()).status, "health_check_error");
      assert.equal(readinessError, failure);
    } finally {
      const errorClosed = once(scannerProbeErrorServer, "close");
      await closeWorkerHealthServer(scannerProbeErrorServer);
      await errorClosed;
    }

    status = { ...status, state: "DRAINING" };
    assert.equal((await fetch(`${baseUrl}/health/ready`)).status, 503);
  } finally {
    const closed = once(server, "close");
    await closeWorkerHealthServer(server);
    await closed;
  }
});
