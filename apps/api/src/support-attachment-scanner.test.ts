import assert from "node:assert/strict";
import { createServer, type Socket } from "node:net";
import test from "node:test";
import { ClamAvError, pingClamAv, scanWithClamAv } from "./support-attachment-scanner.js";

test("scanner client rejects invalid file sizes and scanner settings", async () => {
  await assert.rejects(
    scanWithClamAv(Buffer.alloc(0), { host: "127.0.0.1", port: 3310, timeoutMs: 1_000 }),
    (error: unknown) => error instanceof ClamAvError && error.code === "clamav_input_size_invalid",
  );
  await assert.rejects(
    scanWithClamAv(Buffer.from("fixture"), { host: "127.0.0.1", port: 0, timeoutMs: 1_000 }),
    (error: unknown) =>
      error instanceof ClamAvError &&
      error.code === "clamav_configuration_invalid" &&
      !error.retryable,
  );
});

test("scanner connection failures remain explicit and fail closed", async () => {
  await assert.rejects(
    scanWithClamAv(Buffer.from("fixture"), { host: "127.0.0.1", port: 1, timeoutMs: 1_000 }),
    (error: unknown) =>
      error instanceof ClamAvError &&
      error.code === "clamav_unavailable" &&
      error.retryable,
  );
});

test("scanner timeouts remain explicit and fail closed", async () => {
  const sockets: Socket[] = [];
  const server = createServer((socket) => sockets.push(socket));
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  try {
    await assert.rejects(
      scanWithClamAv(Buffer.from("fixture"), {
        host: "127.0.0.1",
        port: address.port,
        timeoutMs: 100,
      }),
      (error: unknown) =>
        error instanceof ClamAvError &&
        error.code === "clamav_timeout" &&
        error.retryable,
    );
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise<void>((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
  }
});

test("scanner readiness requires the ClamAV PING protocol response", async () => {
  const server = createServer((socket) => {
    socket.once("data", (request) => {
      assert.equal(request.toString("ascii"), "zPING\0");
      socket.end("PONG\0");
    });
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  try {
    await pingClamAv({ host: "127.0.0.1", port: address.port, timeoutMs: 1_000 });
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
  }
});

test("scanner connection interruption remains retryable and never returns clean", async () => {
  const server = createServer((socket) => {
    socket.once("data", () => socket.end("stream: "));
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  try {
    await assert.rejects(
      scanWithClamAv(Buffer.from("fixture"), {
        host: "127.0.0.1",
        port: address.port,
        timeoutMs: 1_000,
      }),
      (error: unknown) =>
        error instanceof ClamAvError &&
        error.code === "clamav_connection_interrupted" &&
        error.retryable,
    );
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
  }
});

test("scanner protocol errors remain inaccessible and are not retried as connections", async () => {
  const server = createServer((socket) => {
    socket.once("data", () => socket.end("OK\0"));
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  try {
    await assert.rejects(
      scanWithClamAv(Buffer.from("fixture"), {
        host: "127.0.0.1",
        port: address.port,
        timeoutMs: 1_000,
      }),
      (error: unknown) =>
        error instanceof ClamAvError &&
        error.code === "clamav_scan_failed" &&
        !error.retryable,
    );
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve());
    });
  }
});
