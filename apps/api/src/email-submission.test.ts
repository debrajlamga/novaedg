import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import Fastify from "fastify";
import { readConfig } from "./config.js";
import type { PrismaClient } from "./generated/prisma/client.js";
import { createSmtpSubmissionServer } from "./email-submission.js";

function createSmtpReader(socket: net.Socket) {
  let buffer = "";
  const pending: string[] = [];
  let wake: (() => void) | null = null;
  socket.on("data", (chunk: Buffer) => {
    buffer += chunk.toString("utf8");
    for (;;) {
      const end = buffer.indexOf("\r\n");
      if (end < 0) break;
      pending.push(buffer.slice(0, end));
      buffer = buffer.slice(end + 2);
      wake?.();
      wake = null;
    }
  });
  return {
    async readReply(): Promise<{ readonly code: number; readonly lines: readonly string[] }> {
      const lines: string[] = [];
      for (;;) {
        while (pending.length === 0) {
          await new Promise<void>((resolve) => { wake = resolve; });
        }
        const line = pending.shift()!;
        lines.push(line);
        const match = /^(\d{3})([ -])/.exec(line);
        assert.ok(match, `Expected SMTP response line, received: ${line}`);
        if (match[2] === " ") return { code: Number(match[1]), lines };
      }
    },
  };
}

test("SMTP submission rejects AUTH before STARTTLS and does not permit unauthenticated relay", async () => {
  const config = readConfig({
    DATABASE_URL: "postgresql://test:test@localhost:5432/novaedge_test",
    JWT_SECRET: "test-only-secret-that-is-at-least-32-bytes",
    SMTP_SUBMISSION_ENABLED: "true",
    SMTP_TLS_KEY_PATH: "/tmp/test-smtp-key.pem",
    SMTP_TLS_CERT_PATH: "/tmp/test-smtp-cert.pem",
  });
  const app = Fastify({ logger: false });
  app.decorate("appConfig", config);
  app.decorate("prisma", {} as PrismaClient);
  const certificateDirectory = await mkdtemp(join(tmpdir(), "novaedge-smtp-test-"));
  const keyPath = join(certificateDirectory, "key.pem");
  const certPath = join(certificateDirectory, "cert.pem");
  execFileSync("openssl", [
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-keyout",
    keyPath,
    "-out",
    certPath,
    "-subj",
    "/CN=localhost",
    "-days",
    "1",
  ], { stdio: "ignore" });
  const smtp = await createSmtpSubmissionServer(
    app,
    config,
    { key: await readFile(keyPath), cert: await readFile(certPath) },
  );
  await new Promise<void>((resolve) => smtp.listen(0, "127.0.0.1", resolve));
  const address = smtp.server.address();
  assert.ok(address && typeof address !== "string");
  const socket = net.createConnection(address.port, "127.0.0.1");
  try {
    const reader = createSmtpReader(socket);
    assert.equal((await reader.readReply()).code, 220);
    socket.write("EHLO test.local\r\n");
    assert.equal((await reader.readReply()).code, 250);
    socket.write(`AUTH PLAIN ${Buffer.from("\0user\0password").toString("base64")}\r\n`);
    assert.equal((await reader.readReply()).code, 538);
    socket.write("MAIL FROM:<spoof@example.test>\r\n");
    assert.equal((await reader.readReply()).code, 530);
  } finally {
    socket.destroy();
    await new Promise<void>((resolve, reject) => {
      smtp.close((error?: Error) => error ? reject(error) : resolve());
    });
    await app.close();
    await rm(certificateDirectory, { recursive: true, force: true });
  }
});
