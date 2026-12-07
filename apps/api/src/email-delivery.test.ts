import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { performance } from "node:perf_hooks";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { SMTPServer } from "smtp-server";
import { readConfig } from "./config.js";
import { decryptEmailDkimPrivateKey, generateEmailDkimKey } from "./email-dkim.js";
import { sendEmailToMxTarget } from "./email-delivery.js";

test("direct-MX delivery requires trusted STARTTLS and signs mail with DKIM", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "novaedge-mx-test-"));
  const keyPath = join(directory, "key.pem");
  const certPath = join(directory, "cert.pem");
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
    "/CN=mx.example.test",
    "-addext",
    "subjectAltName=DNS:mx.example.test",
    "-days",
    "1",
  ], { stdio: "ignore" });
  const key = await readFile(keyPath);
  const cert = await readFile(certPath);
  const config = readConfig({
    DATABASE_URL: "postgresql://test:test@localhost:5432/novaedge_test",
    JWT_SECRET: "test-only-secret-that-is-at-least-32-bytes",
    EMAIL_ENCRYPTION_KEYRING_JSON: JSON.stringify({ 1: "2f".repeat(32) }),
  });
  const dkimKey = generateEmailDkimKey(config);
  let privateKey = decryptEmailDkimPrivateKey(config, {
    privateKeyCiphertext: Buffer.from(dkimKey.encrypted.privateKeyCiphertext),
    privateKeyIv: Buffer.from(dkimKey.encrypted.privateKeyIv),
    privateKeyTag: Buffer.from(dkimKey.encrypted.privateKeyTag),
    encryptionKeyVersion: dkimKey.encrypted.encryptionKeyVersion,
  });
  let receivedMessage = "";
  let receivedCount = 0;
  const receiver = new SMTPServer({
    key,
    cert,
    secure: false,
    authOptional: true,
    logger: false,
    disabledCommands: ["AUTH"],
    onData(stream, _session, callback) {
      void (async () => {
        const chunks: Buffer[] = [];
        for await (const chunk of stream) {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        }
        receivedMessage = Buffer.concat(chunks).toString("utf8");
        receivedCount += 1;
        callback(null, "Message accepted by controlled MX");
      })().catch((error: unknown) => callback(error as Error));
    },
  });

  try {
    await new Promise<void>((resolve) => receiver.listen(0, "127.0.0.1", resolve));
    const address = receiver.server.address();
    assert.ok(address && typeof address !== "string");
    const target = {
      exchange: "mx.example.test",
      priority: 10,
      address: "127.0.0.1",
      family: 4 as const,
    };
    const payload = {
      from: "sender@example.test",
      recipients: ["recipient@example.net"],
      subject: "M18 controlled delivery",
      text: "No public email was sent.",
      html: null,
      templateId: null,
      templateVersion: null,
    };
    await assert.rejects(
      sendEmailToMxTarget(
        target,
        payload,
        "<m18-controlled@example.test>",
        { domainName: "example.test", keySelector: dkimKey.selector, privateKey },
        { port: address.port },
      ),
    );
    const latenciesMs: number[] = [];
    const firstStartedAt = performance.now();
    const result = await sendEmailToMxTarget(
      target,
      payload,
      "<m18-controlled@example.test>",
      { domainName: "example.test", keySelector: dkimKey.selector, privateKey },
      { port: address.port, ca: cert },
    );
    assert.equal(result.smtpCode, 250);
    latenciesMs.push(performance.now() - firstStartedAt);
    const batchStartedAt = performance.now();
    for (let index = 1; index < 10; index += 1) {
      const messageStartedAt = performance.now();
      const nextResult = await sendEmailToMxTarget(
        target,
        payload,
        `<m18-controlled-${index}@example.test>`,
        { domainName: "example.test", keySelector: dkimKey.selector, privateKey },
        { port: address.port, ca: cert },
      );
      assert.equal(nextResult.smtpCode, 250);
      latenciesMs.push(performance.now() - messageStartedAt);
    }
    const batchElapsedMs = performance.now() - batchStartedAt;
    const sortedLatencies = [...latenciesMs].sort((left, right) => left - right);
    const percentile = (fraction: number) =>
      sortedLatencies[Math.ceil(fraction * sortedLatencies.length) - 1]!;
    t.diagnostic(JSON.stringify({
      measurement: "controlled-local-mx",
      messagesAccepted: receivedCount,
      batchElapsedMs: Number(batchElapsedMs.toFixed(2)),
      throughputMessagesPerSecond: Number((9_000 / batchElapsedMs).toFixed(2)),
      latencyMs: {
        p50: Number(percentile(0.5).toFixed(2)),
        p95: Number(percentile(0.95).toFixed(2)),
        p99: Number(percentile(0.99).toFixed(2)),
      },
      limitations: ["Sequential loopback fixture only; not public delivery or production throughput"],
    }));
    assert.equal(receivedCount, 10);
    assert.match(receivedMessage, /^DKIM-Signature:/im);
    assert.match(receivedMessage, /No public email was sent\./);
  } finally {
    await new Promise<void>((resolve, reject) => {
      receiver.close((error?: Error) => error ? reject(error) : resolve());
    });
    privateKey = "";
    key.fill(0);
    cert.fill(0);
    await rm(directory, { recursive: true, force: true });
  }
});
