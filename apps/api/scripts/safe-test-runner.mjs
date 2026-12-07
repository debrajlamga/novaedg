import { spawn } from "node:child_process";
import { readdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import {
  assertDatabaseIdentity,
  buildTestProcessEnvironment,
  getDisposableDatabaseTarget,
  inspectDatabaseIdentity,
  sanitizePrismaOutput,
} from "./database-safety.mjs";

const apiDirectory = fileURLToPath(new URL("..", import.meta.url));
const outputLimit = 1024 * 1024;
const testsBySelection = {
  bot: [".test-dist/bot-management.integration.test.js"],
  ddos: [".test-dist/ddos-protection.integration.test.js"],
  m21: [".test-dist/metrics.integration.test.js"],
  m18: [".test-dist/email-infrastructure.integration.test.js"],
  m19: [".test-dist/support.integration.test.js"],
  m20: [".test-dist/multi-instance.integration.test.js"],
  m17: [".test-dist/job-queue.integration.test.js"],
  m171: [".test-dist/job-queue.m171.integration.test.js"],
  "m17-performance": [".test-dist/job-queue.performance.integration.test.js"],
  "rate-limit": [".test-dist/rate-limit-storage.integration.test.js"],
};

function capture(stream, chunks) {
  let retainedBytes = 0;
  let truncated = false;
  stream.on("data", (chunk) => {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    const remaining = outputLimit - retainedBytes;
    if (remaining > 0) {
      const retained = buffer.subarray(0, remaining);
      chunks.push(retained);
      retainedBytes += retained.length;
    }
    if (buffer.length > remaining) truncated = true;
  });
  return () => ({ text: Buffer.concat(chunks).toString("utf8"), truncated });
}

async function runTests(selection, environment) {
  const testFiles = selection === "all"
    ? (await readdir(`${apiDirectory}/.test-dist`))
      .filter((name) => name.endsWith(".test.js"))
      .sort()
      .map((name) => `.test-dist/${name}`)
    : testsBySelection[selection];
  if (!testFiles?.length) throw new Error("No database test files are configured for this selection");

  await new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      ["--env-file-if-exists=.env", "--test", "--test-concurrency=1", ...testFiles],
      {
        cwd: apiDirectory,
        env: environment,
        stdio: ["inherit", "pipe", "pipe"],
      },
    );
    const stdoutChunks = [];
    const stderrChunks = [];
    const getStdout = capture(child.stdout, stdoutChunks);
    const getStderr = capture(child.stderr, stderrChunks);
    child.once("error", () => reject(new Error("Unable to start verified API database tests")));
    child.once("close", (code, signal) => {
      for (const [stream, output] of [
        [process.stdout, getStdout()],
        [process.stderr, getStderr()],
      ]) {
        const sanitized = sanitizePrismaOutput(output.text);
        if (sanitized) stream.write(sanitized);
        if (output.truncated) stream.write("\n[API test output truncated after 1 MiB]\n");
      }
      if (code === 0) resolve();
      else {
        reject(new Error(
          signal
            ? `Verified API database tests exited with signal ${signal}`
            : `Verified API database tests exited with code ${String(code)}`,
        ));
      }
    });
  });
}

const selection = process.argv[2] ?? "all";
if (process.argv.length > 3 || (selection !== "all" && !testsBySelection[selection])) {
  throw new Error("Select all, bot, ddos, m17, m171, m17-performance, m18, m19, m20, m21, or rate-limit database tests");
}

try {
  const target = getDisposableDatabaseTarget(process.env);
  const identity = await inspectDatabaseIdentity(target);
  assertDatabaseIdentity(target, identity);
  process.stdout.write(
    `Verified disposable PostgreSQL ${target.host}:${target.port}/${target.databaseName}; system_identifier=${target.systemIdentifier}\n`,
  );
  await runTests(selection, buildTestProcessEnvironment(process.env, target));
} catch (error) {
  const message = error instanceof Error ? error.message : "Verified API database tests failed";
  process.stderr.write(`${message}\n`);
  process.exitCode = 1;
}
