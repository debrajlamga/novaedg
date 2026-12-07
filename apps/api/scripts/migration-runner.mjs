import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  assertDatabaseIdentity,
  buildPrismaChildEnvironment,
  getDatabaseTargetForMode,
  getDisposableShadowDatabaseTarget,
  inspectDatabaseIdentity,
  sanitizePrismaOutput,
} from "./database-safety.mjs";

const outputLimit = 1024 * 1024;
const prismaCli = fileURLToPath(new URL("../../../node_modules/prisma/build/index.js", import.meta.url));
const apiDirectory = fileURLToPath(new URL("..", import.meta.url));

function prismaArguments(operation) {
  if (operation === "deploy" || operation === "status") {
    return ["migrate", operation];
  }
  if (operation === "diff") {
    return [
      "migrate",
      "diff",
      "--from-migrations",
      "prisma/migrations",
      "--to-schema",
      "prisma/schema.prisma",
      "--exit-code",
    ];
  }
  if (operation === "script") {
    return [
      "migrate",
      "diff",
      "--from-migrations",
      "prisma/migrations",
      "--to-schema",
      "prisma/schema.prisma",
      "--script",
    ];
  }
  throw new Error("Unsupported verified Prisma migration operation");
}

function captureOutput(stream, destination) {
  let retainedBytes = 0;
  let truncated = false;
  stream.on("data", (chunk) => {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    const remaining = outputLimit - retainedBytes;
    if (remaining > 0) {
      const retained = buffer.subarray(0, remaining);
      destination.push(retained);
      retainedBytes += retained.length;
    }
    if (buffer.length > remaining) truncated = true;
  });
  return () => ({ text: Buffer.concat(destination).toString("utf8"), truncated });
}

async function executePrisma(operation, environment, spawnProcess, stdout, stderr) {
  const stdoutChunks = [];
  const stderrChunks = [];
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawnProcess(process.execPath, [prismaCli, ...prismaArguments(operation)], {
        cwd: apiDirectory,
        env: environment,
        stdio: ["inherit", "pipe", "pipe"],
      });
    } catch {
      reject(new Error("Unable to start verified Prisma migration"));
      return;
    }
    const getStdout = captureOutput(child.stdout, stdoutChunks);
    const getStderr = captureOutput(child.stderr, stderrChunks);
    child.once("error", () => reject(new Error("Unable to start verified Prisma migration")));
    child.once("close", (code, signal) => {
      for (const [result, output] of [[stdout, getStdout()], [stderr, getStderr()]]) {
        const sanitized = sanitizePrismaOutput(output.text);
        if (sanitized) result.write(sanitized);
        if (output.truncated) result.write("\n[Prisma output truncated after 1 MiB]\n");
      }
      if (code === 0) {
        resolve();
      } else {
        reject(new Error(
          signal
            ? `Verified Prisma migration exited with signal ${signal}`
            : `Verified Prisma migration exited with code ${String(code)}`,
        ));
      }
    });
  });
}

export async function runSafeMigration({
  mode,
  operation,
  environment = process.env,
  inspectIdentity = inspectDatabaseIdentity,
  spawnProcess = spawn,
  log = (message) => process.stdout.write(`${message}\n`),
  stdout = process.stdout,
  stderr = process.stderr,
}) {
  const supportedOperations = mode === "test"
    ? ["deploy", "status", "diff", "script"]
    : ["deploy", "status"];
  if (!supportedOperations.includes(operation)) {
    throw new Error("This wrapper does not permit the requested Prisma migration operation");
  }
  const target = getDatabaseTargetForMode(mode, environment);
  const identity = await inspectIdentity(target);
  assertDatabaseIdentity(target, identity);
  let shadowTarget;
  if (operation === "diff" || operation === "script") {
    shadowTarget = getDisposableShadowDatabaseTarget(environment, target);
    const shadowIdentity = await inspectIdentity(shadowTarget);
    assertDatabaseIdentity(shadowTarget, shadowIdentity);
  }
  log(
    `Verified ${mode} PostgreSQL target ${target.host}:${target.port}/${target.databaseName}; system_identifier=${target.systemIdentifier}`,
  );
  if (shadowTarget) {
    log(
      `Verified disposable shadow target ${shadowTarget.host}:${shadowTarget.port}/${shadowTarget.databaseName}; system_identifier=${shadowTarget.systemIdentifier}`,
    );
  }
  const childEnvironment = buildPrismaChildEnvironment(
    environment,
    target,
    operation === "script" ? "diff" : operation,
    shadowTarget,
  );
  await executePrisma(operation, childEnvironment, spawnProcess, stdout, stderr);
}
