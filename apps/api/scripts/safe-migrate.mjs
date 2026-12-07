import { runSafeMigration } from "./migration-runner.mjs";

const operation = process.argv[2] ?? "deploy";
if (process.argv.length > 3 || !["deploy", "status", "diff", "script"].includes(operation)) {
  throw new Error("This wrapper only permits verified test migrate deploy, status, diff, or SQL generation commands");
}

try {
  await runSafeMigration({ mode: "test", operation });
} catch (error) {
  const message = error instanceof Error ? error.message : "Verified migration failed";
  process.stderr.write(`${message}\n`);
  process.exitCode = 1;
}
