import { runSafeMigration } from "./migration-runner.mjs";

const operation = process.argv[2] ?? "deploy";
if (process.argv.length > 3 || !["deploy", "status"].includes(operation)) {
  throw new Error("This wrapper only permits explicitly authorized production deploy or status commands");
}

try {
  await runSafeMigration({ mode: "production", operation });
} catch (error) {
  const message = error instanceof Error ? error.message : "Verified migration failed";
  process.stderr.write(`${message}\n`);
  process.exitCode = 1;
}
