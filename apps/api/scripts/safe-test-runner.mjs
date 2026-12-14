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
  server: [".test-dist/server.test.js"],
  "server-membership": [".test-dist/server.test.js"],
  "account-security": [".test-dist/account-security.integration.test.js"],
  m21: [".test-dist/metrics.integration.test.js"],
  m18: [".test-dist/email-infrastructure.integration.test.js"],
  m19: [".test-dist/support.integration.test.js"],
  m20: [".test-dist/multi-instance.integration.test.js"],
  m26: [".test-dist/edge-network.integration.test.js"],
  m28: [".test-dist/cache-node.integration.test.js"],
  m29: [".test-dist/distributed-proxy-cache.integration.test.js"],
  "m29-native": [".test-dist/native-storage-node.postgres.integration.test.js"],
  "m29-shield-nonce": [".test-dist/shield-nonce.postgres.integration.test.js"],
  m17: [".test-dist/job-queue.integration.test.js"],
  workers: [".test-dist/job-queue-workers.integration.test.js"],
  "m17-performance": [".test-dist/job-queue.performance.integration.test.js"],
  "rate-limit": [".test-dist/rate-limit-storage.integration.test.js"],
  storage: [".test-dist/customer-storage.integration.test.js"],
  analytics: [".test-dist/analytics.integration.test.js"],
  "billing-meters": [".test-dist/billing-meter-sync.integration.test.js"],
  alerting: [".test-dist/alerting.integration.test.js"],
  "host-metrics": [".test-dist/host-metrics.integration.test.js"],
  "storage-health": [".test-dist/storage-health.integration.test.js"],
  replication: [".test-dist/storage-replication.integration.test.js"],
  reliability: [".test-dist/storage-reliability.integration.test.js"],
  "platform-admin": [".test-dist/platform-admin.integration.test.js"],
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

async function truncateAllTables(connectionString) {
  const { Client } = await import("pg");
  const client = new Client({ connectionString, connectionTimeoutMillis: 5000 });
  await client.connect();
  try {
    const result = await client.query(
      "SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename <> '_prisma_migrations'",
    );
    const tables = result.rows.map((row) => `"${row.tablename}"`);
    if (tables.length > 0) {
      await client.query(`TRUNCATE ${tables.join(", ")} RESTART IDENTITY CASCADE`);
    }
    // TRUNCATE also removes migration-seeded rows that tests and queue
    // sweeps depend on; restore them exactly as the migrations seed them:
    // the system organization (M18), billing plans (M24) and managed
    // WAF rules (M10).
    await client.query(`
      INSERT INTO "Organization" ("id", "name", "slug", "createdAt", "updatedAt")
      VALUES (
        '00000000-0000-4000-8000-000000000018',
        'NOVAEDGE System Mail',
        'novaedge-system-mail',
        CURRENT_TIMESTAMP,
        CURRENT_TIMESTAMP
      )
      ON CONFLICT ("id") DO NOTHING
    `);
    await client.query(`
      INSERT INTO "BillingPlan"
        ("id", "code", "name", "description", "active", "currency",
         "monthlyPriceMinor", "yearlyPriceMinor", "trialDays", "gracePeriodDays",
         "entitlements", "limits", "updatedAt")
      VALUES
        ('10000000-0000-4000-8000-000000000001', 'FREE', 'Free',
         'Free plan; prices, limits and entitlements require operator configuration.',
         true, 'INR', 0, 0, 0, 7,
         '{}'::jsonb, '{}'::jsonb, CURRENT_TIMESTAMP),
        ('10000000-0000-4000-8000-000000000002', 'PRO', 'Pro',
         'Pro plan; prices, limits and entitlements require operator configuration.',
         false, 'INR', 0, 0, 0, 7,
         '{}'::jsonb, '{}'::jsonb, CURRENT_TIMESTAMP),
        ('10000000-0000-4000-8000-000000000003', 'BUSINESS', 'Business',
         'Business plan; prices, limits and entitlements require operator configuration.',
         false, 'INR', 0, 0, 0, 7,
         '{}'::jsonb, '{}'::jsonb, CURRENT_TIMESTAMP),
        ('10000000-0000-4000-8000-000000000004', 'ENTERPRISE', 'Enterprise',
         'Enterprise plan; prices, limits and entitlements require operator configuration.',
         false, 'INR', 0, 0, 0, 7,
         '{}'::jsonb, '{}'::jsonb, CURRENT_TIMESTAMP)
      ON CONFLICT ("id") DO NOTHING
    `);
    await client.query(`
      INSERT INTO "WafManagedRule" ("id","category","name","description","enabled","priority","action","sensitivity","version","literals")
      VALUES
       ('managed-sqli-1','SQLI','SQL injection literals','Blocks common SQL injection tokens and tautologies',true,100,'BLOCK','STANDARD',1,ARRAY[' union select ',' or 1=1',''' or ''1''=''1',' information_schema',' sleep(',' benchmark(',' drop table ',' insert into ']),
       ('managed-xss-1','XSS','Cross-site scripting literals','Blocks common script and event-handler payloads',true,110,'BLOCK','STANDARD',1,ARRAY['<script','javascript:','onerror=','onload=','data:text/html','&#x3c;','&#60;']),
       ('managed-traversal-1','PATH_TRAVERSAL','Path traversal literals','Blocks parent-directory traversal encodings',true,120,'BLOCK','STANDARD',1,ARRAY['../','..%2f','..\\\\','%2e%2e']),
       ('managed-lfi-1','LFI','Local file inclusion literals','Blocks common local-file wrapper paths',true,130,'BLOCK','STANDARD',1,ARRAY['/etc/passwd','/proc/self/','php://filter','file://']),
       ('managed-rfi-1','RFI','Remote file inclusion literals','Blocks include parameters with external schemes',true,140,'BLOCK','STANDARD',1,ARRAY['=http://','=https://','include=http','require=http']),
       ('managed-command-1','COMMAND_INJECTION','Command injection literals','Blocks shell metacharacters with executable intent',true,150,'BLOCK','STANDARD',1,ARRAY[';cat ','|cat ','&&cat ',';wget ','|wget ','\`wget ','$(','&&whoami',';whoami'])
      ON CONFLICT ("id") DO NOTHING
    `);
  } finally {
    await client.end();
  }
}

async function runTests(selection, environment) {
  const testFiles = selection === "all"
    ? (await readdir(`${apiDirectory}/.test-dist`))
      .filter((name) => name.endsWith(".test.js"))
      .sort()
      .map((name) => `.test-dist/${name}`)
    : testsBySelection[selection];
  if (!testFiles?.length) throw new Error("No database test files are configured for this selection");

  // Each test file runs in its own process against a freshly truncated
  // database so files cannot leak state (rate-limit buckets, queue jobs,
  // storage rows) into one another.
  for (const testFile of testFiles) {
    await truncateAllTables(environment.DATABASE_URL);
    await runTestFile(selection, testFile, environment);
  }
}

async function runTestFile(selection, testFile, environment) {
  await new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      [
        "--test",
        "--test-concurrency=1",
        ...(selection === "server-membership"
          ? ["--test-name-pattern=M2 API authentication, tenant authorization and API-key integration|organization role checks, project isolation and API-key lifecycle|organization invitations, membership permissions and ownership transfer"]
          : []),
        testFile,
      ],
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
  throw new Error("Select all, bot, ddos, server, server-membership, account-security, m17, workers, m17-performance, m18, m19, m20, m21, m26, m28, m29, m29-native, rate-limit, storage, analytics, billing-meters, alerting, host-metrics, storage-health, replication, reliability, or platform-admin database tests");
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
