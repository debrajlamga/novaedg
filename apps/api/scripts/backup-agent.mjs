import { createHash } from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import {
  chmod,
  copyFile,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rename,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { once } from "node:events";
import { pipeline } from "node:stream/promises";
import {
  GetBucketVersioningCommand,
  DeleteObjectCommand,
  GetObjectCommand,
  ListObjectsV2Command,
  S3Client,
} from "@aws-sdk/client-s3";
import { Upload } from "@aws-sdk/lib-storage";

process.umask(0o077);

const manifestSuffix = ".manifest.json";
const backupPrefix = "base/";
const walPrefix = "wal/";
const safeKeyPattern = /^(?:base|wal)\/[A-Za-z0-9._-]+$/;
const walSegmentPattern = /^(?:[A-Fa-f0-9]{24}|[A-Fa-f0-9]{8}\.history|[A-Fa-f0-9]{24}\.[A-Fa-f0-9]{8}\.backup)$/;
const walArchivePattern = /^(?:[A-Fa-f0-9]{24}|[A-Fa-f0-9]{8}\.history|[A-Fa-f0-9]{24}\.[A-Fa-f0-9]{8}\.backup)\.age$/;
const metricsContentType = "text/plain; version=0.0.4; charset=utf-8";
const state = {
  enabled: false,
  storageAvailable: false,
  lastSuccess: 0,
  lastDuration: 0,
  lastBytes: 0,
  backupFailures: 0,
  walFailures: 0,
  walBacklog: 0,
  lastRetention: 0,
  restoreTest: -1,
  restoreTestTimestamp: 0,
  pitrTest: -1,
  pitrTestTimestamp: 0,
};

function required(environment, key) {
  const value = environment[key]?.trim();
  if (!value) throw new Error(`Missing backup setting: ${key}`);
  return value;
}

function positiveInteger(value, name, maximum = Number.MAX_SAFE_INTEGER) {
  const number = Number(value);
  if (!Number.isSafeInteger(number) || number < 1 || number > maximum) {
    throw new Error(`${name} must be a positive integer no greater than ${maximum}`);
  }
  return number;
}

function resolveDataDirectory(value, name) {
  const directory = path.resolve(value);
  if (directory === path.parse(directory).root) {
    throw new Error(`${name} must not resolve to a filesystem root`);
  }
  return directory;
}

function validateKey(key) {
  if (!safeKeyPattern.test(key) || key.includes("..")) {
    throw new Error("Backup object key is invalid");
  }
  return key;
}

function createS3Client(environment) {
  const endpoint = environment.BACKUP_S3_ENDPOINT?.trim();
  return new S3Client({
    region: required(environment, "BACKUP_S3_REGION"),
    ...(endpoint ? { endpoint, forcePathStyle: true } : {}),
    maxAttempts: 4,
  });
}

async function hashFile(filePath) {
  const hash = createHash("sha256");
  let bytes = 0;
  for await (const chunk of createReadStream(filePath)) {
    hash.update(chunk);
    bytes += chunk.length;
  }
  return { sha256: hash.digest("hex"), bytes };
}

async function hashStream(stream) {
  const hash = createHash("sha256");
  let bytes = 0;
  for await (const chunk of stream) {
    hash.update(chunk);
    bytes += chunk.length;
  }
  return { sha256: hash.digest("hex"), bytes };
}

function runCommand(command, args, environment = process.env) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      env: environment,
      stdio: ["ignore", "ignore", "ignore"],
    });
    child.once("error", () => reject(new Error(`${command} could not be started`)));
    child.once("close", (code) => {
      if (code === 0) resolve();
      else reject(new Error(`${command} failed with exit code ${String(code)}`));
    });
  });
}

function readPostgresSystemIdentifier(dataDirectory) {
  return new Promise((resolve, reject) => {
    const child = spawn("pg_controldata", [dataDirectory], {
      stdio: ["ignore", "pipe", "ignore"],
    });
    let output = "";
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      output += chunk;
      if (output.length > 16_384) {
        child.kill();
        reject(new Error("PostgreSQL control metadata exceeded its expected size"));
      }
    });
    child.once("error", () => reject(new Error("pg_controldata could not be started")));
    child.once("close", (code) => {
      if (code !== 0) {
        reject(new Error(`pg_controldata failed with exit code ${String(code)}`));
        return;
      }
      const match = /^Database system identifier:\s*(\d+)$/m.exec(output);
      if (!match) {
        reject(new Error("PostgreSQL system identifier was not found in control metadata"));
        return;
      }
      resolve(match[1]);
    });
  });
}

async function writeAtomic(filePath, data, mode = 0o600) {
  const temporary = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  await writeFile(temporary, data, { mode, flag: "wx" });
  await rename(temporary, filePath);
}

async function createStorage(environment, stateDirectory) {
  const provider = environment.BACKUP_STORAGE_PROVIDER ?? "local";
  if (provider === "local") {
    const directory = resolveDataDirectory(
      required(environment, "BACKUP_LOCAL_DIRECTORY"),
      "BACKUP_LOCAL_DIRECTORY",
    );
    const readOnly = environment.BACKUP_STORAGE_READ_ONLY === "true";
    if (readOnly) {
      if (!(await stat(directory)).isDirectory()) {
        throw new Error("Configured local backup storage path is not a directory");
      }
      await readdir(directory);
    } else {
      await mkdir(directory, { recursive: true, mode: 0o700 });
      await chmod(directory, 0o700);
    }
    const resolveObjectPath = (key) => {
      validateKey(key);
      const objectPath = path.resolve(directory, key);
      if (!objectPath.startsWith(`${directory}${path.sep}`)) {
        throw new Error("Backup object path escapes the configured storage directory");
      }
      return objectPath;
    };
    return {
      provider,
      async put(key, filePath) {
        if (readOnly) throw new Error("Backup storage is configured read-only");
        const destination = resolveObjectPath(key);
        await mkdir(path.dirname(destination), { recursive: true, mode: 0o700 });
        const temporary = `${destination}.${process.pid}.partial`;
        try {
          const expected = await hashFile(filePath);
          await copyFile(filePath, temporary);
          await chmod(temporary, 0o600);
          const actual = await hashFile(temporary);
          if (actual.sha256 !== expected.sha256 || actual.bytes !== expected.bytes) {
            throw new Error("Local backup object failed copy verification");
          }
          await rename(temporary, destination);
        } catch (error) {
          await rm(temporary, { force: true });
          throw error;
        }
      },
      async get(key, destination) {
        await copyFile(resolveObjectPath(key), destination);
      },
      async list(prefix) {
        const root = path.resolve(directory, prefix);
        const entries = [];
        async function walk(current) {
          let children;
          try {
            children = await readdir(current, { withFileTypes: true });
          } catch (error) {
            if (error?.code === "ENOENT") return;
            throw error;
          }
          for (const child of children) {
            const fullPath = path.join(current, child.name);
            if (child.isSymbolicLink()) continue;
            if (child.isDirectory()) await walk(fullPath);
            else if (child.isFile()) {
              const info = await stat(fullPath);
              entries.push({
                key: path.relative(directory, fullPath).split(path.sep).join("/"),
                lastModified: info.mtime,
              });
            }
          }
        }
        await walk(root);
        return entries;
      },
      async delete(key) {
        if (readOnly) throw new Error("Backup storage is configured read-only");
        await rm(resolveObjectPath(key), { force: true });
      },
      async available() {
        if (readOnly) {
          if (!(await stat(directory)).isDirectory()) {
            throw new Error("Configured local backup storage path is not a directory");
          }
          await readdir(directory);
        } else {
          await mkdir(directory, { recursive: true, mode: 0o700 });
        }
        return true;
      },
    };
  }

  if (provider !== "s3") throw new Error("BACKUP_STORAGE_PROVIDER must be local or s3");
  const client = createS3Client(environment);
  const bucket = required(environment, "BACKUP_S3_BUCKET");
  const readOnly = environment.BACKUP_STORAGE_READ_ONLY === "true";
  const prefix = (environment.BACKUP_S3_PREFIX ?? "novaedge").replace(/^\/+|\/+$/g, "");
  const prefixParts = prefix.split("/");
  if (
    !prefix
    || !/^[A-Za-z0-9._/-]+$/.test(prefix)
    || prefixParts.some((part) => !part || part === "." || part === "..")
  ) {
    throw new Error("BACKUP_S3_PREFIX is invalid");
  }
  const remoteKey = (key) => `${prefix}/${validateKey(key)}`;
  const assertVersioning = async () => {
    const versioning = await client.send(new GetBucketVersioningCommand({ Bucket: bucket }));
    if (versioning.Status !== "Enabled") {
      throw new Error("The configured S3 bucket must have versioning enabled");
    }
  };
  return {
    provider,
    client,
    bucket,
    async put(key, filePath) {
      if (readOnly) throw new Error("Backup storage is configured read-only");
      await assertVersioning();
      const objectKey = remoteKey(key);
      const objectHash = await hashFile(filePath);
      await new Upload({
        client,
        params: {
          Bucket: bucket,
          Key: objectKey,
          Body: createReadStream(filePath),
          ContentType: "application/octet-stream",
          Metadata: { sha256: objectHash.sha256 },
        },
        queueSize: 2,
        partSize: 8 * 1024 * 1024,
        leavePartsOnError: false,
      }).done();
      const response = await client.send(new GetObjectCommand({
        Bucket: bucket,
        Key: objectKey,
      }));
      if (!response.Body) throw new Error("Uploaded backup object could not be read back");
      const remoteHash = await hashStream(response.Body);
      if (
        remoteHash.sha256 !== objectHash.sha256
        || remoteHash.bytes !== objectHash.bytes
      ) {
        throw new Error("Uploaded backup object failed read-back verification");
      }
    },
    async get(key, destination) {
      const response = await client.send(new GetObjectCommand({
        Bucket: bucket,
        Key: remoteKey(key),
      }));
      if (!response.Body) throw new Error("Backup object download returned no body");
      await pipeline(response.Body, createWriteStream(destination, { mode: 0o600, flags: "wx" }));
    },
    async list(objectPrefix) {
      const entries = [];
      let continuationToken;
      do {
        const page = await client.send(new ListObjectsV2Command({
          Bucket: bucket,
          Prefix: remoteKey(objectPrefix),
          ContinuationToken: continuationToken,
        }));
        for (const item of page.Contents ?? []) {
          if (item.Key && item.LastModified) {
            entries.push({
              key: item.Key.slice(prefix.length + 1),
              lastModified: item.LastModified,
            });
          }
        }
        continuationToken = page.IsTruncated ? page.NextContinuationToken : undefined;
      } while (continuationToken);
      return entries;
    },
    async delete(key) {
      if (readOnly) throw new Error("Backup storage is configured read-only");
      await client.send(new DeleteObjectCommand({
        Bucket: bucket,
        Key: remoteKey(key),
      }));
    },
    async available() {
      const result = await client.send(new GetBucketVersioningCommand({ Bucket: bucket }));
      return result.Status === "Enabled";
    },
  };
}

async function audit(stateDirectory, operation, result, details = {}) {
  const record = JSON.stringify({
    timestamp: new Date().toISOString(),
    operation,
    result,
    ...details,
  });
  const filePath = path.join(stateDirectory, "audit.jsonl");
  await mkdir(stateDirectory, { recursive: true, mode: 0o700 });
  await writeFile(filePath, `${record}\n`, { mode: 0o600, flag: "a" });
}

async function loadStatus(stateDirectory) {
  try {
    const saved = JSON.parse(await readFile(path.join(stateDirectory, "status.json"), "utf8"));
    if (!saved || typeof saved !== "object" || Array.isArray(saved)) {
      throw new Error("Backup status file must contain an object");
    }
    const values = {};
    for (const key of Object.keys(state)) {
      if (!Object.hasOwn(saved, key)) continue;
      const expectedType = typeof state[key];
      if (typeof saved[key] !== expectedType) {
        throw new Error("Backup status file contains an invalid value");
      }
      if (expectedType === "number") {
        const validRestoreStatus = ["restoreTest", "pitrTest"].includes(key)
          && [-1, 0, 1].includes(saved[key]);
        if (
          !Number.isFinite(saved[key])
          || (saved[key] < 0 && !validRestoreStatus)
        ) {
          throw new Error("Backup status file contains an invalid metric value");
        }
      }
      values[key] = saved[key];
    }
    return values;
  } catch (error) {
    if (error?.code !== "ENOENT") throw error;
    return {};
  }
}

async function saveStatus(stateDirectory, patch = {}) {
  const next = { ...await loadStatus(stateDirectory), ...patch };
  Object.assign(state, next);
  await writeAtomic(
    path.join(stateDirectory, "status.json"),
    `${JSON.stringify(state)}\n`,
  );
}

async function readStatus(stateDirectory) {
  Object.assign(state, await loadStatus(stateDirectory));
}

async function getPgPassFile(environment, workingDirectory) {
  const secretPath = required(environment, "BACKUP_DATABASE_PASSWORD_FILE");
  const secret = await readFile(secretPath, "utf8");
  const password = secret.replace(/\r?\n$/, "");
  if (!password || /[\r\n]/.test(password)) {
    throw new Error("Backup database password secret is empty or invalid");
  }
  const escapeField = (value) => value.replaceAll("\\", "\\\\").replaceAll(":", "\\:");
  const credentials = [...new Set([environment.PGDATABASE ?? "*", "replication"])]
    .map((database) => [
      environment.PGHOST ?? "postgres",
      environment.PGPORT ?? "5432",
      database,
      required(environment, "PGUSER"),
      password,
    ].map(escapeField).join(":"))
    .join("\n");
  const pgPassFile = path.join(workingDirectory, ".pgpass");
  await writeFile(pgPassFile, `${credentials}\n`, { mode: 0o600, flag: "wx" });
  await chmod(pgPassFile, 0o600);
  return { pgPassFile, password };
}

async function buildPostgresEnvironment(environment, workingDirectory) {
  const { pgPassFile, password } = await getPgPassFile(environment, workingDirectory);
  const childEnvironment = { ...environment, PGPASSFILE: pgPassFile };
  delete childEnvironment.PGPASSWORD;
  return { childEnvironment, password };
}

async function encryptFile(source, destination, recipientFile) {
  await runCommand("age", ["-R", recipientFile, "-o", destination, source]);
  await chmod(destination, 0o600);
}

async function readManifest(storage, key, workDirectory) {
  const localPath = path.join(workDirectory, "manifest.json");
  await storage.get(key, localPath);
  return JSON.parse(await readFile(localPath, "utf8"));
}

async function createFullBackup({ storage, environment, stateDirectory }) {
  const started = Date.now();
  const workDirectory = await mkdtemp(path.join(
    path.resolve(environment.BACKUP_WORK_DIRECTORY ?? tmpdir()),
    "novaedge-backup-",
  ));
  await chmod(workDirectory, 0o700);
  const databaseDirectory = path.join(workDirectory, "database");
  const rawArchive = path.join(workDirectory, "base.tar");
  const encryptedArchive = path.join(workDirectory, "base.tar.age");
  const recipientFile = required(environment, "BACKUP_AGE_RECIPIENT_FILE");
  const id = `${new Date().toISOString().replaceAll(/[^0-9TZ]/g, "-")}-${process.pid}`;
  const backupKey = `${backupPrefix}${id}.tar.age`;
  const manifestKey = `${backupPrefix}${id}${manifestSuffix}`;
  const { childEnvironment, password } = await buildPostgresEnvironment(environment, workDirectory);
  let backupPutAttempted = false;
  let manifestPutAttempted = false;
  try {
    const { default: pg } = await import("pg");
    const client = new pg.Client({
      host: childEnvironment.PGHOST,
      port: Number(childEnvironment.PGPORT ?? 5432),
      database: childEnvironment.PGDATABASE ?? "postgres",
      user: childEnvironment.PGUSER,
      password,
      connectionTimeoutMillis: 5_000,
      statement_timeout: 5_000,
    });
    await client.connect();
    const identity = await client.query(`
      SELECT current_database() AS database_name,
        (SELECT system_identifier::text FROM pg_control_system()) AS system_identifier,
        current_setting('server_version_num') AS server_version_num,
        clock_timestamp() AS earliest_wal_required
    `);
    await client.end();
    if (!identity.rows[0]?.system_identifier || !identity.rows[0]?.earliest_wal_required) {
      throw new Error("PostgreSQL backup identity query returned incomplete metadata");
    }
    const startedAt = new Date(identity.rows[0].earliest_wal_required).toISOString();
    await mkdir(databaseDirectory, { mode: 0o700 });
    await runCommand("pg_basebackup", [
      "--no-password",
      "--host", childEnvironment.PGHOST ?? "postgres",
      "--port", childEnvironment.PGPORT ?? "5432",
      "--username", childEnvironment.PGUSER,
      "--pgdata", databaseDirectory,
      "--format", "plain",
      "--wal-method", "stream",
      "--progress",
      "--manifest-checksums=SHA256",
    ], childEnvironment);
    await runCommand("pg_verifybackup", ["--exit-on-error", databaseDirectory], childEnvironment);
    await runCommand("tar", ["-C", databaseDirectory, "-cf", rawArchive, "."]);
    await encryptFile(rawArchive, encryptedArchive, recipientFile);
    const content = await hashFile(encryptedArchive);
    const manifest = {
      version: 1,
      id,
      type: "postgresql_physical_full",
      createdAt: new Date().toISOString(),
      earliestWalRequired: startedAt,
      databaseName: identity.rows[0].database_name,
      systemIdentifier: identity.rows[0].system_identifier,
      postgresVersionNum: identity.rows[0].server_version_num,
      encrypted: true,
      encryption: "age",
      archiveFormat: "pg_basebackup-directory-tar",
      sha256: content.sha256,
      sizeBytes: content.bytes,
      durationMilliseconds: Date.now() - started,
    };
    const manifestPath = path.join(workDirectory, "manifest.json");
    await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, {
      mode: 0o600,
      flag: "wx",
    });
    backupPutAttempted = true;
    await storage.put(backupKey, encryptedArchive);
    manifestPutAttempted = true;
    await storage.put(manifestKey, manifestPath);
    await audit(stateDirectory, "full_backup", "success", {
      backupId: id,
      bytes: content.bytes,
      provider: storage.provider,
    });
    await saveStatus(stateDirectory, {
      lastSuccess: Math.floor(Date.now() / 1000),
      lastDuration: manifest.durationMilliseconds / 1000,
      lastBytes: content.bytes,
      storageAvailable: true,
    });
    return { backupKey, manifestKey, manifest };
  } catch (error) {
    let cleanupFailed = false;
    for (const objectKey of [
      ...(manifestPutAttempted ? [manifestKey] : []),
      ...(backupPutAttempted ? [backupKey] : []),
    ]) {
      try {
        await storage.delete(objectKey);
      } catch {
        cleanupFailed = true;
      }
    }
    if (backupPutAttempted) {
      await audit(stateDirectory, "backup_object_cleanup", cleanupFailed ? "failure" : "success", {
        backupId: id,
        ...(cleanupFailed ? { failureType: "StorageCleanupError" } : { provider: storage.provider }),
      });
      if (cleanupFailed) {
        process.stderr.write("NOVAEDGE could not clean an incomplete backup object; inspect sanitized storage status.\n");
      }
    }
    await audit(stateDirectory, "full_backup", "failure", {
      failureType: error instanceof Error ? error.name : "UnknownError",
    });
    await saveStatus(stateDirectory, {
      storageAvailable: false,
      backupFailures: state.backupFailures + 1,
    });
    throw error;
  } finally {
    await rm(workDirectory, { recursive: true, force: true });
  }
}

async function syncWalArchive({ storage, environment, stateDirectory }) {
  const walDirectory = path.resolve(required(environment, "BACKUP_WAL_DIRECTORY"));
  await mkdir(walDirectory, { recursive: true, mode: 0o700 });
  const entries = await readdir(walDirectory, { withFileTypes: true });
  const files = entries
    .filter((entry) => entry.isFile() && walArchivePattern.test(entry.name))
    .sort((left, right) => left.name.localeCompare(right.name));
  await saveStatus(stateDirectory, { walBacklog: files.length });
  let failures = 0;
  for (const entry of files) {
    const key = `${walPrefix}${entry.name}`;
    const filePath = path.join(walDirectory, entry.name);
    try {
      const hash = await hashFile(filePath);
      const archivedAt = (await stat(filePath)).mtime.toISOString();
      await storage.put(key, filePath);
      const metadataPath = `${key}.json`;
      const workDirectory = await mkdtemp(path.join(tmpdir(), "novaedge-wal-meta-"));
      try {
        const manifestPath = path.join(workDirectory, "wal.json");
        await writeFile(manifestPath, `${JSON.stringify({
          version: 1,
          segment: entry.name.slice(0, -4),
          archivedAt,
          uploadedAt: new Date().toISOString(),
          sha256: hash.sha256,
          sizeBytes: hash.bytes,
          encrypted: true,
          encryption: "age",
        })}\n`, { mode: 0o600 });
        await storage.put(metadataPath, manifestPath);
      } finally {
        await rm(workDirectory, { recursive: true, force: true });
      }
      await rm(filePath);
      await audit(stateDirectory, "wal_archive", "success", {
        segment: entry.name.slice(0, -4),
        bytes: hash.bytes,
        provider: storage.provider,
      });
    } catch (error) {
      failures += 1;
      await audit(stateDirectory, "wal_archive", "failure", {
        segment: entry.name.slice(0, -4),
        failureType: error instanceof Error ? error.name : "UnknownError",
      });
    }
  }
  const refreshed = await readdir(walDirectory, { withFileTypes: true });
  const backlog = refreshed.filter((entry) => entry.isFile() && walArchivePattern.test(entry.name)).length;
  await saveStatus(stateDirectory, {
    walBacklog: backlog,
    walFailures: state.walFailures + failures,
    ...(failures ? { storageAvailable: false } : files.length ? { storageAvailable: true } : {}),
  });
  if (failures) throw new Error(`${failures} WAL archive object(s) could not be verified`);
}

async function pruneRetention({ storage, environment, stateDirectory }) {
  const retentionDays = positiveInteger(
    environment.BACKUP_RETENTION_DAYS ?? "30",
    "BACKUP_RETENTION_DAYS",
    3650,
  );
  const cutoff = Date.now() - retentionDays * 86_400_000;
  const manifests = (await storage.list(backupPrefix))
    .filter(({ key }) => key.endsWith(manifestSuffix));
  const candidates = [];
  const retainedBackups = [];
  for (const item of manifests) {
    const workDirectory = await mkdtemp(path.join(tmpdir(), "novaedge-retention-"));
    try {
      const manifest = await readManifest(storage, item.key, workDirectory);
      const createdAt = Date.parse(manifest.createdAt);
      const earliestWalRequired = Date.parse(manifest.earliestWalRequired);
      if (!Number.isFinite(createdAt) || !Number.isFinite(earliestWalRequired)) {
        throw new Error("Backup manifest has invalid retention timestamps; refusing cleanup");
      }
      if (createdAt < cutoff) candidates.push({ item, manifest });
      else retainedBackups.push(manifest);
    } finally {
      await rm(workDirectory, { recursive: true, force: true });
    }
  }
  const earliestKeptStart = retainedBackups.length
    ? Math.min(...retainedBackups.map(({ earliestWalRequired }) => Date.parse(earliestWalRequired)))
    : null;
  for (const { item, manifest } of candidates) {
    const backupKey = item.key.slice(0, -manifestSuffix.length) + ".tar.age";
    await storage.delete(backupKey);
    await storage.delete(item.key);
    await audit(stateDirectory, "retention_delete", "success", {
      backupId: manifest.id,
      provider: storage.provider,
    });
  }
  const walManifests = (await storage.list(walPrefix))
    .filter(({ key }) => key.endsWith(".json"));
  for (const item of walManifests) {
    const workDirectory = await mkdtemp(path.join(tmpdir(), "novaedge-wal-retention-"));
    let archivedAt;
    try {
      const manifest = await readManifest(storage, item.key, workDirectory);
      archivedAt = Date.parse(manifest.archivedAt);
      if (
        !Number.isFinite(archivedAt)
        || !walSegmentPattern.test(manifest.segment)
        || item.key !== `${walPrefix}${manifest.segment}.age.json`
      ) {
        throw new Error("WAL manifest is invalid; refusing retention cleanup");
      }
    } finally {
      await rm(workDirectory, { recursive: true, force: true });
    }
    if (earliestKeptStart !== null && archivedAt >= earliestKeptStart) continue;
    await storage.delete(`${walPrefix}${item.key.split("/").at(-1).slice(0, -5)}`);
    await storage.delete(item.key);
    await audit(stateDirectory, "wal_retention_delete", "success", {
      provider: storage.provider,
    });
  }
  await saveStatus(stateDirectory, { lastRetention: Math.floor(Date.now() / 1000) });
}

async function createMetricsServer(environment) {
  const { createServer: createHttpServer } = await import("node:http");
  const expected = `Bearer ${(await readFile(required(environment, "METRICS_TOKEN_FILE"), "utf8")).trim()}`;
  if (!/^Bearer [A-Za-z0-9_-]{32,256}$/.test(expected)) {
    throw new Error("Backup metrics token file is invalid");
  }
  const server = createHttpServer((request, response) => {
    if (request.method !== "GET" || request.url !== "/metrics") {
      response.writeHead(404).end();
      return;
    }
    if (request.headers.authorization !== expected) {
      response.writeHead(401).end();
      return;
    }
    const values = [
      ["novaedge_backup_enabled", state.enabled ? 1 : 0],
      ["novaedge_backup_storage_available", state.storageAvailable ? 1 : 0],
      ["novaedge_backup_last_success_timestamp_seconds", state.lastSuccess],
      ["novaedge_backup_last_duration_seconds", state.lastDuration],
      ["novaedge_backup_last_size_bytes", state.lastBytes],
      ["novaedge_backup_failures_total", state.backupFailures],
      ["novaedge_wal_archive_failures_total", state.walFailures],
      ["novaedge_wal_archive_backlog_files", state.walBacklog],
      ["novaedge_backup_last_retention_timestamp_seconds", state.lastRetention],
      ["novaedge_backup_restore_test_success", state.restoreTest],
      ["novaedge_backup_last_restore_test_timestamp_seconds", state.restoreTestTimestamp],
      ["novaedge_backup_pitr_test_success", state.pitrTest],
      ["novaedge_backup_last_pitr_test_timestamp_seconds", state.pitrTestTimestamp],
    ];
    response.writeHead(200, {
      "Content-Type": metricsContentType,
      "Cache-Control": "no-store",
    });
    response.end(values.map(([name, value]) => `${name} ${value}`).join("\n") + "\n");
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(
      positiveInteger(environment.BACKUP_METRICS_PORT ?? "9200", "BACKUP_METRICS_PORT", 65535),
      environment.BACKUP_METRICS_HOST ?? "0.0.0.0",
      resolve,
    );
  });
  return server;
}

async function restoreTest({ storage, key, environment, stateDirectory }) {
  const started = Date.now();
  const workDirectory = await mkdtemp(path.join(tmpdir(), "novaedge-restore-test-"));
  await chmod(workDirectory, 0o700);
  let serverStarted = false;
  const databaseDirectory = path.join(workDirectory, "database");
  const encryptedArchive = path.join(workDirectory, "base.tar.age");
  const rawArchive = path.join(workDirectory, "base.tar");
  const manifestKey = key.slice(0, -".tar.age".length) + manifestSuffix;
  try {
    const manifest = await readManifest(storage, manifestKey, workDirectory);
    await storage.get(key, encryptedArchive);
    const encryptedHash = await hashFile(encryptedArchive);
    if (
      encryptedHash.sha256 !== manifest.sha256
      || encryptedHash.bytes !== manifest.sizeBytes
    ) {
      throw new Error("Encrypted backup checksum does not match its manifest");
    }
    await runCommand("age", [
      "-d",
      "-i",
      required(environment, "BACKUP_AGE_IDENTITY_FILE"),
      "-o",
      rawArchive,
      encryptedArchive,
    ]);
    await mkdir(databaseDirectory, { mode: 0o700 });
    await runCommand("tar", ["-C", databaseDirectory, "-xf", rawArchive]);
    await runCommand("pg_verifybackup", ["--exit-on-error", databaseDirectory]);
    if (await readPostgresSystemIdentifier(databaseDirectory) !== manifest.systemIdentifier) {
      throw new Error("Restored PostgreSQL system identifier differs from the verified backup manifest");
    }

    const portServer = createServer();
    await new Promise((resolve, reject) => {
      portServer.once("error", reject);
      portServer.listen(0, "127.0.0.1", resolve);
    });
    const address = portServer.address();
    if (!address || typeof address === "string") throw new Error("Unable to select restore test port");
    const port = address.port;
    await new Promise((resolve, reject) => {
      portServer.close((error) => error ? reject(error) : resolve());
    });
    const { childEnvironment } = await buildPostgresEnvironment(environment, workDirectory);
    await runCommand("pg_ctl", [
      "-D", databaseDirectory,
      "-o", `-h 127.0.0.1 -p ${port} -c listen_addresses=127.0.0.1 -c archive_mode=off -c unix_socket_directories=${workDirectory}`,
      "-l", path.join(workDirectory, "postgres.log"),
      "-w",
      "-t", "60",
      "start",
    ], childEnvironment);
    serverStarted = true;
    const { default: pg } = await import("pg");
    const client = new pg.Client({
      host: "127.0.0.1",
      port,
      database: manifest.databaseName,
      user: required(environment, "PGUSER"),
      password: (await readFile(required(environment, "BACKUP_DATABASE_PASSWORD_FILE"), "utf8")).trim(),
      connectionTimeoutMillis: 10_000,
      statement_timeout: 10_000,
    });
    await client.connect();
    const restored = await client.query(`
      SELECT current_database() AS database_name,
        (SELECT system_identifier::text FROM pg_control_system()) AS system_identifier,
        current_setting('server_version_num') AS server_version_num
    `);
    if (
      restored.rows[0]?.database_name !== manifest.databaseName
      || restored.rows[0]?.system_identifier !== manifest.systemIdentifier
    ) {
      throw new Error("Restored PostgreSQL identity differs from the verified backup manifest");
    }
    const fixtureId = environment.BACKUP_RESTORE_FIXTURE_ID?.trim();
    if (fixtureId) {
      const fixture = await client.query(
        'SELECT "value" FROM "m22_restore_fixture" WHERE "id" = $1',
        [fixtureId],
      );
      if (fixture.rowCount !== 1) {
        throw new Error("Restored PostgreSQL fixture row was not found");
      }
    }
    await client.end();
    const duration = (Date.now() - started) / 1000;
    await audit(stateDirectory, "restore_test", "success", {
      backupId: manifest.id,
      durationSeconds: duration,
    });
    await saveStatus(stateDirectory, {
      restoreTest: 1,
      restoreTestTimestamp: Math.floor(Date.now() / 1000),
    });
    process.stdout.write(
      `Restored and started isolated PostgreSQL ${manifest.databaseName}; system identity matched. Duration ${duration.toFixed(3)}s.\n`,
    );
  } catch (error) {
    await audit(stateDirectory, "restore_test", "failure", {
      failureType: error instanceof Error ? error.name : "UnknownError",
    });
    await saveStatus(stateDirectory, {
      restoreTest: 0,
      restoreTestTimestamp: Math.floor(Date.now() / 1000),
    });
    throw error;
  } finally {
    if (serverStarted) {
      await runCommand("pg_ctl", ["-D", databaseDirectory, "-m", "fast", "-w", "stop"]);
    }
    await rm(workDirectory, { recursive: true, force: true });
  }
}

async function restorePitrTest({
  storage,
  key,
  targetTime,
  environment,
  stateDirectory,
}) {
  const started = Date.now();
  const target = new Date(targetTime);
  if (!Number.isFinite(target.getTime()) || target.toISOString() !== targetTime) {
    throw new Error("PITR target must be an exact UTC ISO timestamp");
  }
  const beforeId = required(environment, "BACKUP_PITR_EXPECT_BEFORE_ID");
  const afterId = required(environment, "BACKUP_PITR_EXPECT_AFTER_ID");
  if (beforeId === afterId) throw new Error("PITR fixture identifiers must be different");

  const workDirectory = await mkdtemp(path.join(tmpdir(), "novaedge-pitr-test-"));
  await chmod(workDirectory, 0o700);
  const databaseDirectory = path.join(workDirectory, "database");
  const encryptedArchive = path.join(workDirectory, "base.tar.age");
  const rawArchive = path.join(workDirectory, "base.tar");
  const walDirectory = path.join(workDirectory, "wal");
  const manifestKey = key.slice(0, -".tar.age".length) + manifestSuffix;
  let serverStarted = false;
  try {
    const manifest = await readManifest(storage, manifestKey, workDirectory);
    await storage.get(key, encryptedArchive);
    const encryptedHash = await hashFile(encryptedArchive);
    if (
      encryptedHash.sha256 !== manifest.sha256
      || encryptedHash.bytes !== manifest.sizeBytes
    ) {
      throw new Error("Encrypted backup checksum does not match its manifest");
    }
    const earliestWalRequired = Date.parse(manifest.earliestWalRequired);
    if (!Number.isFinite(earliestWalRequired) || target.getTime() < earliestWalRequired) {
      throw new Error("PITR target is earlier than the base backup recovery point");
    }
    await runCommand("age", [
      "-d",
      "-i",
      required(environment, "BACKUP_AGE_IDENTITY_FILE"),
      "-o",
      rawArchive,
      encryptedArchive,
    ]);
    await mkdir(databaseDirectory, { mode: 0o700 });
    await mkdir(walDirectory, { mode: 0o700 });
    await runCommand("tar", ["-C", databaseDirectory, "-xf", rawArchive]);
    await runCommand("pg_verifybackup", ["--exit-on-error", databaseDirectory]);
    if (await readPostgresSystemIdentifier(databaseDirectory) !== manifest.systemIdentifier) {
      throw new Error("PITR PostgreSQL system identifier differs from the verified backup manifest");
    }

    let restoredWalFiles = 0;
    for (const item of await storage.list(walPrefix)) {
      if (!item.key.endsWith(".json")) continue;
      const work = await mkdtemp(path.join(tmpdir(), "novaedge-pitr-wal-"));
      try {
        const walManifest = await readManifest(storage, item.key, work);
        const archivedAt = Date.parse(walManifest.archivedAt);
        const segment = walManifest.segment;
        if (
          !Number.isFinite(archivedAt)
          || !walSegmentPattern.test(segment)
          || item.key !== `${walPrefix}${segment}.age.json`
        ) {
          throw new Error("WAL manifest is invalid; refusing PITR recovery");
        }
        const walKey = `${walPrefix}${segment}.age`;
        const localPath = path.join(walDirectory, `${segment}.age`);
        await storage.get(walKey, localPath);
        const walHash = await hashFile(localPath);
        if (
          walHash.sha256 !== walManifest.sha256
          || walHash.bytes !== walManifest.sizeBytes
        ) {
          throw new Error(`Archived WAL ${segment} failed its integrity check`);
        }
        restoredWalFiles += 1;
      } finally {
        await rm(work, { recursive: true, force: true });
      }
    }
    if (restoredWalFiles === 0) {
      throw new Error("No verified archived WAL segments cover the PITR recovery window");
    }

    const autoConf = path.join(databaseDirectory, "postgresql.auto.conf");
    const restoreCommand = "restore_command = '/usr/local/bin/restore-wal.sh \"%f\" \"%p\"'";
    const recoverySettings = [
      restoreCommand,
      `recovery_target_time = '${target.toISOString().replace("T", " ").replace("Z", "+00")}'`,
      "recovery_target_action = 'promote'",
      "recovery_target_inclusive = 'true'",
      "",
    ].join("\n");
    await writeFile(autoConf, recoverySettings, { mode: 0o600, flag: "a" });
    await writeFile(path.join(databaseDirectory, "recovery.signal"), "", {
      mode: 0o600,
      flag: "wx",
    });

    const portServer = createServer();
    await new Promise((resolve, reject) => {
      portServer.once("error", reject);
      portServer.listen(0, "127.0.0.1", resolve);
    });
    const address = portServer.address();
    if (!address || typeof address === "string") throw new Error("Unable to select PITR test port");
    const port = address.port;
    await new Promise((resolve, reject) => {
      portServer.close((error) => error ? reject(error) : resolve());
    });
    const { childEnvironment, password } = await buildPostgresEnvironment(environment, workDirectory);
    childEnvironment.BACKUP_RESTORE_WAL_DIRECTORY = walDirectory;
    await runCommand("pg_ctl", [
      "-D", databaseDirectory,
      "-o", `-h 127.0.0.1 -p ${port} -c listen_addresses=127.0.0.1 -c archive_mode=off -c unix_socket_directories=${workDirectory}`,
      "-l", path.join(workDirectory, "postgres.log"),
      "-w",
      "-t", "60",
      "start",
    ], childEnvironment);
    serverStarted = true;
    const { default: pg } = await import("pg");
    const client = new pg.Client({
      host: "127.0.0.1",
      port,
      database: manifest.databaseName,
      user: required(environment, "PGUSER"),
      password,
      connectionTimeoutMillis: 10_000,
      statement_timeout: 10_000,
    });
    await client.connect();
    const recoveryDeadline = Date.now() + 60_000;
    while (true) {
      const recoveryStatus = await client.query("SELECT pg_is_in_recovery() AS recovering");
      if (recoveryStatus.rows[0]?.recovering === false) break;
      if (Date.now() >= recoveryDeadline) {
        throw new Error("PITR recovery did not reach its target within 60 seconds");
      }
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
    const restored = await client.query(`
      SELECT current_database() AS database_name,
        (SELECT system_identifier::text FROM pg_control_system()) AS system_identifier,
        current_setting('server_version_num') AS server_version_num
    `);
    if (
      restored.rows[0]?.database_name !== manifest.databaseName
      || restored.rows[0]?.system_identifier !== manifest.systemIdentifier
    ) {
      throw new Error("PITR PostgreSQL identity differs from the verified base backup");
    }
    const fixtures = await client.query(
      'SELECT "id" FROM "m22_restore_fixture" WHERE "id" = ANY($1::text[])',
      [[beforeId, afterId]],
    );
    const restoredIds = new Set(fixtures.rows.map(({ id }) => id));
    if (!restoredIds.has(beforeId) || restoredIds.has(afterId)) {
      throw new Error("PITR did not retain the pre-target fixture and exclude the post-target fixture");
    }
    await client.end();

    const duration = (Date.now() - started) / 1000;
    await audit(stateDirectory, "pitr_restore_test", "success", {
      backupId: manifest.id,
      targetTime: target.toISOString(),
      walSegments: restoredWalFiles,
      durationSeconds: duration,
    });
    await saveStatus(stateDirectory, {
      pitrTest: 1,
      pitrTestTimestamp: Math.floor(Date.now() / 1000),
    });
    process.stdout.write(
      `PITR restored ${manifest.databaseName} to ${target.toISOString()}; pre-target data present and post-target data absent. Duration ${duration.toFixed(3)}s.\n`,
    );
  } catch (error) {
    await audit(stateDirectory, "pitr_restore_test", "failure", {
      failureType: error instanceof Error ? error.name : "UnknownError",
    });
    await saveStatus(stateDirectory, {
      pitrTest: 0,
      pitrTestTimestamp: Math.floor(Date.now() / 1000),
    });
    throw error;
  } finally {
    if (serverStarted) {
      await runCommand("pg_ctl", ["-D", databaseDirectory, "-m", "fast", "-w", "stop"]);
    }
    await rm(workDirectory, { recursive: true, force: true });
  }
}

async function runAgent(environment = process.env) {
  if (environment.BACKUP_ENABLED !== "true") {
    throw new Error("Backup agent requires BACKUP_ENABLED=true");
  }
  const stateDirectory = resolveDataDirectory(
    environment.BACKUP_STATE_DIRECTORY ?? "/var/lib/novaedge-backup-state",
    "BACKUP_STATE_DIRECTORY",
  );
  const workDirectory = resolveDataDirectory(
    environment.BACKUP_WORK_DIRECTORY ?? "/var/lib/novaedge-backup-work",
    "BACKUP_WORK_DIRECTORY",
  );
  await mkdir(stateDirectory, { recursive: true, mode: 0o700 });
  await mkdir(workDirectory, { recursive: true, mode: 0o700 });
  await chmod(stateDirectory, 0o700);
  await chmod(workDirectory, 0o700);
  await readStatus(stateDirectory);
  let interruptedWorkItems = 0;
  for (const entry of await readdir(workDirectory, { withFileTypes: true })) {
    if (
      entry.isDirectory()
      && !entry.isSymbolicLink()
      && /^(?:novaedge-backup-|novaedge-restore-test-)/.test(entry.name)
    ) {
      await rm(path.join(workDirectory, entry.name), { recursive: true, force: true });
      interruptedWorkItems += 1;
    }
  }
  if (interruptedWorkItems) {
    await audit(stateDirectory, "interrupted_work_cleanup", "success", { items: interruptedWorkItems });
  }
  state.enabled = true;
  const storage = await createStorage(environment, stateDirectory);
  try {
    const available = await storage.available();
    await saveStatus(stateDirectory, { storageAvailable: available });
    if (!available) process.stderr.write("NOVAEDGE backup storage is not ready; operations will retry.\n");
  } catch {
    await saveStatus(stateDirectory, { storageAvailable: false });
    process.stderr.write("NOVAEDGE backup storage check failed; operations will retry.\n");
  }
  const metricsServer = await createMetricsServer(environment);
  const intervalSeconds = positiveInteger(
    environment.BACKUP_INTERVAL_SECONDS ?? "86400",
    "BACKUP_INTERVAL_SECONDS",
    31_536_000,
  );
  let nextBackupAttempt = state.lastSuccess
    ? state.lastSuccess * 1000 + intervalSeconds * 1000
    : Date.now();
  let retryDelaySeconds = 60;
  const retentionInterval = positiveInteger(
    environment.BACKUP_RETENTION_INTERVAL_SECONDS ?? "3600",
    "BACKUP_RETENTION_INTERVAL_SECONDS",
    604_800,
  );
  let lastRetentionAttempt = 0;
  let lastAvailabilityCheck = Date.now();
  const walInterval = positiveInteger(
    environment.BACKUP_WAL_SYNC_INTERVAL_SECONDS ?? "5",
    "BACKUP_WAL_SYNC_INTERVAL_SECONDS",
    3600,
  );
  let stopping = false;
  process.once("SIGTERM", () => { stopping = true; });
  process.once("SIGINT", () => { stopping = true; });

  while (!stopping) {
    const now = Date.now();
    if (now - lastAvailabilityCheck >= 60_000) {
      lastAvailabilityCheck = now;
      try {
        const available = await storage.available();
        await saveStatus(stateDirectory, { storageAvailable: available });
        if (!available) process.stderr.write("NOVAEDGE backup storage is not ready; operations will retry.\n");
      } catch {
        await saveStatus(stateDirectory, { storageAvailable: false });
        process.stderr.write("NOVAEDGE backup storage check failed; operations will retry.\n");
      }
    }
    if (now >= nextBackupAttempt) {
      try {
        await createFullBackup({ storage, environment, stateDirectory });
        nextBackupAttempt = Date.now() + intervalSeconds * 1000;
        retryDelaySeconds = 60;
      } catch {
        process.stderr.write("NOVAEDGE backup failed; inspect sanitized status and PostgreSQL/storage health.\n");
        nextBackupAttempt = Date.now() + retryDelaySeconds * 1000;
        retryDelaySeconds = Math.min(retryDelaySeconds * 2, 3600);
      }
    }
    if (now - lastRetentionAttempt >= retentionInterval * 1000) {
      lastRetentionAttempt = now;
      try {
        await pruneRetention({ storage, environment, stateDirectory });
      } catch {
        process.stderr.write("NOVAEDGE backup retention failed; no backup was reported deleted successfully.\n");
      }
    }
    try {
      await syncWalArchive({ storage, environment, stateDirectory });
    } catch {
      process.stderr.write("NOVAEDGE WAL archive delivery failed; encrypted spool files were retained for retry.\n");
    }
    await new Promise((resolve) => setTimeout(resolve, walInterval * 1000));
  }
  const closed = once(metricsServer, "close");
  metricsServer.close();
  await closed;
  if (storage.client) storage.client.destroy();
}

const command = process.argv[2] ?? "run";
if (command === "run" && process.argv.length === 3) {
  runAgent().catch((error) => {
    process.stderr.write(`${error instanceof Error ? error.message : "Backup agent failed"}\n`);
    process.exitCode = 1;
  });
} else if (command === "verify" && process.argv.length === 4) {
  const key = validateKey(process.argv[3]);
  const workDirectory = await mkdtemp(path.join(tmpdir(), "novaedge-verify-"));
  try {
    const storage = await createStorage(process.env, workDirectory);
    const manifestKey = key.endsWith(".tar.age")
      ? key.slice(0, -".tar.age".length) + manifestSuffix
      : (() => { throw new Error("Verify command requires a base backup key"); })();
    const manifest = await readManifest(storage, manifestKey, workDirectory);
    const encryptedArchive = path.join(workDirectory, "base.tar.age");
    const rawArchive = path.join(workDirectory, "base.tar");
    const databaseDirectory = path.join(workDirectory, "database");
    await storage.get(key, encryptedArchive);
    const actual = await hashFile(encryptedArchive);
    if (actual.sha256 !== manifest.sha256 || actual.bytes !== manifest.sizeBytes) {
      throw new Error("Encrypted backup checksum does not match its manifest");
    }
    const identityFile = required(process.env, "BACKUP_AGE_IDENTITY_FILE");
    await runCommand("age", ["-d", "-i", identityFile, "-o", rawArchive, encryptedArchive]);
    await mkdir(databaseDirectory, { mode: 0o700 });
    await runCommand("tar", ["-C", databaseDirectory, "-xf", rawArchive]);
    await runCommand("pg_verifybackup", ["--exit-on-error", databaseDirectory]);
    await audit(path.resolve(process.env.BACKUP_STATE_DIRECTORY ?? "/var/lib/novaedge-backup-state"), "backup_verify", "success", {
      backupId: manifest.id,
    });
    process.stdout.write(`Verified encrypted base backup ${manifest.id}; PostgreSQL manifest and checksums are valid.\n`);
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : "Backup verification failed"}\n`);
    process.exitCode = 1;
  } finally {
    await rm(workDirectory, { recursive: true, force: true });
  }
} else if (command === "restore-test" && process.argv.length === 4) {
  const key = validateKey(process.argv[3]);
  if (!key.endsWith(".tar.age")) {
    process.stderr.write("Restore test requires a base backup key ending in .tar.age\n");
    process.exitCode = 2;
  } else {
    try {
      const stateDirectory = path.resolve(process.env.BACKUP_STATE_DIRECTORY ?? "/var/lib/novaedge-backup-state");
      await mkdir(stateDirectory, { recursive: true, mode: 0o700 });
      await readStatus(stateDirectory);
      const storage = await createStorage(process.env, stateDirectory);
      await restoreTest({ storage, key, environment: process.env, stateDirectory });
    } catch (error) {
      process.stderr.write(`${error instanceof Error ? error.message : "Restore test failed"}\n`);
      process.exitCode = 1;
    }
  }
} else if (command === "restore-pitr-test" && process.argv.length === 5) {
  const key = validateKey(process.argv[3]);
  if (!key.endsWith(".tar.age")) {
    process.stderr.write("PITR restore test requires a base backup key ending in .tar.age\n");
    process.exitCode = 2;
  } else {
    try {
      const stateDirectory = path.resolve(process.env.BACKUP_STATE_DIRECTORY ?? "/var/lib/novaedge-backup-state");
      await mkdir(stateDirectory, { recursive: true, mode: 0o700 });
      await readStatus(stateDirectory);
      const storage = await createStorage(process.env, stateDirectory);
      await restorePitrTest({
        storage,
        key,
        targetTime: process.argv[4],
        environment: process.env,
        stateDirectory,
      });
    } catch (error) {
      process.stderr.write(`${error instanceof Error ? error.message : "PITR restore test failed"}\n`);
      process.exitCode = 1;
    }
  }
} else if (command === "retention" && process.argv.length === 3) {
  try {
    const stateDirectory = path.resolve(process.env.BACKUP_STATE_DIRECTORY ?? "/var/lib/novaedge-backup-state");
    await mkdir(stateDirectory, { recursive: true, mode: 0o700 });
    await readStatus(stateDirectory);
    const storage = await createStorage(process.env, stateDirectory);
    await pruneRetention({ storage, environment: process.env, stateDirectory });
    process.stdout.write("Backup and WAL retention completed.\n");
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : "Backup retention failed"}\n`);
    process.exitCode = 1;
  }
} else if (command === "backup-now" && process.argv.length === 3) {
  try {
    if (process.env.BACKUP_ENABLED !== "true") {
      throw new Error("Manual backup requires BACKUP_ENABLED=true");
    }
    const stateDirectory = resolveDataDirectory(
      process.env.BACKUP_STATE_DIRECTORY ?? "/var/lib/novaedge-backup-state",
      "BACKUP_STATE_DIRECTORY",
    );
    const workDirectory = resolveDataDirectory(
      process.env.BACKUP_WORK_DIRECTORY ?? "/var/lib/novaedge-backup-work",
      "BACKUP_WORK_DIRECTORY",
    );
    await mkdir(stateDirectory, { recursive: true, mode: 0o700 });
    await mkdir(workDirectory, { recursive: true, mode: 0o700 });
    await readStatus(stateDirectory);
    state.enabled = true;
    const storage = await createStorage(process.env, stateDirectory);
    const result = await createFullBackup({ storage, environment: process.env, stateDirectory });
    process.stdout.write(`Created and verified encrypted PostgreSQL backup ${result.manifest.id}.\n`);
    if (storage.client) storage.client.destroy();
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : "Manual backup failed"}\n`);
    process.exitCode = 1;
  }
} else {
  process.stderr.write("Usage: backup-agent.mjs run | backup-now | verify <base/key.tar.age> | restore-test <base/key.tar.age> | restore-pitr-test <base/key.tar.age> <UTC ISO target> | retention\n");
  process.exitCode = 2;
}
