import { createHash, randomBytes, randomUUID } from "node:crypto";
import {
  createReadStream,
  createWriteStream,
  existsSync,
  readdirSync,
} from "node:fs";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import os from "node:os";
import { join, resolve } from "node:path";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { setTimeout as delay } from "node:timers/promises";
import { createStorageNodeAuthHeaders } from "../src/native-storage-node-runtime.ts";
import { objectIdFor } from "../src/native-object-store.ts";

const MiB = 1024 * 1024;
const organizationId = randomUUID();
const applicationId = randomUUID();
const nodeAId = randomUUID();
const nodeBId = randomUUID();
const clientCredential = randomBytes(32).toString("base64url");
const peerCredential = randomBytes(32).toString("base64url");
const root = await mkdtemp(join(os.tmpdir(), "novaedge-m29-benchmark-"));
const nodeADir = join(root, "node-a");
const nodeBDir = join(root, "node-b");
const portA = await freePort();
const portB = await freePort();
const endpointA = `http://127.0.0.1:${portA}/`;
const endpointB = `http://127.0.0.1:${portB}/`;
const children = [];
const samples = [];
const startedAt = new Date().toISOString();
let benchmarkStage = "initializing";

function freePort() {
  return new Promise((resolvePort, reject) => {
    import("node:net").then(({ createServer }) => {
      const server = createServer();
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => {
        const address = server.address();
        if (!address || typeof address === "string") {
          reject(new Error("benchmark_port_unavailable"));
          return;
        }
        server.close((error) => error ? reject(error) : resolvePort(address.port));
      });
    }).catch(reject);
  });
}

function startNode({ nodeId, peerNodeId, peerEndpoint, port, directory }) {
  const child = spawn(
    process.execPath,
    ["--import", "tsx", resolve("src/native-storage-node-process.ts")],
    {
      cwd: process.cwd(),
      stdio: ["ignore", "pipe", "pipe"],
      env: {
        PATH: process.env.PATH ?? "",
        NODE_ENV: "test",
        STORAGE_NODE_ID: nodeId,
        STORAGE_NODE_HOST: "127.0.0.1",
        STORAGE_NODE_PORT: String(port),
        STORAGE_NODE_DIRECTORY: directory,
        STORAGE_NODE_MAX_BYTES: String(512 * MiB),
        STORAGE_NODE_MAX_OBJECT_BYTES: String(64 * MiB),
        STORAGE_NODE_REPLICATION_FACTOR: "2",
        STORAGE_NODE_MINIMUM_REPLICAS: "2",
        STORAGE_NODE_MAX_RETRIES: "3",
        STORAGE_NODE_TIMEOUT_MS: "5000",
        STORAGE_NODE_CLIENT_CREDENTIAL: clientCredential,
        STORAGE_NODE_CLIENT_ORGANIZATIONS: JSON.stringify([organizationId]),
        STORAGE_NODE_PEERS: JSON.stringify([{
          nodeId: peerNodeId,
          endpoint: peerEndpoint,
          credential: peerCredential,
          organizationIds: [organizationId],
        }]),
        STORAGE_NODE_ALLOW_HTTP_LOOPBACK_TESTS: "true",
      },
    },
  );
  let diagnostics = "";
  child.stderr.on("data", (chunk) => {
    diagnostics = `${diagnostics}${chunk.toString()}`.slice(-8192);
  });
  const ready = new Promise((resolveReady, rejectReady) => {
    const lines = createInterface({ input: child.stdout });
    lines.on("line", (line) => {
      const match = /^READY [0-9a-f-]{36} ([0-9]+)$/u.exec(line);
      if (match) {
        lines.close();
        resolveReady(Number(match[1]));
      }
    });
    child.once("error", rejectReady);
    child.once("exit", (code, signal) => {
      lines.close();
      rejectReady(new Error(`benchmark_node_exited_${code ?? signal}:${diagnostics}`));
    });
  });
  children.push(child);
  return { child, ready, port, nodeId, diagnostics: () => diagnostics };
}

async function stopNode(node) {
  if (!node || node.child.exitCode !== null || node.child.signalCode !== null) return;
  node.child.kill("SIGTERM");
  await new Promise((resolveExit, rejectExit) => {
    const timeout = setTimeout(
      () => rejectExit(new Error("benchmark_node_shutdown_timeout")),
      10_000,
    );
    node.child.once("exit", () => {
      clearTimeout(timeout);
      resolveExit();
    });
  });
}

function headers({ method, path, nodeId, sourceNodeId = "client", bodyLength = 0, bodySha256, metadataEncoded }) {
  return createStorageNodeAuthHeaders({
    method,
    path,
    sourceNodeId,
    targetNodeId: nodeId,
    credential: sourceNodeId === "client" ? clientCredential : peerCredential,
    organizationId,
    applicationId,
    contentLength: bodyLength,
    bodySha256,
    ...(metadataEncoded ? { metadataEncoded } : {}),
  });
}

function jsonRequest(port, method, path, signedHeaders, body = Buffer.alloc(0)) {
  return new Promise((resolveResponse, rejectResponse) => {
    const request = httpRequest({
      host: "127.0.0.1",
      port,
      method,
      path,
      headers: { ...signedHeaders, "content-length": String(body.length) },
    }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
      response.once("error", rejectResponse);
      response.once("end", () => resolveResponse({
        statusCode: response.statusCode ?? 0,
        headers: response.headers,
        body: Buffer.concat(chunks),
      }));
    });
    request.once("error", rejectResponse);
    request.end(body);
  });
}

async function registerPeer(sourceNodeId, targetNodeId, port) {
  const path = "/v1/register";
  const body = Buffer.from(JSON.stringify({
    nodeId: sourceNodeId,
    regionId: null,
    protocolVersion: 1,
  }));
  const result = await jsonRequest(port, "POST", path, createStorageNodeAuthHeaders({
    method: "POST",
    path,
    sourceNodeId,
    targetNodeId,
    credential: peerCredential,
    organizationId,
    applicationId,
    contentLength: body.length,
    bodySha256: createHash("sha256").update(body).digest("hex"),
  }), body);
  if (result.statusCode !== 201) throw new Error(`benchmark_peer_registration_${result.statusCode}`);
}

async function makePayloadFile(size, name) {
  const path = join(root, name);
  const digest = createHash("sha256");
  const file = await import("node:fs/promises").then(({ open }) => open(path, "w", 0o600));
  try {
    let remaining = size;
    while (remaining > 0) {
      const chunk = randomBytes(Math.min(64 * 1024, remaining));
      digest.update(chunk);
      await file.write(chunk);
      remaining -= chunk.length;
    }
    await file.sync();
  } finally {
    await file.close();
  }
  return { path, sha256: digest.digest("hex"), size };
}

function createMetadata(file) {
  const entryHash = createHash("sha256").update(randomUUID()).digest("hex");
  return {
    version: 1,
    objectId: objectIdFor(organizationId, applicationId, entryHash),
    organizationId,
    applicationId,
    entryHash,
    hostname: "benchmark.example.test",
    requestTarget: `/${entryHash}`,
    bodySha256: file.sha256,
    bodyLength: file.size,
    generation: 1,
    fencingToken: 1,
    expiresAt: Date.now() + 3_600_000,
    state: "STORED",
  };
}

function uploadFile(port, file, metadata, slowMs = 0) {
  const path = "/v1/objects";
  const metadataEncoded = Buffer.from(JSON.stringify(metadata)).toString("base64url");
  const request = httpRequest({
    host: "127.0.0.1",
    port,
    method: "POST",
    path,
    headers: {
      ...headers({
        method: "POST",
        path,
        nodeId: nodeAId,
        bodyLength: file.size,
        bodySha256: file.sha256,
        metadataEncoded,
      }),
      "content-length": String(file.size),
    },
  });
  const responsePromise = new Promise((resolveResponse, rejectResponse) => {
    request.once("error", rejectResponse);
    request.once("response", (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
      response.once("error", rejectResponse);
      response.once("end", () => resolveResponse({
        statusCode: response.statusCode ?? 0,
        body: Buffer.concat(chunks).toString("utf8"),
      }));
    });
  });
  const source = createReadStream(file.path, { highWaterMark: 64 * 1024 });
  const throttler = new Transform({
    transform(chunk, _encoding, callback) {
      if (slowMs > 0) setTimeout(() => callback(null, chunk), slowMs);
      else callback(null, chunk);
    },
  });
  const sendStarted = process.hrtime.bigint();
  const sendPromise = pipeline(source, throttler, request).then(() =>
    Number(process.hrtime.bigint() - sendStarted) / 1e6,
  );
  return Promise.all([sendPromise, responsePromise]).then(([bodySendDurationMs, result]) => ({
    ...result,
    bodySendDurationMs,
  }));
}

function downloadToFile(port, nodeId, filePath, metadata, slowMs = 0) {
  const path = `/v1/objects/${organizationId}/${applicationId}/${metadata.objectId}`;
  const request = httpRequest({
    host: "127.0.0.1",
    port,
    method: "GET",
    path,
    headers: {
      ...headers({
        method: "GET",
        path,
        nodeId,
        bodySha256: createHash("sha256").digest("hex"),
      }),
      "content-length": "0",
    },
  });
  const started = process.hrtime.bigint();
  const digest = createHash("sha256");
  let bytes = 0;
  const sink = createWriteStream(filePath, { highWaterMark: 64 * 1024, flags: "w", mode: 0o600 });
  const throttler = new Transform({
    transform(chunk, _encoding, callback) {
      bytes += chunk.length;
      digest.update(chunk);
      if (slowMs > 0) setTimeout(() => callback(null, chunk), slowMs);
      else callback(null, chunk);
    },
  });
  const responsePromise = new Promise((resolveResponse, rejectResponse) => {
    request.once("error", rejectResponse);
    request.once("response", (response) => {
      if (response.statusCode !== 200) {
        const chunks = [];
        response.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
        response.once("end", () => rejectResponse(new Error(
          `benchmark_download_status_${response.statusCode}:${Buffer.concat(chunks).toString("utf8")}`,
        )));
        return;
      }
      pipeline(response, throttler, sink).then(resolveResponse, rejectResponse);
    });
  });
  request.end();
  return responsePromise.then(() => ({
    bytes,
    sha256: digest.digest("hex"),
    durationMs: Number(process.hrtime.bigint() - started) / 1e6,
  }));
}

function procSample(pid) {
  try {
    const stat = requireRead(`/proc/${pid}/stat`);
    const tail = stat.slice(stat.lastIndexOf(")") + 2).trim().split(/\s+/u);
    const status = requireRead(`/proc/${pid}/status`);
    const io = requireRead(`/proc/${pid}/io`);
    const rssKb = Number(/^VmRSS:\s+(\d+)/mu.exec(status)?.[1] ?? 0);
    const readBytes = Number(/^read_bytes:\s+(\d+)/mu.exec(io)?.[1] ?? 0);
    const writeBytes = Number(/^write_bytes:\s+(\d+)/mu.exec(io)?.[1] ?? 0);
    return {
      pid,
      rssBytes: rssKb * 1024,
      cpuTicks: Number(tail[11] ?? 0) + Number(tail[12] ?? 0),
      openFileDescriptors: readdirSync(`/proc/${pid}/fd`).length,
      readBytes,
      writeBytes,
    };
  } catch {
    return null;
  }
}

function requireRead(path) {
  return readFileSync(path, "utf8");
}

const { readFileSync } = await import("node:fs");
function localQueueDepth(directory) {
  const counts = { pending: 0, inProgress: 0, failed: 0 };
  for (const name of readdirSync(join(directory, "replication-jobs"))) {
    if (!name.endsWith(".json")) continue;
    const job = JSON.parse(readFileSync(join(directory, "replication-jobs", name), "utf8"));
    if (job.status === "PENDING") counts.pending += 1;
    else if (job.status === "IN_PROGRESS") counts.inProgress += 1;
    else if (job.status === "FAILED") counts.failed += 1;
  }
  return counts;
}

const sampler = setInterval(() => {
  const nodeSamples = children.map((child) => procSample(child.pid)).filter(Boolean);
  samples.push({
    atMs: Date.now(),
    stage: benchmarkStage,
    parentRssBytes: process.memoryUsage().rss,
    nodes: nodeSamples,
    queueDepth: existsSync(join(nodeADir, "replication-jobs"))
      ? localQueueDepth(nodeADir)
      : null,
  });
}, 100);
sampler.unref();

async function measureUpload(label, size, slowMs = 0) {
  const file = await makePayloadFile(size, `${label}.body`);
  const metadata = createMetadata(file);
  const start = process.hrtime.bigint();
  const response = await uploadFile(portA, file, metadata, slowMs);
  const durationMs = Number(process.hrtime.bigint() - start) / 1e6;
  if (response.statusCode !== 201) {
    throw new Error(`${label}_upload_status_${response.statusCode}:${response.body}`);
  }
  const payload = JSON.parse(response.body);
  if (payload.durability !== "DURABLE") throw new Error(`${label}_replication_not_durable`);
  return {
    label,
    sizeBytes: size,
    durationMs,
    uploadMiBPerSecond: size / MiB / (durationMs / 1000),
    bodySendDurationMs: response.bodySendDurationMs,
    replicationLatencyMs: Math.max(0, durationMs - response.bodySendDurationMs),
    replicationMiBPerSecond: size / MiB /
      (Math.max(1, durationMs - response.bodySendDurationMs) / 1000),
    response: payload,
    metadata,
    file,
  };
}

async function main() {
  let nodeA;
  let nodeB;
  const results = { uploads: [], downloads: [], concurrent: null, backpressure: null, recovery: null };
  try {
    nodeB = startNode({
      nodeId: nodeBId, peerNodeId: nodeAId, peerEndpoint: endpointA,
      port: portB, directory: nodeBDir,
    });
    await nodeB.ready;
    console.log("benchmark: destination ready");
    nodeA = startNode({
      nodeId: nodeAId, peerNodeId: nodeBId, peerEndpoint: endpointB,
      port: portA, directory: nodeADir,
    });
    await nodeA.ready;
    console.log("benchmark: source ready");
    await registerPeer(nodeAId, nodeBId, portB);
    await registerPeer(nodeBId, nodeAId, portA);
    console.log("benchmark: peer registration complete");

    for (const [label, size] of [
      ["upload-1mib", 1 * MiB],
      ["upload-16mib", 16 * MiB],
      ["upload-32mib", 32 * MiB],
    ]) {
      benchmarkStage = label;
      console.log(`benchmark: ${label} starting`);
      try {
        results.uploads.push(await measureUpload(label, size));
        console.log(`benchmark: ${label} complete`);
      } catch (error) {
        throw new Error(`${label} failed; source=${nodeA.child.exitCode ?? "running"} destination=${nodeB.child.exitCode ?? "running"}; sourceLog=${nodeA.diagnostics()} destinationLog=${nodeB.diagnostics()}`, { cause: error });
      }
    }

    const lastUpload = results.uploads.at(-1);
    const downloadPath = join(root, "download.body");
    const downloadStart = process.hrtime.bigint();
    benchmarkStage = "download-32mib";
    let download;
    try {
      download = await downloadToFile(portB, nodeBId, downloadPath, lastUpload.metadata);
    } catch (error) {
      const { readFile } = await import("node:fs/promises");
      const metadataPath = join(nodeBDir, "objects", organizationId, applicationId, lastUpload.metadata.objectId, "current.json");
      const storedMetadata = await readFile(metadataPath, "utf8").catch(() => "missing");
      throw new Error(`download failed; nodeA=${nodeA.diagnostics()} nodeB=${nodeB.diagnostics()} metadata=${storedMetadata}`, { cause: error });
    }
    if (download.sha256 !== lastUpload.file.sha256 || download.bytes !== lastUpload.file.size) {
      throw new Error("benchmark_download_integrity_mismatch");
    }
    results.downloads.push({
      sizeBytes: download.bytes,
      durationMs: download.durationMs,
      downloadMiBPerSecond: download.bytes / MiB / (download.durationMs / 1000),
      sha256: download.sha256,
      endToEndWallMs: Number(process.hrtime.bigint() - downloadStart) / 1e6,
    });

    const concurrentStart = process.hrtime.bigint();
    const concurrent = await Promise.all(
      Array.from({ length: 4 }, (_, index) =>
        measureUpload(`concurrent-${index + 1}`, 8 * MiB),
      ),
    );
    const concurrentWallMs = Number(process.hrtime.bigint() - concurrentStart) / 1e6;
    results.concurrent = {
      transfers: concurrent.length,
      perTransfer: concurrent.map(({ label, durationMs, uploadMiBPerSecond }) =>
        ({ label, durationMs, uploadMiBPerSecond })),
      aggregateMiBPerSecond: concurrent.reduce((sum, item) => sum + item.sizeBytes / MiB, 0) /
        (concurrentWallMs / 1000),
      wallDurationMs: concurrentWallMs,
    };

    benchmarkStage = "sustained-concurrent-load";
    const sustainedStartSampleIndex = samples.length;
    const sustainedStartSample = procSample(nodeA.child.pid);
    const sustainedStart = process.hrtime.bigint();
    const sustainedTransfers = [];
    for (let batch = 0; batch < 8; batch += 1) {
      sustainedTransfers.push(...await Promise.all(
        Array.from({ length: 8 }, (_, index) =>
          measureUpload(`sustained-${batch * 8 + index + 1}`, 2 * MiB),
        ),
      ));
    }
    const sustainedWallMs = Number(process.hrtime.bigint() - sustainedStart) / 1e6;
    const sustainedEndSample = procSample(nodeA.child.pid);
    const sustainedSamples = samples.slice(sustainedStartSampleIndex);
    const sustainedRssSamples = sustainedSamples
      .map((sample) => sample.nodes.find((node) => node.pid === nodeA.child.pid)?.rssBytes)
      .filter((value) => typeof value === "number");
    results.sustained = {
      transfers: sustainedTransfers.length,
      concurrency: 8,
      batches: 8,
      objectSizeBytes: 2 * MiB,
      totalBytes: sustainedTransfers.reduce((sum, item) => sum + item.sizeBytes, 0),
      durationMs: sustainedWallMs,
      aggregateMiBPerSecond: sustainedTransfers.reduce((sum, item) => sum + item.sizeBytes, 0) /
        MiB / (sustainedWallMs / 1000),
      averageTransferLatencyMs: sustainedTransfers.reduce((sum, item) => sum + item.durationMs, 0) /
        sustainedTransfers.length,
      maximumTransferLatencyMs: Math.max(...sustainedTransfers.map((item) => item.durationMs)),
      errors: 0,
      sourceRssStartBytes: sustainedStartSample?.rssBytes ?? null,
      sourceRssEndBytes: sustainedEndSample?.rssBytes ?? null,
      sourceRssGrowthBytes: sustainedStartSample && sustainedEndSample
        ? sustainedEndSample.rssBytes - sustainedStartSample.rssBytes
        : null,
      sampledSourceRssPeakBytes: sustainedRssSamples.length
        ? Math.max(...sustainedRssSamples)
        : null,
      sourceDiskReadBytes: sustainedStartSample && sustainedEndSample
        ? sustainedEndSample.readBytes - sustainedStartSample.readBytes
        : null,
      sourceDiskWriteBytes: sustainedStartSample && sustainedEndSample
        ? sustainedEndSample.writeBytes - sustainedStartSample.writeBytes
        : null,
      sourceOpenFileDescriptorsEnd: sustainedEndSample?.openFileDescriptors ?? null,
      queueDepthAfterLoad: localQueueDepth(nodeADir),
      sampleCount: sustainedSamples.length,
    };

    const slowFile = await makePayloadFile(2 * MiB, "slow-upload.body");
    const slowMetadata = createMetadata(slowFile);
    const slowStart = process.hrtime.bigint();
    const slowResponse = await uploadFile(portA, slowFile, slowMetadata, 2);
    const slowDurationMs = Number(process.hrtime.bigint() - slowStart) / 1e6;
    if (slowResponse.statusCode !== 201) {
      throw new Error(`backpressure_upload_status_${slowResponse.statusCode}`);
    }
    const slowDownload = await downloadToFile(
      portB,
      nodeBId,
      join(root, "slow-download.body"),
      slowMetadata,
      2,
    );
    results.backpressure = {
      chunkBytes: 64 * 1024,
      uploadDelayPerChunkMs: 2,
      uploadDurationMs: slowDurationMs,
      downloadDelayPerChunkMs: 2,
      downloadDurationMs: slowDownload.durationMs,
      downloadBytes: slowDownload.bytes,
      downloadSha256Matches: slowDownload.sha256 === slowFile.sha256,
      note: "HTTP streams used 64 KiB highWaterMark; deliberate client-side pacing measured backpressure behavior, not a production network profile.",
    };

    const recoveryFile = await makePayloadFile(1 * MiB, "recovery.body");
    const recoveryMetadata = createMetadata(recoveryFile);
    await stopNode(nodeB);
    nodeB = undefined;
    const failedStart = Date.now();
    const failedUpload = await uploadFile(portA, recoveryFile, recoveryMetadata);
    if (failedUpload.statusCode !== 202) {
      throw new Error(`recovery_initial_status_${failedUpload.statusCode}:${failedUpload.body}`);
    }
    const retryReadyAt = Date.now();
    nodeB = startNode({
      nodeId: nodeBId, peerNodeId: nodeAId, peerEndpoint: endpointA,
      port: portB, directory: nodeBDir,
    });
    await nodeB.ready;
    await registerPeer(nodeAId, nodeBId, portB);
    const deadline = Date.now() + 30_000;
    let recovered;
    while (Date.now() < deadline) {
      try {
        const result = await downloadToFile(
          portB,
          nodeBId,
          join(root, "recovered.body"),
          recoveryMetadata,
        );
        if (result.sha256 === recoveryFile.sha256) {
          recovered = result;
          break;
        }
      } catch {
        await delay(100);
      }
      await delay(100);
    }
    if (!recovered) throw new Error("benchmark_replication_recovery_timeout");
    results.recovery = {
      initialDegradedResponseMs: retryReadyAt - failedStart,
      destinationRestartToVerifiedReplicaMs: Date.now() - retryReadyAt,
      bytes: recovered.bytes,
      sha256Matches: recovered.sha256 === recoveryFile.sha256,
    };

    const sourcePid = nodeA.child.pid;
    await stopNode(nodeA);
    nodeA = undefined;
    await stopNode(nodeB);
    nodeB = undefined;
    clearInterval(sampler);
    const validSamples = samples.filter((entry) => entry.nodes.length > 0);
    const maximumNodeRss = Math.max(0, ...validSamples.flatMap((entry) =>
      entry.nodes.map((node) => node.rssBytes)));
    const maximumTotalNodeRss = Math.max(0, ...validSamples.map((entry) =>
      entry.nodes.reduce((sum, node) => sum + node.rssBytes, 0)));
    const initialTicks = validSamples[0]?.nodes.reduce((sum, node) => sum + node.cpuTicks, 0) ?? 0;
    const finalTicks = validSamples.at(-1)?.nodes.reduce((sum, node) => sum + node.cpuTicks, 0) ?? initialTicks;
    const elapsedSeconds = Math.max(0.001, (
      (validSamples.at(-1)?.atMs ?? Date.now()) - (validSamples[0]?.atMs ?? Date.now())
    ) / 1000);
    const cpuSeconds = Math.max(0, finalTicks - initialTicks) / 100;
    const firstNodeSample = validSamples.find((sample) => sample.nodes.length > 0);
    const lastNodeSample = validSamples.at(-1);
    const ioDelta = (field) => {
      if (!firstNodeSample || !lastNodeSample) return 0;
      const startByPid = new Map(
        firstNodeSample.nodes.map((node) => [node.pid, node[field]]),
      );
      return lastNodeSample.nodes.reduce((total, node) =>
        total + Math.max(0, node[field] - (startByPid.get(node.pid) ?? node[field])),
      0);
    };
    const firstSourceRss = validSamples.find((sample) =>
      sample.nodes.some((node) => node.pid === sourcePid),
    )?.nodes.find((node) => node.pid === sourcePid)?.rssBytes ?? 0;
    const lastSourceRss = [...validSamples].reverse().find((sample) =>
      sample.nodes.some((node) => node.pid === sourcePid),
    )?.nodes.find((node) => node.pid === sourcePid)?.rssBytes ?? 0;
    const measurements = {
      uploads: results.uploads.map((item) => ({
        label: item.label,
        sizeBytes: item.sizeBytes,
        durationMs: item.durationMs,
        clientUploadMiBPerSecond: item.uploadMiBPerSecond,
        bodySendDurationMs: item.bodySendDurationMs,
        replicationLatencyMs: item.replicationLatencyMs,
        effectiveReplicationMiBPerSecond: item.replicationMiBPerSecond,
        durability: item.response.durability,
        replicaCount: item.response.replicaCount,
        minimumReplicaCount: item.response.minimumReplicaCount,
      })),
      downloads: results.downloads,
      concurrent: results.concurrent,
      sustained: results.sustained,
      backpressure: results.backpressure,
      recovery: results.recovery,
    };
    const result = {
      schemaVersion: 1,
      startedAt,
      completedAt: new Date().toISOString(),
      environment: {
        platform: process.platform,
        architecture: process.arch,
        nodeVersion: process.version,
        cpuModel: os.cpus()[0]?.model ?? "unknown",
        logicalCpuCount: os.cpus().length,
        totalMemoryBytes: os.totalmem(),
        freeMemoryAtStartBytes: os.freemem(),
        containerized: false,
        network: "loopback HTTP between independent OS processes",
        storage: "separate temporary directories on the same host filesystem",
      },
      configuration: {
        processCount: 2,
        nodeIds: {
          source: nodeAId,
          destination: nodeBId,
        },
        objectSizesBytes: [1 * MiB, 2 * MiB, 8 * MiB, 16 * MiB, 32 * MiB],
        concurrentTransfers: 4,
        sustainedTransfers: 64,
        sustainedConcurrency: 8,
        streamHighWaterMarkBytes: 64 * 1024,
        maximumObjectBytes: 64 * MiB,
        nodeStorageMaximumBytes: 512 * MiB,
        recoveryRetryLimit: 3,
      },
      measurements,
      sampledResources: {
        sampleIntervalMs: 100,
        sampleCount: validSamples.length,
        peakStorageNodeRssBytes: maximumNodeRss,
        peakCombinedStorageNodeRssBytes: maximumTotalNodeRss,
        peakOpenFileDescriptors: Math.max(
          0,
          ...validSamples.map((sample) => sample.nodes.reduce(
            (total, node) => total + node.openFileDescriptors,
            0,
          )),
        ),
        storageNodeCpuSeconds: cpuSeconds,
        elapsedSamplingSeconds: elapsedSeconds,
        aggregateHostCpuPercent: cpuSeconds / elapsedSeconds / os.cpus().length * 100,
        storageNodeDiskReadBytes: ioDelta("readBytes"),
        storageNodeDiskWriteBytes: ioDelta("writeBytes"),
        peakReplicationQueueDepth: Math.max(
          0,
          ...validSamples.map((sample) => sample.queueDepth
            ? sample.queueDepth.pending + sample.queueDepth.inProgress
            : 0),
        ),
        sourceRssGrowthFirstToLastBytes: lastSourceRss - firstSourceRss,
        processSamples: samples,
      },
      note: "Measurements are from this local host run only. They are not production capacity or bounded-memory guarantees.",
    };
    const evidenceDirectory = resolve("../../.m16-local/current-m29");
    await mkdir(evidenceDirectory, { recursive: true });
    await writeFile(join(evidenceDirectory, "phase6-native-storage-benchmark.json"), `${JSON.stringify(result, null, 2)}\n`, { mode: 0o600 });
    console.log(JSON.stringify({
      result: { ...result, sampledResources: { ...result.sampledResources, processSamples: `[${validSamples.length} samples; retained in evidence JSON]` } },
      evidence: ".m16-local/current-m29/phase6-native-storage-benchmark.json",
    }, null, 2));
  } finally {
    clearInterval(sampler);
    for (const child of children) {
      if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
    }
    await rm(root, { recursive: true, force: true });
  }
}

await main();
