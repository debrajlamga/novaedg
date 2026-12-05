import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, readlinkSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { once } from "node:events";
import http, { type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import {
  closeProxyServer,
  createProxyHttpServer,
} from "./proxy-runtime.js";
import {
  parseProxyConfiguration,
  type OriginAddressResolver,
} from "./proxy-config.js";

const destinationAddress = "10.253.91.2";
const destinationPort = 19_443;
const sourceInterface = "novaedge-stall0";
const peerInterface = "novaedge-stall1";
const nftTable = "novaedge_tcp_stall";
const requestTimeoutMs = 6_000;

function command(
  executable: string,
  arguments_: readonly string[],
  input?: string,
): string {
  return execFileSync(executable, [...arguments_], {
    encoding: "utf8",
    ...(input === undefined ? {} : { input }),
  });
}

function tcpConnectionsToTarget(): readonly string[][] {
  const procAddress = Buffer.from(
    destinationAddress.split(".").map(Number),
  ).reverse().toString("hex").toUpperCase();
  const procPort = destinationPort.toString(16).padStart(4, "0").toUpperCase();
  const remoteAddress = `${procAddress}:${procPort}`;
  return readFileSync("/proc/net/tcp", "utf8")
    .split("\n")
    .slice(1)
    .map((line) => line.trim().split(/\s+/))
    .filter((columns) => columns[2] === remoteAddress);
}

function droppedSynPackets(): number {
  const rules = command("nft", [
    "list",
    "chain",
    "inet",
    nftTable,
    "output",
  ]);
  const count = /counter packets ([0-9]+)/.exec(rules)?.[1];
  if (count === undefined) {
    throw new Error("The isolated SYN-drop rule has no packet counter");
  }
  return Number(count);
}

async function waitForPendingTcpConnect(): Promise<{
  readonly droppedPackets: number;
  readonly pendingSockets: number;
}> {
  const deadline = performance.now() + 1_000;
  while (performance.now() < deadline) {
    const droppedPackets = droppedSynPackets();
    const pendingSockets = tcpConnectionsToTarget()
      .filter((columns) => columns[3] === "02")
      .length;
    if (droppedPackets > 0 && pendingSockets > 0) {
      return { droppedPackets, pendingSockets };
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error("No dropped SYN and pending SYN-SENT socket were observed");
}

async function waitForSocketCleanup(): Promise<void> {
  const deadline = performance.now() + 1_000;
  while (performance.now() < deadline) {
    if (tcpConnectionsToTarget().length === 0) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error("Timed-out upstream TCP socket remained in /proc/net/tcp");
}

async function listen(server: Server): Promise<AddressInfo> {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("Expected an isolated TCP listener address");
  }
  return address;
}

async function requestProxy(
  proxyPort: number,
  hostname: string,
): Promise<{ readonly statusCode: number; readonly body: string }> {
  return new Promise((resolve, reject) => {
    const request = http.request({
      hostname: "127.0.0.1",
      port: proxyPort,
      path: "/",
      headers: { host: hostname },
      agent: false,
    }, (response: IncomingMessage) => {
      const chunks: Buffer[] = [];
      response.on("data", (chunk: Buffer) => chunks.push(Buffer.from(chunk)));
      response.once("error", reject);
      response.once("end", () => {
        resolve({
          statusCode: response.statusCode ?? 0,
          body: Buffer.concat(chunks).toString(),
        });
      });
    });
    request.once("error", reject);
    request.end();
  });
}

async function run(): Promise<void> {
  if (process.env.NOVAEDGE_TCP_STALL_NETNS !== "1") {
    throw new Error("Real TCP fixture requires its isolated namespace launcher");
  }
  const parentNamespace = process.env.NOVAEDGE_PARENT_NETNS;
  if (
    !parentNamespace ||
    readlinkSync("/proc/self/ns/net") === parentNamespace
  ) {
    throw new Error("Refusing to configure networking outside a private namespace");
  }

  command("ip", ["link", "set", "lo", "up"]);
  command("ip", [
    "link",
    "add",
    sourceInterface,
    "type",
    "veth",
    "peer",
    "name",
    peerInterface,
  ]);
  let vethCreated = true;
  let nftConfigured = false;
  let proxy: Server | undefined;
  let origin: Server | undefined;

  try {
    command("ip", [
      "address",
      "add",
      "10.253.91.1/30",
      "dev",
      sourceInterface,
    ]);
    command("ip", [
      "address",
      "add",
      `${destinationAddress}/30`,
      "dev",
      peerInterface,
    ]);
    command("ip", ["link", "set", sourceInterface, "up"]);
    command("ip", ["link", "set", peerInterface, "up"]);
    command("nft", ["-f", "-"], [
      `table inet ${nftTable} {`,
      "  chain output {",
      "    type filter hook output priority 0; policy accept;",
      `    ip daddr ${destinationAddress} tcp dport ${destinationPort} tcp flags syn counter drop`,
      "  }",
      "}",
      "",
    ].join("\n"));
    nftConfigured = true;

    origin = http.createServer((_request, response) => {
      response.end("proxy-still-serving");
    });
    const originAddress = await listen(origin);
    const resolver: OriginAddressResolver = async (hostname) => [
      hostname === destinationAddress
        ? { address: destinationAddress, family: 4 }
        : { address: "127.0.0.1", family: 4 },
    ];
    const configuration = parseProxyConfiguration({
      mode: "local-development",
      allowedLocalOriginAddresses: [destinationAddress, "127.0.0.1"],
      routes: [
        {
          hostname: "stall.example.test",
          originProtocol: "http",
          originHostname: destinationAddress,
          originPort: destinationPort,
          enabled: true,
          requestTimeoutMs,
        },
        {
          hostname: "healthy.example.test",
          originProtocol: "http",
          originHostname: "127.0.0.1",
          originPort: originAddress.port,
          enabled: true,
          requestTimeoutMs: 1_000,
        },
      ],
    });
    proxy = await createProxyHttpServer(configuration, {
      resolver,
      logger: {
        info: () => undefined,
        error: () => undefined,
      },
    });
    const proxyAddress = await listen(proxy);

    const startedAt = performance.now();
    const stalledResponsePromise = requestProxy(
      proxyAddress.port,
      "stall.example.test",
    );
    const tcpEvidence = await waitForPendingTcpConnect();
    const stalledResponse = await stalledResponsePromise;
    const elapsedMs = performance.now() - startedAt;

    assert.ok(tcpEvidence.droppedPackets > 0);
    assert.ok(tcpEvidence.pendingSockets > 0);
    assert.equal(stalledResponse.statusCode, 504);
    assert.match(stalledResponse.body, /upstream_connect_timeout/);
    assert.ok(elapsedMs >= 4_900, `connect timeout fired too early: ${elapsedMs}ms`);
    assert.ok(elapsedMs < 7_000, `connect timeout exceeded its bound: ${elapsedMs}ms`);
    await waitForSocketCleanup();

    const healthyResponse = await requestProxy(
      proxyAddress.port,
      "healthy.example.test",
    );
    assert.deepEqual(healthyResponse, {
      statusCode: 200,
      body: "proxy-still-serving",
    });

    process.stdout.write(`${JSON.stringify({
      networkNamespace: "isolated user/network namespace",
      droppedSynPackets: tcpEvidence.droppedPackets,
      pendingSynSentSockets: tcpEvidence.pendingSockets,
      timeoutElapsedMs: elapsedMs,
      connectTimeoutMs: 5_000,
      requestTimeoutMs,
      clientStatus: stalledResponse.statusCode,
      errorCode: "upstream_connect_timeout",
      upstreamSocketCleaned: true,
      healthyRouteStatus: healthyResponse.statusCode,
      nftTableRemoved: true,
      vethPairRemoved: true,
    })}\n`);
  } finally {
    if (proxy) await closeProxyServer(proxy, 1_000);
    if (origin?.listening) {
      await new Promise<void>((resolve, reject) => {
        origin?.close((error) => error ? reject(error) : resolve());
      });
    }
    if (nftConfigured) {
      command("nft", ["delete", "table", "inet", nftTable]);
      nftConfigured = false;
    }
    if (vethCreated) {
      command("ip", ["link", "delete", sourceInterface]);
      vethCreated = false;
    }
  }
}

void run().catch((error: unknown) => {
  process.stderr.write(
    `${error instanceof Error ? error.stack ?? error.message : "Unknown fixture failure"}\n`,
  );
  process.exitCode = 1;
});
