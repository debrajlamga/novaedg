import assert from "node:assert/strict";
import { platform } from "node:os";
import test from "node:test";
import {
  collectHostDiskIo,
  collectHostNetwork,
  cpuBusyPercent,
  defaultHostCollectorContext,
  osCpuTimes,
  parseCpuLine,
  parseCgroupValue,
  parseDiskstats,
  parseMeminfo,
  parseNetDev,
  parsePerCoreCpuLines,
  parseVmStat,
} from "./host-metrics.js";

test("parseCpuLine parses aggregate cpu counters", () => {
  const parsed = parseCpuLine("cpu  100 0 50 800 10 0 5 0 0 0");
  assert.deepEqual(parsed, {
    user: 100, nice: 0, system: 50, idle: 800, iowait: 10, irq: 0, softirq: 5, steal: 0,
  });
  assert.equal(parseCpuLine("cpu0 1 2 3 4 5 6 7 8"), null);
  assert.equal(parseCpuLine("garbage"), null);
});

test("cpuBusyPercent computes busy share and guards zero deltas", () => {
  const before = { user: 100, nice: 0, system: 50, idle: 800, iowait: 10, irq: 0, softirq: 5, steal: 0 };
  const after = { user: 200, nice: 0, system: 100, idle: 900, iowait: 20, irq: 0, softirq: 10, steal: 0 };
  // total delta = 265, idle delta = 110 → busy = 155/265 ≈ 58.49%
  const busy = cpuBusyPercent(before, after);
  assert.ok(busy !== null && Math.abs(busy - (155 / 265) * 100) < 0.01);
  assert.equal(cpuBusyPercent(before, before), null);
});

test("parsePerCoreCpuLines extracts per-core counters", () => {
  const text = [
    "cpu  100 0 50 800 10 0 5 0",
    "cpu0 50 0 25 400 5 0 2 0",
    "cpu1 50 0 25 400 5 0 3 0",
    "intr 123",
  ].join("\n");
  const cores = parsePerCoreCpuLines(text);
  assert.equal(cores.size, 2);
  assert.equal(cores.get("core0")?.user, 50);
  assert.equal(cores.get("core1")?.softirq, 3);
});

test("parseMeminfo converts kB to bytes", () => {
  const info = parseMeminfo("MemTotal:       1024 kB\nMemAvailable:    512 kB\nSwapTotal:         0 kB\n");
  assert.equal(info.get("MemTotal"), 1024 * 1024);
  assert.equal(info.get("MemAvailable"), 512 * 1024);
  assert.equal(info.get("SwapTotal"), 0);
});

test("parseDiskstats sums whole disks only", () => {
  const text = [
    "   8       0 sda 100 0 2000 0 50 0 1000 0 0 0 0 0 0 0 0",
    "   8       1 sda1 90 0 1800 0 40 0 900 0 0 0 0 0 0 0 0",
    " 259       0 nvme0n1 10 0 100 0 5 0 50 0 0 0 0 0 0 0 0",
  ].join("\n");
  const counters = parseDiskstats(text);
  assert.equal(counters.readsCompleted, 110);
  assert.equal(counters.readBytes, (2000 + 100) * 512);
  assert.equal(counters.writesCompleted, 55);
  assert.equal(counters.writtenBytes, (1000 + 50) * 512);
});

test("parseNetDev sums interface counters", () => {
  const text = [
    "Inter-|   Receive                                                |  Transmit",
    " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed",
    "    lo: 1000 10 1 2 0 0 0 0 2000 20 3 4 0 0 0 0",
    "  eth0: 3000 30 5 6 0 0 0 0 4000 40 7 8 0 0 0 0",
  ].join("\n");
  const counters = parseNetDev(text);
  assert.equal(counters.receiveBytes, 4000);
  assert.equal(counters.transmitBytes, 6000);
  assert.equal(counters.receiveErrors, 6);
  assert.equal(counters.transmitDropped, 12);
});

test("parseVmStat converts macOS page counts to available bytes", () => {
  const text = [
    "Mach Virtual Memory Statistics: (page size of 4096 bytes)",
    "Pages free:                               1000.",
    "Pages active:                            20000.",
    "Pages inactive:                           3000.",
    "Pages speculative:                         500.",
    "Pages throttled:                             0.",
    "Pages wired down:                        40000.",
    "Pages purgeable:                           700.",
    "Pages occupied by compressor:            50000.",
  ].join("\n");
  const info = parseVmStat(text);
  // available = free + inactive + speculative + purgeable = 5200 pages.
  assert.equal(info.get("available"), 5200 * 4096);
  assert.equal(info.get("wired"), 40000 * 4096);
  assert.equal(info.get("active"), 20000 * 4096);
  assert.equal(info.get("compressor"), 50000 * 4096);
  assert.equal(info.get("pageSize"), 4096);
});

test("parseVmStat defaults page size and tolerates garbage", () => {
  const info = parseVmStat("Pages free: 10.\n");
  assert.equal(info.get("available"), 10 * 4096);
  assert.equal(parseVmStat("").get("available"), 0);
});

test("osCpuTimes aggregates cores into the shared CpuTimes shape", () => {
  const { aggregate, perCore } = osCpuTimes();
  assert.equal(perCore.size > 0, true);
  let userSum = 0;
  for (const times of perCore.values()) userSum += times.user;
  assert.equal(aggregate.user, userSum);
  assert.equal(aggregate.iowait, 0);
  assert.equal(aggregate.softirq, 0);
  assert.equal(aggregate.steal, 0);
});

test("non-Linux disk/network collectors fail soft with honest reasons", async () => {
  if (platform() === "linux") return;
  const context = defaultHostCollectorContext({
    storageDirectory: null,
    processLabel: "test",
    instanceId: "test-instance",
  });
  const diskIo = await collectHostDiskIo(context);
  assert.equal(diskIo.available, false);
  if (!diskIo.available) assert.equal(diskIo.reason, "disk_io_unsupported_platform");
  const network = await collectHostNetwork(context);
  assert.equal(network.available, false);
  if (!network.available) assert.equal(network.reason, "network_unsupported_platform");
});

test("parseCgroupValue handles max and numeric limits", () => {
  assert.equal(parseCgroupValue("max"), null);
  assert.equal(parseCgroupValue(""), null);
  assert.equal(parseCgroupValue(null), null);
  assert.equal(parseCgroupValue("1073741824\n"), 1073741824);
  assert.equal(parseCgroupValue("-5"), null);
  assert.equal(parseCgroupValue("abc"), null);
});
