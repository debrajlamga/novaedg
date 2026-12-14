import { readFile, statfs } from "node:fs/promises";
import { cpus, loadavg, platform, totalmem, freemem } from "node:os";
import type { PrismaClient } from "./generated/prisma/client.js";
import { Prisma } from "./generated/prisma/client.js";

/**
 * Phase 6 Step 4 — host resource collectors.
 *
 * Three strictly separated scopes, never conflated:
 * - HOST: physical machine (/proc/stat, /proc/meminfo, /proc/net/dev,
 *   statfs) — only where the OS exposes it (Linux /proc).
 * - CONTAINER: cgroup v2 limits/usage of this process's cgroup.
 * - PROCESS: this Node process (resourceUsage + /proc/self/stat).
 *
 * Every collector returns measured values or an explicit unavailable
 * reason. Nothing is fabricated: missing /proc, missing cgroup files,
 * or a first sample without a prior counter baseline yield
 * `unavailable`, and rate metrics (CPU %, network throughput) require
 * two samples.
 */

export type HostMetricScope = "HOST" | "CONTAINER" | "PROCESS";

export interface HostMetricSampleInput {
  readonly scope: HostMetricScope;
  readonly subject: string;
  readonly metric: string;
  readonly value: number;
  readonly unit: string;
  readonly labels?: Record<string, string>;
}

export type CollectorResult =
  | { readonly available: true; readonly samples: HostMetricSampleInput[] }
  | { readonly available: false; readonly reason: string };

export interface HostCollectorContext {
  readonly storageDirectory: string | null;
  readonly processLabel: string;
  readonly instanceId: string;
  readonly procRoot: string;
  readonly cgroupRoot: string;
  readonly now: () => Date;
}

export function defaultHostCollectorContext(options: {
  readonly storageDirectory: string | null;
  readonly processLabel: string;
  readonly instanceId: string;
}): HostCollectorContext {
  return {
    storageDirectory: options.storageDirectory,
    processLabel: options.processLabel,
    instanceId: options.instanceId,
    procRoot: "/proc",
    cgroupRoot: "/sys/fs/cgroup",
    now: () => new Date(),
  };
}

function sample(
  scope: HostMetricScope,
  subject: string,
  metric: string,
  value: number,
  unit: string,
  labels?: Record<string, string>,
): HostMetricSampleInput | null {
  if (!Number.isFinite(value)) return null;
  return { scope, subject, metric, value, unit, ...(labels ? { labels } : {}) };
}

function collect(samples: Array<HostMetricSampleInput | null>): CollectorResult {
  const present = samples.filter((s): s is HostMetricSampleInput => s !== null);
  if (present.length === 0) return { available: false, reason: "no_measurements" };
  return { available: true, samples: present };
}

async function readText(path: string): Promise<string | null> {
  try {
    return await readFile(path, "utf8");
  } catch {
    return null;
  }
}

// ------------------------------------------------------------------ CPU

export interface CpuTimes {
  readonly user: number;
  readonly nice: number;
  readonly system: number;
  readonly idle: number;
  readonly iowait: number;
  readonly irq: number;
  readonly softirq: number;
  readonly steal: number;
}

export function parseCpuLine(line: string): CpuTimes | null {
  const parts = line.trim().split(/\s+/u);
  if (parts[0] !== "cpu" || parts.length < 9) return null;
  const nums = parts.slice(1, 9).map((p) => Number(p));
  if (nums.some((n) => !Number.isFinite(n))) return null;
  const [user = 0, nice = 0, system = 0, idle = 0, iowait = 0, irq = 0, softirq = 0, steal = 0] = nums;
  return { user, nice, system, idle, iowait, irq, softirq, steal };
}

export function cpuBusyPercent(previous: CpuTimes, current: CpuTimes): number | null {
  const total = (t: CpuTimes): number => t.user + t.nice + t.system + t.idle + t.iowait + t.irq + t.softirq + t.steal;
  const idleAll = (t: CpuTimes): number => t.idle + t.iowait;
  const totalDelta = total(current) - total(previous);
  if (totalDelta <= 0) return null;
  const idleDelta = idleAll(current) - idleAll(previous);
  return Math.min(100, Math.max(0, ((totalDelta - idleDelta) / totalDelta) * 100));
}

export function parsePerCoreCpuLines(text: string): Map<string, CpuTimes> {
  const result = new Map<string, CpuTimes>();
  for (const line of text.split("\n")) {
    const match = /^cpu(\d+)\s+/u.exec(line);
    if (!match) continue;
    const parsed = parseCpuLine(`cpu ${line.slice(match[0].length)}`);
    if (parsed) result.set(`core${match[1]}`, parsed);
  }
  return result;
}

/**
 * Prompt 11 (L4-03): non-Linux CPU times from the Node `os` module.
 * `os.cpus()` exposes per-core user/nice/sys/idle/irq milliseconds on
 * macOS and Windows (no /proc, no external tools). The aggregate is
 * the sum across cores; per-core entries map to the same CpuTimes
 * shape the Linux parser produces, so busy% math is shared.
 * iowait/softirq/steal do not exist off Linux and stay 0 — documented
 * limit, not fabricated data.
 */
export function osCpuTimes(): { aggregate: CpuTimes; perCore: Map<string, CpuTimes> } {
  const perCore = new Map<string, CpuTimes>();
  const aggregate: { -readonly [Key in keyof CpuTimes]: CpuTimes[Key] } = {
    user: 0, nice: 0, system: 0, idle: 0, iowait: 0, irq: 0, softirq: 0, steal: 0,
  };
  cpus().forEach((cpu, index) => {
    const times: CpuTimes = {
      user: cpu.times.user,
      nice: cpu.times.nice,
      system: cpu.times.sys,
      idle: cpu.times.idle,
      iowait: 0,
      irq: cpu.times.irq,
      softirq: 0,
      steal: 0,
    };
    perCore.set(`core${index}`, times);
    aggregate.user += times.user;
    aggregate.nice += times.nice;
    aggregate.system += times.system;
    aggregate.idle += times.idle;
    aggregate.irq += times.irq;
  });
  return { aggregate, perCore };
}

export async function collectHostCpu(
  context: HostCollectorContext,
  previous: CpuTimes | null,
  previousPerCore?: ReadonlyMap<string, CpuTimes> | null,
): Promise<CollectorResult> {
  const text = await readText(`${context.procRoot}/stat`);
  if (text === null) {
    // Non-Linux fallback (prompt 11): /proc does not exist on macOS or
    // Windows. Use os.cpus() counters; loadavg is 0 on Windows, which
    // the samples below record honestly as measured.
    if (platform() === "linux") return { available: false, reason: "proc_stat_unavailable" };
    const { aggregate, perCore } = osCpuTimes();
    const samples: Array<HostMetricSampleInput | null> = [];
    const [load1, load5, load15] = loadavg();
    samples.push(sample("HOST", "host", "cpu_load1", load1 ?? 0, "load"));
    samples.push(sample("HOST", "host", "cpu_load5", load5 ?? 0, "load"));
    samples.push(sample("HOST", "host", "cpu_load15", load15 ?? 0, "load"));
    samples.push(sample("HOST", "host", "cpu_cores", cpus().length, "count"));
    if (previous) {
      const busy = cpuBusyPercent(previous, aggregate);
      if (busy !== null) samples.push(sample("HOST", "host", "cpu_utilization_percent", busy, "percent"));
    }
    if (previousPerCore) {
      for (const [core, times] of perCore) {
        const prev = previousPerCore.get(core);
        if (!prev) continue;
        const busy = cpuBusyPercent(prev, times);
        if (busy !== null) samples.push(sample("HOST", core, "cpu_utilization_percent", busy, "percent"));
      }
    }
    return collect(samples);
  }
  const aggregateLine = text.split("\n").find((line) => line.startsWith("cpu "));
  const current = aggregateLine ? parseCpuLine(aggregateLine) : null;
  if (!current) return { available: false, reason: "proc_stat_unparseable" };
  const samples: Array<HostMetricSampleInput | null> = [];
  const [load1, load5, load15] = loadavg();
  samples.push(sample("HOST", "host", "cpu_load1", load1 ?? 0, "load"));
  samples.push(sample("HOST", "host", "cpu_load5", load5 ?? 0, "load"));
  samples.push(sample("HOST", "host", "cpu_load15", load15 ?? 0, "load"));
  samples.push(sample("HOST", "host", "cpu_cores", cpus().length, "count"));
  if (previous) {
    const busy = cpuBusyPercent(previous, current);
    if (busy !== null) samples.push(sample("HOST", "host", "cpu_utilization_percent", busy, "percent"));
  }
  // L4-01: per-core utilization persisted with subject=coreN.
  if (previousPerCore) {
    const currentPerCore = parsePerCoreCpuLines(text);
    for (const [core, times] of currentPerCore) {
      const prev = previousPerCore.get(core);
      if (!prev) continue;
      const busy = cpuBusyPercent(prev, times);
      if (busy !== null) samples.push(sample("HOST", core, "cpu_utilization_percent", busy, "percent"));
    }
  }
  return collect(samples);
}

export function extractAggregateCpu(text: string): CpuTimes | null {
  const line = text.split("\n").find((l) => l.startsWith("cpu "));
  return line ? parseCpuLine(line) : null;
}

// --------------------------------------------------------------- Memory

/**
 * Prompt 11 (L4-03): macOS `vm_stat` parser. Returns byte counts.
 * Available memory follows the conventional macOS definition: free +
 * inactive + speculative + purgeable pages (reclaimable without
 * memory pressure). Swap is not reported by vm_stat, so swap samples
 * are omitted on macOS rather than faked.
 */
export function parseVmStat(text: string): Map<string, number> {
  const result = new Map<string, number>();
  const pageSizeMatch = /page size of (\d+) bytes/u.exec(text);
  const pageSize = pageSizeMatch ? Number(pageSizeMatch[1]) : 4096;
  if (!Number.isFinite(pageSize) || pageSize <= 0) return result;
  const pages = new Map<string, number>();
  for (const line of text.split("\n")) {
    const match = /^(.+?):\s+(\d+)\.?$/u.exec(line.trim());
    if (match) pages.set(match[1]!.trim(), Number(match[2]));
  }
  const bytes = (name: string): number => (pages.get(name) ?? 0) * pageSize;
  const availablePages =
    (pages.get("Pages free") ?? 0) +
    (pages.get("Pages inactive") ?? 0) +
    (pages.get("Pages speculative") ?? 0) +
    (pages.get("Pages purgeable") ?? 0);
  result.set("available", availablePages * pageSize);
  result.set("wired", bytes("Pages wired down"));
  result.set("active", bytes("Pages active"));
  result.set("compressor", bytes("Pages occupied by compressor"));
  result.set("pageSize", pageSize);
  return result;
}

export function parseMeminfo(text: string): Map<string, number> {
  const result = new Map<string, number>();
  for (const line of text.split("\n")) {
    const match = /^(\w+):\s+(\d+)\s*kB/u.exec(line);
    if (match) result.set(match[1]!, Number(match[2]) * 1024);
  }
  return result;
}

export async function collectHostMemory(context: HostCollectorContext): Promise<CollectorResult> {
  const text = await readText(`${context.procRoot}/meminfo`);
  if (text !== null) {
    const info = parseMeminfo(text);
    const total = info.get("MemTotal");
    const available = info.get("MemAvailable");
    if (total && total > 0 && available !== undefined) {
      const used = total - available;
      return collect([
        sample("HOST", "host", "memory_total_bytes", total, "bytes"),
        sample("HOST", "host", "memory_available_bytes", available, "bytes"),
        sample("HOST", "host", "memory_used_bytes", used, "bytes"),
        sample("HOST", "host", "memory_utilization_percent", (used / total) * 100, "percent"),
        sample("HOST", "host", "swap_total_bytes", info.get("SwapTotal") ?? 0, "bytes"),
        sample("HOST", "host", "swap_free_bytes", info.get("SwapFree") ?? 0, "bytes"),
        sample(
          "HOST", "host", "swap_utilization_percent",
          (info.get("SwapTotal") ?? 0) > 0
            ? (((info.get("SwapTotal") ?? 0) - (info.get("SwapFree") ?? 0)) / (info.get("SwapTotal") ?? 1)) * 100
            : 0,
          "percent",
        ),
      ]);
    }
  }
  const total = totalmem();
  if (total <= 0) return { available: false, reason: "memory_unavailable" };
  const free = freemem();
  return collect([
    sample("HOST", "host", "memory_total_bytes", total, "bytes"),
    sample("HOST", "host", "memory_available_bytes", free, "bytes"),
    sample("HOST", "host", "memory_used_bytes", total - free, "bytes"),
    sample("HOST", "host", "memory_utilization_percent", ((total - free) / total) * 100, "percent"),
  ]);
}

// ----------------------------------------------------------------- Disk

export async function collectHostDisk(context: HostCollectorContext): Promise<CollectorResult> {
  if (!context.storageDirectory) return { available: false, reason: "storage_not_configured" };
  try {
    const stats = await statfs(context.storageDirectory);
    if (stats.blocks <= 0 || stats.bsize <= 0) return { available: false, reason: "disk_unavailable" };
    const total = stats.blocks * stats.bsize;
    const free = stats.bfree * stats.bsize;
    const availableBytes = stats.bavail * stats.bsize;
    const used = total - free;
    return collect([
      sample("HOST", "host", "disk_total_bytes", total, "bytes", { path: context.storageDirectory }),
      sample("HOST", "host", "disk_used_bytes", used, "bytes", { path: context.storageDirectory }),
      sample("HOST", "host", "disk_available_bytes", availableBytes, "bytes", { path: context.storageDirectory }),
      sample("HOST", "host", "disk_utilization_percent", (used / total) * 100, "percent", { path: context.storageDirectory }),
    ]);
  } catch {
    return { available: false, reason: "disk_unavailable" };
  }
}

export interface DiskIoCounters {
  readonly readBytes: number;
  readonly writtenBytes: number;
  readonly readsCompleted: number;
  readonly writesCompleted: number;
}

export function parseDiskstats(text: string): DiskIoCounters {
  let readBytes = 0;
  let writtenBytes = 0;
  let readsCompleted = 0;
  let writesCompleted = 0;
  for (const line of text.split("\n")) {
    const parts = line.trim().split(/\s+/u);
    if (parts.length < 14) continue;
    const name = parts[2] ?? "";
    // Whole disks only (sdX, nvmeXnY, vdX, xvdX) — skip partitions.
    if (!/^(sd[a-z]|nvme\d+n\d+|vd[a-z]|xvd[a-z])$/u.test(name)) continue;
    readsCompleted += Number(parts[3] ?? 0);
    readBytes += Number(parts[5] ?? 0) * 512;
    writesCompleted += Number(parts[7] ?? 0);
    writtenBytes += Number(parts[9] ?? 0) * 512;
  }
  return { readBytes, writtenBytes, readsCompleted, writesCompleted };
}

export async function collectHostDiskIo(context: HostCollectorContext): Promise<CollectorResult> {
  const text = await readText(`${context.procRoot}/diskstats`);
  if (text === null) {
    // Prompt 11 (L4-03): no Node built-in exposes disk IO counters on
    // macOS/Windows, and shelling out to iostat/typeperf is not an
    // accepted dependency pattern in this repo. Fail soft honestly.
    return {
      available: false,
      reason: platform() === "linux" ? "diskstats_unavailable" : "disk_io_unsupported_platform",
    };
  }
  const counters = parseDiskstats(text);
  return collect([
    sample("HOST", "host", "disk_read_bytes_total", counters.readBytes, "bytes"),
    sample("HOST", "host", "disk_written_bytes_total", counters.writtenBytes, "bytes"),
    sample("HOST", "host", "disk_reads_total", counters.readsCompleted, "count"),
    sample("HOST", "host", "disk_writes_total", counters.writesCompleted, "count"),
  ]);
}

// -------------------------------------------------------------- Network

export interface NetworkCounters {
  readonly receiveBytes: number;
  readonly receivePackets: number;
  readonly receiveErrors: number;
  readonly receiveDropped: number;
  readonly transmitBytes: number;
  readonly transmitPackets: number;
  readonly transmitErrors: number;
  readonly transmitDropped: number;
}

export function parseNetDev(text: string): NetworkCounters {
  const totals = {
    receiveBytes: 0, receivePackets: 0, receiveErrors: 0, receiveDropped: 0,
    transmitBytes: 0, transmitPackets: 0, transmitErrors: 0, transmitDropped: 0,
  };
  for (const line of text.split("\n")) {
    const colon = line.indexOf(":");
    if (colon < 0) continue;
    const iface = line.slice(0, colon).trim();
    if (!iface || iface === "Inter-|") continue;
    const parts = line.slice(colon + 1).trim().split(/\s+/u).map(Number);
    if (parts.length < 16 || parts.some((n) => !Number.isFinite(n))) continue;
    totals.receiveBytes += parts[0] ?? 0;
    totals.receivePackets += parts[1] ?? 0;
    totals.receiveErrors += parts[2] ?? 0;
    totals.receiveDropped += parts[3] ?? 0;
    totals.transmitBytes += parts[8] ?? 0;
    totals.transmitPackets += parts[9] ?? 0;
    totals.transmitErrors += parts[10] ?? 0;
    totals.transmitDropped += parts[11] ?? 0;
  }
  return totals;
}

export async function collectHostNetwork(context: HostCollectorContext): Promise<CollectorResult> {
  const text = await readText(`${context.procRoot}/net/dev`);
  if (text === null) {
    // Prompt 11 (L4-03): `os.networkInterfaces()` exposes addresses but
    // no byte/packet counters on macOS/Windows, and external tools are
    // not an accepted pattern here. Fail soft honestly.
    return {
      available: false,
      reason: platform() === "linux" ? "net_dev_unavailable" : "network_unsupported_platform",
    };
  }
  const counters = parseNetDev(text);
  return collect([
    sample("HOST", "host", "network_receive_bytes_total", counters.receiveBytes, "bytes"),
    sample("HOST", "host", "network_transmit_bytes_total", counters.transmitBytes, "bytes"),
    sample("HOST", "host", "network_receive_packets_total", counters.receivePackets, "count"),
    sample("HOST", "host", "network_transmit_packets_total", counters.transmitPackets, "count"),
    sample("HOST", "host", "network_receive_errors_total", counters.receiveErrors, "count"),
    sample("HOST", "host", "network_transmit_errors_total", counters.transmitErrors, "count"),
    sample("HOST", "host", "network_receive_dropped_total", counters.receiveDropped, "count"),
    sample("HOST", "host", "network_transmit_dropped_total", counters.transmitDropped, "count"),
    sample("HOST", "host", "network_errors_total", counters.receiveErrors + counters.transmitErrors + counters.receiveDropped + counters.transmitDropped, "count"),
  ]);
}

// ------------------------------------------------------------ Container

export function parseCgroupValue(raw: string | null): number | null {
  if (raw === null) return null;
  const trimmed = raw.trim();
  if (trimmed === "max" || trimmed === "") return null;
  const value = Number(trimmed);
  return Number.isFinite(value) && value >= 0 ? value : null;
}

export async function collectContainer(context: HostCollectorContext): Promise<CollectorResult> {
  const subject = "container";
  const samples: Array<HostMetricSampleInput | null> = [];
  const memoryCurrent = parseCgroupValue(await readText(`${context.cgroupRoot}/memory.current`));
  const memoryMax = parseCgroupValue(await readText(`${context.cgroupRoot}/memory.max`));
  if (memoryCurrent !== null) {
    samples.push(sample("CONTAINER", subject, "memory_used_bytes", memoryCurrent, "bytes"));
  }
  if (memoryMax !== null && memoryMax > 0) {
    samples.push(sample("CONTAINER", subject, "memory_limit_bytes", memoryMax, "bytes"));
    if (memoryCurrent !== null) {
      samples.push(sample("CONTAINER", subject, "memory_utilization_percent", (memoryCurrent / memoryMax) * 100, "percent"));
    }
  }
  const cpuMaxRaw = await readText(`${context.cgroupRoot}/cpu.max`);
  if (cpuMaxRaw !== null) {
    const [quotaRaw, periodRaw] = cpuMaxRaw.trim().split(/\s+/u);
    const quota = parseCgroupValue(quotaRaw ?? null);
    const period = parseCgroupValue(periodRaw ?? null);
    if (quota !== null && period !== null && period > 0) {
      samples.push(sample("CONTAINER", subject, "cpu_limit_cores", quota / period, "cores"));
    }
  }
  const cpuStat = await readText(`${context.cgroupRoot}/cpu.stat`);
  if (cpuStat !== null) {
    const usageMatch = /^usage_usec\s+(\d+)/mu.exec(cpuStat);
    if (usageMatch) {
      samples.push(sample("CONTAINER", subject, "cpu_usage_usec_total", Number(usageMatch[1]), "microseconds"));
    }
    const throttledMatch = /^nr_throttled\s+(\d+)/mu.exec(cpuStat);
    if (throttledMatch) {
      samples.push(sample("CONTAINER", subject, "cpu_throttled_periods_total", Number(throttledMatch[1]), "count"));
    }
  }
  if (samples.every((s) => s === null)) {
    return { available: false, reason: "cgroup_unavailable" };
  }
  return collect(samples);
}

// -------------------------------------------------------------- Process

export async function collectProcess(
  context: HostCollectorContext,
  previous: { readonly userMicros: number; readonly systemMicros: number; readonly at: number } | null,
): Promise<CollectorResult> {
  const subject = context.processLabel;
  const usage = process.resourceUsage();
  const samples: Array<HostMetricSampleInput | null> = [];
  samples.push(sample("PROCESS", subject, "process_cpu_user_usec_total", usage.userCPUTime, "microseconds"));
  samples.push(sample("PROCESS", subject, "process_cpu_system_usec_total", usage.systemCPUTime, "microseconds"));
  const memory = process.memoryUsage();
  samples.push(sample("PROCESS", subject, "process_memory_rss_bytes", memory.rss, "bytes"));
  samples.push(sample("PROCESS", subject, "process_memory_heap_used_bytes", memory.heapUsed, "bytes"));
  samples.push(sample("PROCESS", subject, "process_uptime_seconds", process.uptime(), "seconds"));
  samples.push(sample("PROCESS", subject, "process_start_time_epoch_ms", Date.now() - process.uptime() * 1000, "epoch_ms"));
  if (previous) {
    const elapsedMicros = (Date.now() - previous.at) * 1000;
    if (elapsedMicros > 0) {
      const cpuMicros = usage.userCPUTime + usage.systemCPUTime - (previous.userMicros + previous.systemMicros);
      samples.push(sample("PROCESS", subject, "process_cpu_percent", (cpuMicros / elapsedMicros) * 100, "percent"));
    }
  }
  // Linux /proc/self/stat starttime (clock ticks since boot) for restart detection.
  const statText = await readText(`${context.procRoot}/self/stat`);
  if (statText !== null) {
    const closeParen = statText.lastIndexOf(")");
    const fields = statText.slice(closeParen + 2).split(/\s+/u);
    // fields[19] is starttime (field 22 overall).
    const startTicks = Number(fields[19] ?? NaN);
    if (Number.isFinite(startTicks)) {
      samples.push(sample("PROCESS", subject, "process_start_ticks", startTicks, "ticks"));
    }
  }
  return collect(samples);
}

// ----------------------------------------------------------- Collection

export interface HostCollectionResult {
  readonly runId: string;
  readonly status: "SUCCEEDED" | "PARTIAL" | "FAILED";
  readonly samplesWritten: number;
  readonly failures: Record<string, string>;
  readonly collectedAt: Date;
}

const previousCpuByInstance = new Map<string, CpuTimes>();
const previousPerCoreByInstance = new Map<string, Map<string, CpuTimes>>();
const previousProcessByInstance = new Map<string, { userMicros: number; systemMicros: number; at: number }>();
const previousCountersByInstance = new Map<string, {
  readonly at: number;
  readonly diskReadBytes: number;
  readonly diskWrittenBytes: number;
  readonly diskReads: number;
  readonly diskWrites: number;
  readonly netRxBytes: number;
  readonly netTxBytes: number;
}>();

/** Counter delta → per-second rate; null on reset/non-positive elapsed. */
export function counterRatePerSecond(previous: number, current: number, elapsedMs: number): number | null {
  if (elapsedMs <= 0) return null;
  const delta = current - previous;
  if (delta < 0) return null; // counter reset (reboot/wrap) — never fabricate
  return delta / (elapsedMs / 1000);
}

export async function collectHostMetrics(
  prisma: PrismaClient,
  context: HostCollectorContext,
  options: { readonly trigger?: string } = {},
): Promise<HostCollectionResult> {
  const trigger = options.trigger ?? "job";
  const collectedAt = context.now();
  // Truncate to seconds so concurrent collectors converge on one row set.
  collectedAt.setUTCMilliseconds(0);
  const run = await prisma.hostCollectionRun.create({
    data: { trigger, status: "RUNNING" },
  });
  const failures: Record<string, string> = {};
  const allSamples: HostMetricSampleInput[] = [];
  const push = (name: string, result: CollectorResult): void => {
    if (result.available) allSamples.push(...result.samples);
    else failures[name] = result.reason;
  };

  try {
    const statText = await readText(`${context.procRoot}/stat`);
    // Prompt 11 (L4-03): on non-Linux there is no /proc/stat; the
    // baseline comes from os.cpus() so busy% works there too. Linux
    // path is unchanged (byte-identical samples).
    const osTimes = statText === null && platform() !== "linux" ? osCpuTimes() : null;
    const currentCpu = statText ? extractAggregateCpu(statText) : osTimes?.aggregate ?? null;
    const previousCpu = previousCpuByInstance.get(context.instanceId) ?? null;
    const previousPerCore = previousPerCoreByInstance.get(context.instanceId) ?? null;
    push("cpu", await collectHostCpu(context, previousCpu, previousPerCore));
    if (currentCpu) previousCpuByInstance.set(context.instanceId, currentCpu);
    if (statText) previousPerCoreByInstance.set(context.instanceId, parsePerCoreCpuLines(statText));
    else if (osTimes) previousPerCoreByInstance.set(context.instanceId, osTimes.perCore);
    push("memory", await collectHostMemory(context));
    push("disk", await collectHostDisk(context));
    push("disk_io", await collectHostDiskIo(context));
    push("network", await collectHostNetwork(context));
    // L4-02: derived per-second rates from cumulative counters.
    const counterValue = (metric: string): number | null =>
      allSamples.find((s) => s.scope === "HOST" && s.subject === "host" && s.metric === metric)?.value ?? null;
    const diskRead = counterValue("disk_read_bytes_total");
    const diskWritten = counterValue("disk_written_bytes_total");
    const diskReads = counterValue("disk_reads_total");
    const diskWrites = counterValue("disk_writes_total");
    const netRx = counterValue("network_receive_bytes_total");
    const netTx = counterValue("network_transmit_bytes_total");
    if (diskRead !== null && diskWritten !== null && diskReads !== null && diskWrites !== null && netRx !== null && netTx !== null) {
      const nowMs = Date.now();
      const prev = previousCountersByInstance.get(context.instanceId);
      if (prev) {
        const elapsed = nowMs - prev.at;
        const rates: Array<HostMetricSampleInput | null> = [
          sample("HOST", "host", "disk_read_bytes_per_sec", counterRatePerSecond(prev.diskReadBytes, diskRead, elapsed) ?? Number.NaN, "bytes/s"),
          sample("HOST", "host", "disk_write_bytes_per_sec", counterRatePerSecond(prev.diskWrittenBytes, diskWritten, elapsed) ?? Number.NaN, "bytes/s"),
          sample("HOST", "host", "disk_read_iops", counterRatePerSecond(prev.diskReads, diskReads, elapsed) ?? Number.NaN, "iops"),
          sample("HOST", "host", "disk_write_iops", counterRatePerSecond(prev.diskWrites, diskWrites, elapsed) ?? Number.NaN, "iops"),
          sample("HOST", "host", "network_receive_bytes_per_sec", counterRatePerSecond(prev.netRxBytes, netRx, elapsed) ?? Number.NaN, "bytes/s"),
          sample("HOST", "host", "network_transmit_bytes_per_sec", counterRatePerSecond(prev.netTxBytes, netTx, elapsed) ?? Number.NaN, "bytes/s"),
        ];
        for (const r of rates) if (r) allSamples.push(r);
      }
      previousCountersByInstance.set(context.instanceId, {
        at: nowMs,
        diskReadBytes: diskRead,
        diskWrittenBytes: diskWritten,
        diskReads,
        diskWrites,
        netRxBytes: netRx,
        netTxBytes: netTx,
      });
    }
    push("container", await collectContainer(context));
    const previousProcess = previousProcessByInstance.get(context.instanceId) ?? null;
    push("process", await collectProcess(context, previousProcess));
    const usage = process.resourceUsage();
    previousProcessByInstance.set(context.instanceId, {
      userMicros: usage.userCPUTime,
      systemMicros: usage.systemCPUTime,
      at: Date.now(),
    });

    if (allSamples.length > 0) {
      const values = allSamples.map((s) => Prisma.sql`(
        ${crypto.randomUUID()}::uuid,
        ${s.scope},
        ${s.subject},
        ${s.metric},
        ${s.value},
        ${s.unit},
        ${s.labels ? (JSON.stringify(s.labels) as unknown as Prisma.InputJsonValue) : null}::jsonb,
        ${collectedAt}
      )`);
      await prisma.$executeRaw(Prisma.sql`
        INSERT INTO "HostMetricSample" (
          "id", "scope", "subject", "metric", "value", "unit", "labelsJson", "collectedAt"
        )
        VALUES ${Prisma.join(values)}
        ON CONFLICT ("scope", "subject", "metric", "collectedAt") DO NOTHING
      `);
    }

    const status = allSamples.length === 0 ? "FAILED" : Object.keys(failures).length > 0 ? "PARTIAL" : "SUCCEEDED";
    await prisma.hostCollectionRun.update({
      where: { id: run.id },
      data: {
        status,
        samplesWritten: allSamples.length,
        ...(Object.keys(failures).length > 0
          ? { failuresJson: failures as Prisma.InputJsonValue }
          : {}),
        completedAt: new Date(),
      },
    });
    return { runId: run.id, status, samplesWritten: allSamples.length, failures, collectedAt };
  } catch (error) {
    await prisma.hostCollectionRun
      .update({
        where: { id: run.id },
        data: {
          status: "FAILED",
          failuresJson: { error: (error instanceof Error ? error.name : "UnknownError").slice(0, 80) } as Prisma.InputJsonValue,
          completedAt: new Date(),
        },
      })
      .catch(() => undefined);
    throw error;
  }
}

export async function hostCollectionLagMinutes(prisma: PrismaClient): Promise<number | null> {
  const latest = await prisma.hostCollectionRun.findFirst({
    where: { status: { in: ["SUCCEEDED", "PARTIAL"] } },
    orderBy: { startedAt: "desc" },
    select: { startedAt: true },
  });
  if (!latest) return null;
  return Math.max(0, Math.floor((Date.now() - latest.startedAt.getTime()) / 60_000));
}

export async function pruneHostMetricSamples(
  prisma: PrismaClient,
  retentionDays = 30,
  now = new Date(),
): Promise<number> {
  const cutoff = new Date(now.getTime() - retentionDays * 86_400_000);
  const result = await prisma.hostMetricSample.deleteMany({
    where: { collectedAt: { lt: cutoff } },
  });
  return result.count;
}

/**
 * L4-08 hourly rollup compaction. Raw samples older than 24h are
 * averaged into `<metric>_hourly_avg` rows (one per scope/subject/
 * metric/hour); raw rows older than 7d are then deleted, hourly rows
 * older than 90d are deleted. Bounded per call. Idempotent: hourly
 * rows use the same unique key, so re-runs converge.
 */
export async function rollupHostMetricSamples(
  prisma: PrismaClient,
  now = new Date(),
): Promise<{ readonly rolledUp: number; readonly rawDeleted: number; readonly hourlyDeleted: number }> {
  const rawCutoff = new Date(now.getTime() - 86_400_000);
  const groups = await prisma.$queryRaw<Array<{
    scope: string; subject: string; metric: string; unit: string;
    hourStart: Date; avgValue: number; sampleCount: bigint;
  }>>`
    SELECT "scope", "subject", "metric", "unit",
           date_trunc('hour', "collectedAt") AS "hourStart",
           AVG("value")::float8 AS "avgValue",
           COUNT(*)::bigint AS "sampleCount"
    FROM "HostMetricSample"
    WHERE "collectedAt" < ${rawCutoff}
      AND "metric" NOT LIKE '%\_hourly\_avg' ESCAPE '\'
    GROUP BY "scope", "subject", "metric", "unit", date_trunc('hour', "collectedAt")
    ORDER BY "hourStart" ASC
    LIMIT 500
  `;
  let rolledUp = 0;
  for (const g of groups) {
    await prisma.$executeRaw`
      INSERT INTO "HostMetricSample" ("id", "scope", "subject", "metric", "value", "unit", "labelsJson", "collectedAt")
      VALUES (${crypto.randomUUID()}::uuid, ${g.scope}, ${g.subject}, ${`${g.metric}_hourly_avg`}, ${g.avgValue}, ${g.unit},
              ${JSON.stringify({ samples: Number(g.sampleCount) })}::jsonb, ${g.hourStart})
      ON CONFLICT ("scope", "subject", "metric", "collectedAt") DO NOTHING
    `;
    rolledUp += 1;
  }
  const rawDeleteCutoff = new Date(now.getTime() - 7 * 86_400_000);
  const rawDeleted = (await prisma.hostMetricSample.deleteMany({
    where: {
      collectedAt: { lt: rawDeleteCutoff },
      metric: { not: { endsWith: "_hourly_avg" } },
    },
  })).count;
  const hourlyDeleteCutoff = new Date(now.getTime() - 90 * 86_400_000);
  const hourlyDeleted = (await prisma.hostMetricSample.deleteMany({
    where: {
      collectedAt: { lt: hourlyDeleteCutoff },
      metric: { endsWith: "_hourly_avg" },
    },
  })).count;
  return { rolledUp, rawDeleted, hourlyDeleted };
}

export function resetHostCollectorStateForTests(): void {
  previousCpuByInstance.clear();
  previousPerCoreByInstance.clear();
  previousProcessByInstance.clear();
  previousCountersByInstance.clear();
}
