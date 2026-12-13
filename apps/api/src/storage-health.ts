import { readdir, statfs } from "node:fs/promises";
import { join } from "node:path";
import type { PrismaClient } from "./generated/prisma/client.js";
import { Prisma } from "./generated/prisma/client.js";
import type { CustomerStorageService } from "./customer-storage.js";
import { ObjectStoreError } from "./native-object-store.js";

/**
 * Phase 6 Step 5 — native storage health monitoring and integrity scanning.
 *
 * Health collection measures availability, capacity, DB↔native
 * consistency, multipart/versioning state, and replication status from
 * real sources. The integrity scanner verifies DB object rows against
 * native metadata + SHA-256 bodies in bounded, resumable batches
 * (cursor persisted per scan). Scans are read-only: findings are
 * recorded, never auto-repaired. Customer bucket replication is NOT
 * wired (Phase 5 R-01) — replication status reports that honestly.
 *
 * Final-product pass (L5-03): scans also verify superseded generations
 * (isLatest=false, deletedAt=null) whose native bodies remain STORED
 * and rollback-able. Tombstoned generations (deletedAt set) are
 * counted separately and never body-verified: deleteObject tombstones
 * the native object, so a STORED body there would be a finding, not
 * content to hash. Findings for non-latest rows carry a
 * "superseded generation" detail suffix.
 */

export interface StorageHealthContext {
  readonly prisma: PrismaClient;
  readonly storage: CustomerStorageService | null;
  readonly storageDirectory: string | null;
  readonly storageMaximumBytes: number;
}

export interface StorageHealthResult {
  readonly snapshotId: string;
  readonly available: boolean;
  readonly utilizationPercent: number | null;
  readonly corruptObjectCount: number;
  readonly missingObjectCount: number;
  readonly metadataMismatchCount: number;
  readonly interruptedMultipartCount: number;
  readonly replicationStatus: string;
  readonly failures: Record<string, string>;
}

export const CUSTOMER_REPLICATION_STATUS = "NOT_WIRED_SINGLE_NODE" as const;

export async function customerReplicationStatus(prisma: PrismaClient): Promise<string> {
  const nodes = await prisma.storageNode.count({ where: { enabled: true } });
  if (nodes === 0) return CUSTOMER_REPLICATION_STATUS;
  const pending = await prisma.storageReplicationTask.count({
    where: { status: { in: ["PENDING", "IN_PROGRESS", "ACKNOWLEDGED"] } },
  });
  const dead = await prisma.storageReplicationTask.count({ where: { status: "DEAD_LETTER" } });
  if (dead > 0) return "REPLICATION_DEGRADED";
  if (pending > 0) return "REPLICATION_IN_PROGRESS";
  return "REPLICATION_ACTIVE";
}

const staleMultipartMs = 24 * 3_600_000;

export async function collectStorageHealth(
  context: StorageHealthContext,
  options: { readonly trigger?: string; readonly now?: Date } = {},
): Promise<StorageHealthResult> {
  const trigger = options.trigger ?? "job";
  const now = options.now ?? new Date();
  const failures: Record<string, string> = {};
  let available = false;
  let initialized = false;
  let usedBytes = 0n;
  let maximumBytes = BigInt(context.storageMaximumBytes);
  let objectCount = 0n;
  let corruptObjectCount = 0n;
  let readLatencyMs: number | null = null;
  let writeLatencyMs: number | null = null;

  if (!context.storage) {
    failures.availability = "storage_not_configured";
  } else {
    try {
      const started = performance.now();
      const stats = await context.storage.store.statistics();
      readLatencyMs = performance.now() - started;
      usedBytes = BigInt(stats.usedBytes);
      objectCount = BigInt(stats.objectCount);
      corruptObjectCount = BigInt(stats.corruptObjectCount);
      maximumBytes = BigInt(context.storage.store.maximumBytes);
      available = true;
      initialized = true;
    } catch (error) {
      failures.availability = (error instanceof Error ? error.name : "UnknownError").slice(0, 80);
    }
    // Write-path probe: directory accessibility via statfs (no writes).
    if (context.storageDirectory) {
      try {
        const started = performance.now();
        await statfs(context.storageDirectory);
        writeLatencyMs = performance.now() - started;
      } catch {
        failures.filesystem = "filesystem_inaccessible";
        available = false;
      }
    }
  }

  const utilizationPercent =
    available && maximumBytes > 0n
      ? Number((usedBytes * 1_000_000n) / maximumBytes) / 10_000
      : null;

  // Missing/mismatch counts derive from the latest completed integrity
  // scan when one exists (authoritative DB↔native comparison); before
  // the first scan, fall back to the structural empty-nativeObjectId
  // count and zero mismatches rather than fabricating scan results.
  const latestScan = await context.prisma.storageIntegrityScan.findFirst({
    where: { status: "COMPLETED", completedAt: { not: null } },
    orderBy: { completedAt: "desc" },
    select: { missingCount: true, metadataMismatchCount: true },
  });
  const [dbAggregate, structuralMissingCount, interrupted, stale, versionInconsistent] =
    await Promise.all([
      context.prisma.storageObject.aggregate({
        where: { deletedAt: null },
        _count: { _all: true },
        _sum: { sizeBytes: true },
      }),
      context.prisma.storageObject.count({
        where: { deletedAt: null, nativeObjectId: "" },
      }),
      context.prisma.storageMultipartUpload.count({ where: { status: "INITIATED" } }),
      context.prisma.storageMultipartUpload.count({
        where: { status: "INITIATED", createdAt: { lt: new Date(now.getTime() - staleMultipartMs) } },
      }),
      countVersionInconsistencies(context.prisma),
    ]);
  const missingCount = latestScan ? latestScan.missingCount : structuralMissingCount;
  const mismatchCount = latestScan ? latestScan.metadataMismatchCount : 0;

  const snapshot = await context.prisma.storageHealthSnapshot.create({
    data: {
      trigger,
      available,
      initialized,
      usedBytes,
      maximumBytes,
      utilizationPercent,
      objectCount,
      corruptObjectCount,
      dbObjectCount: BigInt(dbAggregate._count._all),
      dbTotalBytes: dbAggregate._sum.sizeBytes ?? 0n,
      missingObjectCount: BigInt(missingCount),
      metadataMismatchCount: BigInt(mismatchCount),
      interruptedMultipartCount: BigInt(interrupted),
      staleMultipartCount: BigInt(stale),
      versionInconsistentCount: BigInt(versionInconsistent),
      replicationStatus: await customerReplicationStatus(context.prisma),
      readLatencyMs,
      writeLatencyMs,
      readFailureCount: available ? 0n : 1n,
      writeFailureCount: failures.filesystem ? 1n : 0n,
      ...(Object.keys(failures).length > 0
        ? { failuresJson: failures as Prisma.InputJsonValue }
        : {}),
      collectedAt: now,
    },
  });

  return {
    snapshotId: snapshot.id,
    available,
    utilizationPercent,
    corruptObjectCount: Number(corruptObjectCount),
    missingObjectCount: missingCount,
    metadataMismatchCount: mismatchCount,
    interruptedMultipartCount: interrupted,
    replicationStatus: await customerReplicationStatus(context.prisma),
    failures,
  };
}

async function countVersionInconsistencies(prisma: PrismaClient): Promise<number> {
  const rows = await prisma.$queryRaw<Array<{ total: bigint }>>`
    SELECT COUNT(*)::bigint AS total FROM (
      SELECT "bucketId", "key",
        COUNT(*) FILTER (WHERE "isLatest" AND "deletedAt" IS NULL) AS latest_count
      FROM "StorageObject"
      GROUP BY "bucketId", "key"
      HAVING COUNT(*) FILTER (WHERE "isLatest" AND "deletedAt" IS NULL) != 1
         AND COUNT(*) FILTER (WHERE "deletedAt" IS NULL) > 0
    ) inconsistent`;
  return Number(rows[0]?.total ?? 0n);
}

export async function storageHealthLagMinutes(prisma: PrismaClient): Promise<number | null> {
  const latest = await prisma.storageHealthSnapshot.findFirst({
    orderBy: { collectedAt: "desc" },
    select: { collectedAt: true },
  });
  if (!latest) return null;
  return Math.max(0, Math.floor((Date.now() - latest.collectedAt.getTime()) / 60_000));
}

// ---------------------------------------------------------- integrity scan

export type IntegrityFindingKind =
  | "CORRUPT_BODY"
  | "MISSING_BODY"
  | "METADATA_MISMATCH"
  | "SIZE_MISMATCH"
  | "SCAN_ERROR"
  | "ORPHAN_BODY";

export interface IntegrityScanResult {
  readonly scanId: string;
  readonly status: string;
  readonly scannedCount: number;
  readonly verifiedCount: number;
  readonly corruptCount: number;
  readonly missingCount: number;
  readonly metadataMismatchCount: number;
  readonly orphanCount: number;
  readonly errorCount: number;
  readonly supersededScannedCount: number;
  readonly supersededVerifiedCount: number;
  readonly tombstonedCount: number;
  readonly completed: boolean;
}

const ORPHAN_WALK_LIMIT = 10_000;
const ORPHAN_OBJECT_ID_SENTINEL = "00000000-0000-0000-0000-000000000000";

export async function startIntegrityScan(
  prisma: PrismaClient,
  options: { readonly trigger?: string; readonly batchSize?: number } = {},
): Promise<string> {
  const scan = await prisma.storageIntegrityScan.create({
    data: {
      trigger: options.trigger ?? "manual",
      status: "RUNNING",
      batchSize: Math.min(1000, Math.max(1, options.batchSize ?? 100)),
    },
  });
  return scan.id;
}

export async function runIntegrityScanBatch(
  context: StorageHealthContext,
  scanId: string,
  options: { readonly maxBatches?: number } = {},
): Promise<IntegrityScanResult> {
  const maxBatches = options.maxBatches ?? 10;
  const scan = await context.prisma.storageIntegrityScan.findUnique({ where: { id: scanId } });
  if (!scan) throw new Error("storage_integrity_scan_not_found");
  if (scan.status === "COMPLETED" || scan.status === "FAILED") {
    return {
      scanId,
      status: scan.status,
      scannedCount: scan.scannedCount,
      verifiedCount: scan.verifiedCount,
      corruptCount: scan.corruptCount,
      missingCount: scan.missingCount,
      metadataMismatchCount: scan.metadataMismatchCount,
      orphanCount: scan.orphanCount,
      errorCount: scan.errorCount,
      supersededScannedCount: scan.supersededScannedCount,
      supersededVerifiedCount: scan.supersededVerifiedCount,
      tombstonedCount: scan.tombstonedCount,
      completed: scan.status === "COMPLETED",
    };
  }

  let cursor = scan.cursorObjectId;
  let scanned = scan.scannedCount;
  let verified = scan.verifiedCount;
  let corrupt = scan.corruptCount;
  let missing = scan.missingCount;
  let mismatch = scan.metadataMismatchCount;
  let orphans = scan.orphanCount;
  let errors = scan.errorCount;
  let supersededScanned = scan.supersededScannedCount;
  let supersededVerified = scan.supersededVerifiedCount;
  let tombstoned = scan.tombstonedCount;
  let completed = false;

  for (let batch = 0; batch < maxBatches; batch += 1) {
    const rows = await context.prisma.storageObject.findMany({
      where: {
        deletedAt: null,
        ...(cursor ? { id: { gt: cursor } } : {}),
      },
      orderBy: { id: "asc" },
      take: scan.batchSize,
      select: {
        id: true, organizationId: true, bucketId: true, nativeObjectId: true,
        sizeBytes: true, sha256: true, generation: true, fencingToken: true,
        isLatest: true,
      },
    });
    if (rows.length === 0) {
      completed = true;
      break;
    }
    for (const row of rows) {
      scanned += 1;
      cursor = row.id;
      const generationLabel = row.isLatest ? "" : " (superseded generation)";
      if (!row.isLatest) supersededScanned += 1;
      if (!context.storage) {
        errors += 1;
        await recordFinding(context.prisma, scanId, row, "SCAN_ERROR", `storage_not_configured${generationLabel}`);
        continue;
      }
      try {
        const metadata = await context.storage.store.verify(
          row.organizationId,
          row.bucketId,
          row.nativeObjectId,
        );
        if (
          metadata.bodySha256 !== row.sha256 ||
          BigInt(metadata.bodyLength) !== row.sizeBytes ||
          metadata.generation !== row.generation ||
          metadata.fencingToken !== row.fencingToken
        ) {
          mismatch += 1;
          await recordFinding(context.prisma, scanId, row, "METADATA_MISMATCH", `native metadata differs from database row${generationLabel}`);
        } else {
          verified += 1;
          if (!row.isLatest) supersededVerified += 1;
        }
      } catch (error) {
        const isMissing =
          (error instanceof ObjectStoreError && error.code === "NOT_FOUND") ||
          (error !== null &&
            typeof error === "object" &&
            "code" in error &&
            (error as { code?: unknown }).code === "ENOENT");
        if (isMissing) {
          missing += 1;
          await recordFinding(context.prisma, scanId, row, "MISSING_BODY", `native object not found${generationLabel}`);
        } else if (error instanceof ObjectStoreError && error.code === "INTEGRITY_ERROR") {
          corrupt += 1;
          await recordFinding(context.prisma, scanId, row, "CORRUPT_BODY", `sha256 or size verification failed${generationLabel}`);
        } else {
          errors += 1;
          await recordFinding(
            context.prisma,
            scanId,
            row,
            "SCAN_ERROR",
            `${(error instanceof Error ? error.name : "UnknownError").slice(0, 60)}${generationLabel}`,
          );
        }
      }
    }
    await context.prisma.storageIntegrityScan.update({
      where: { id: scanId },
      data: {
        cursorObjectId: cursor,
        scannedCount: scanned,
        verifiedCount: verified,
        corruptCount: corrupt,
        missingCount: missing,
        metadataMismatchCount: mismatch,
        orphanCount: orphans,
        errorCount: errors,
        supersededScannedCount: supersededScanned,
        supersededVerifiedCount: supersededVerified,
        tombstonedCount: tombstoned,
      },
    });
    if (rows.length < scan.batchSize) {
      completed = true;
      break;
    }
  }

  // L5-03: tombstoned generations are counted at completion (never
  // body-verified — deleteObject tombstones the native object).
  if (completed && tombstoned === 0) {
    tombstoned = await context.prisma.storageObject.count({
      where: { deletedAt: { not: null } },
    });
  }

  // L5-02 orphan sweep: once the DB-row pass completes, walk the
  // native tree (bounded) for STORED objects with no DB row.
  if (completed && context.storage) {
    orphans += await detectOrphanBodies(context, scanId);
  }

  const status = completed ? "COMPLETED" : "RUNNING";
  await context.prisma.storageIntegrityScan.update({
    where: { id: scanId },
    data: {
      status,
      cursorObjectId: cursor,
      scannedCount: scanned,
      verifiedCount: verified,
      corruptCount: corrupt,
      missingCount: missing,
      metadataMismatchCount: mismatch,
      orphanCount: orphans,
      errorCount: errors,
      supersededScannedCount: supersededScanned,
      supersededVerifiedCount: supersededVerified,
      tombstonedCount: tombstoned,
      ...(completed ? { completedAt: new Date() } : {}),
    },
  });
  return {
    scanId,
    status,
    scannedCount: scanned,
    verifiedCount: verified,
    corruptCount: corrupt,
    missingCount: missing,
    metadataMismatchCount: mismatch,
    orphanCount: orphans,
    errorCount: errors,
    supersededScannedCount: supersededScanned,
    supersededVerifiedCount: supersededVerified,
    tombstonedCount: tombstoned,
    completed,
  };
}

/**
 * Bounded orphan detection (L5-02): enumerate native objects with
 * STORED metadata whose nativeObjectId has no StorageObject row.
 * Read-only — findings are recorded, nothing is deleted. The walk is
 * capped at ORPHAN_WALK_LIMIT metadata files per scan completion.
 */
async function detectOrphanBodies(
  context: StorageHealthContext,
  scanId: string,
): Promise<number> {
  const store = context.storage!.store;
  const root = join(store.directory, "objects");
  const known = new Set(
    (
      await context.prisma.storageObject.findMany({
        select: { nativeObjectId: true },
        take: 1_000_000,
      })
    ).map((r) => r.nativeObjectId),
  );
  let orphans = 0;
  let visited = 0;
  const visit = async (directory: string): Promise<void> => {
    if (visited >= ORPHAN_WALK_LIMIT) return;
    let entries;
    try {
      entries = await readdir(directory, { withFileTypes: true });
    } catch (error) {
      if (
        error !== null &&
        typeof error === "object" &&
        "code" in error &&
        (error as { code?: unknown }).code === "ENOENT"
      ) {
        return;
      }
      throw error;
    }
    for (const entry of entries) {
      if (visited >= ORPHAN_WALK_LIMIT) return;
      if (entry.isSymbolicLink()) continue;
      const path = join(directory, entry.name);
      if (entry.isDirectory()) {
        await visit(path);
        continue;
      }
      if (!entry.isFile() || entry.name !== "current.json") continue;
      visited += 1;
      let metadata;
      try {
        metadata = await store.readMetadataFile(path);
      } catch {
        continue; // corrupt metadata is counted by statistics(), not here
      }
      if (metadata.state !== "STORED") continue;
      if (known.has(metadata.objectId)) continue;
      orphans += 1;
      await recordFinding(
        context.prisma,
        scanId,
        {
          organizationId: metadata.organizationId,
          bucketId: metadata.applicationId,
          id: ORPHAN_OBJECT_ID_SENTINEL,
          nativeObjectId: metadata.objectId,
        },
        "ORPHAN_BODY",
        "native object has no database row",
      );
    }
  };
  await visit(root);
  return orphans;
}

/**
 * L5-08 findings retention: delete findings belonging to scans that
 * completed more than `retentionDays` ago (bounded batches). Scan
 * summary rows are retained as history; only per-object finding rows
 * are pruned.
 */
export async function pruneIntegrityFindings(
  prisma: PrismaClient,
  retentionDays = 90,
  now = new Date(),
): Promise<number> {
  const cutoff = new Date(now.getTime() - retentionDays * 86_400_000);
  const oldScans = await prisma.storageIntegrityScan.findMany({
    where: { status: "COMPLETED", completedAt: { lt: cutoff } },
    select: { id: true },
    take: 100,
  });
  if (oldScans.length === 0) return 0;
  const result = await prisma.storageIntegrityFinding.deleteMany({
    where: { scanId: { in: oldScans.map((s) => s.id) } },
  });
  return result.count;
}

async function recordFinding(
  prisma: PrismaClient,
  scanId: string,
  row: {
    organizationId: string;
    bucketId: string;
    id: string;
    nativeObjectId: string;
  },
  kind: IntegrityFindingKind,
  detail: string,
): Promise<void> {
  await prisma.storageIntegrityFinding.create({
    data: {
      scanId,
      organizationId: row.organizationId,
      bucketId: row.bucketId,
      objectId: row.id,
      nativeObjectId: row.nativeObjectId,
      kind,
      detail: detail.slice(0, 300),
    },
  });
}

export async function runFullIntegrityScan(
  context: StorageHealthContext,
  options: { readonly trigger?: string; readonly batchSize?: number; readonly maxBatches?: number } = {},
): Promise<IntegrityScanResult> {
  const scanId = await startIntegrityScan(context.prisma, options);
  let result = await runIntegrityScanBatch(context, scanId, {
    maxBatches: options.maxBatches ?? 10,
  });
  let guard = 0;
  while (!result.completed && guard < 100) {
    result = await runIntegrityScanBatch(context, scanId, {
      maxBatches: options.maxBatches ?? 10,
    });
    guard += 1;
  }
  return result;
}
