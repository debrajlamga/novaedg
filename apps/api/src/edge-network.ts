import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import type { EdgeNodeStatus } from "./generated/prisma/client.js";

export interface EdgeCredentialInput {
  readonly nodeId: string;
  readonly token: string;
}

export interface EdgeNodeCandidate {
  readonly id: string;
  readonly status: EdgeNodeStatus;
  readonly regionId: string;
  readonly regionCode: string;
  readonly priority: number;
  readonly weight: number;
  readonly lastHeartbeatAt: Date | null;
  readonly drainRequestedAt: Date | null;
  readonly decommissionedAt: Date | null;
}

export interface EdgeRoutingDecision {
  readonly selectedNodeId: string | null;
  readonly selectedRegionId: string | null;
  readonly excludedNodeIds: readonly string[];
  readonly reason: "selected" | "no_healthy_node" | "draining" | "quarantined";
}

export function createEdgeNodeToken(): string {
  return randomBytes(32).toString("base64url");
}

export function hashEdgeNodeToken(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

export function verifyEdgeNodeToken(received: string, storedHash: string): boolean {
  const receivedHash = Buffer.from(hashEdgeNodeToken(received), "hex");
  const stored = Buffer.from(storedHash, "hex");
  return receivedHash.length === stored.length && timingSafeEqual(receivedHash, stored);
}

export function parseEdgeCredentialHeader(header: string | undefined): EdgeCredentialInput | null {
  if (!header?.startsWith("Bearer edge_")) return null;
  const credential = header.slice("Bearer ".length);
  const match = /^edge_([0-9a-f-]{36})\.([A-Za-z0-9_-]{43})$/u.exec(credential);
  if (!match) return null;
  return { nodeId: match[1]!, token: match[2]! };
}

export function createEdgeCredential(nodeId: string): { readonly credential: string; readonly tokenHash: string } {
  const token = createEdgeNodeToken();
  return {
    credential: `edge_${nodeId}.${token}`,
    tokenHash: hashEdgeNodeToken(token),
  };
}

export function edgeNodeIsHealthy(
  node: EdgeNodeCandidate,
  now: Date,
  heartbeatTimeoutMs: number,
): boolean {
  if (
    node.status === "DECOMMISSIONED" ||
    node.status === "QUARANTINED" ||
    node.status === "DRAINING" ||
    node.drainRequestedAt ||
    node.decommissionedAt
  ) {
    return false;
  }
  if (node.status !== "HEALTHY") return false;
  if (!node.lastHeartbeatAt) return false;
  return now.getTime() - node.lastHeartbeatAt.getTime() >= 0 &&
    now.getTime() - node.lastHeartbeatAt.getTime() <= heartbeatTimeoutMs;
}

export function selectWeightedEdgeNode(
  candidates: readonly EdgeNodeCandidate[],
  now: Date,
  heartbeatTimeoutMs: number,
  decisionSeed: string,
): EdgeRoutingDecision {
  const eligible = candidates
    .filter((node) => edgeNodeIsHealthy(node, now, heartbeatTimeoutMs))
    .slice()
    .sort((left, right) =>
      right.priority - left.priority ||
      left.regionCode.localeCompare(right.regionCode) ||
      left.id.localeCompare(right.id));
  const excluded = candidates
    .filter((node) => !edgeNodeIsHealthy(node, now, heartbeatTimeoutMs))
    .map((node) => node.id);
  if (eligible.length === 0) {
    const hasQuarantined = candidates.some((node) => node.status === "QUARANTINED");
    const hasDraining = candidates.some((node) => node.status === "DRAINING");
    return {
      selectedNodeId: null,
      selectedRegionId: null,
      excludedNodeIds: excluded,
      reason: hasQuarantined ? "quarantined" : hasDraining ? "draining" : "no_healthy_node",
    };
  }
  const topPriority = eligible[0]!.priority;
  const priorityCandidates = eligible.filter((node) => node.priority === topPriority);
  const weightedTotal = priorityCandidates.reduce(
    (sum, node) => sum + Math.max(1, Math.min(10_000, node.weight)),
    0,
  );
  const seedHash = createHash("sha256")
    .update(`${decisionSeed}\0${now.toISOString()}`, "utf8")
    .digest();
  const seed = seedHash.readUInt32BE(0) % Math.max(1, weightedTotal);
  let cursor = 0;
  let selected = priorityCandidates[0]!;
  for (const node of priorityCandidates) {
    cursor += Math.max(1, Math.min(10_000, node.weight));
    if (seed < cursor) {
      selected = node;
      break;
    }
  }
  return {
    selectedNodeId: selected.id,
    selectedRegionId: selected.regionId,
    excludedNodeIds: excluded,
    reason: "selected",
  };
}

export function edgeRoutingAuditMetadata(decision: EdgeRoutingDecision): Record<string, string | readonly string[]> {
  return {
    reason: decision.reason,
    selectedNodeId: decision.selectedNodeId ?? "none",
    selectedRegionId: decision.selectedRegionId ?? "none",
    excludedNodeIds: decision.excludedNodeIds,
  };
}
