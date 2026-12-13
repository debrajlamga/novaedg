import assert from "node:assert/strict";
import test from "node:test";
import {
  createEdgeCredential,
  parseEdgeCredentialHeader,
  selectWeightedEdgeNode,
  verifyEdgeNodeToken,
  type EdgeNodeCandidate,
} from "./edge-network.js";

test("edge node credentials are high entropy and only expose once", () => {
  const issued = createEdgeCredential("00000000-0000-4000-8000-000000000001");
  assert.match(issued.credential, /^edge_[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}$/);
  assert.match(issued.tokenHash, /^[0-9a-f]{64}$/);
  assert.equal(issued.credential.includes(issued.tokenHash), false);
  const parsed = parseEdgeCredentialHeader(`Bearer ${issued.credential}`);
  assert.equal(parsed?.nodeId, "00000000-0000-4000-8000-000000000001");
  assert.equal(parsed ? verifyEdgeNodeToken(parsed.token, issued.tokenHash) : false, true);
  assert.equal(parseEdgeCredentialHeader("Bearer not-an-edge-token"), null);
});

test("weighted regional routing excludes draining, quarantined and stale nodes", () => {
  const now = new Date("2026-12-08T12:00:00.000Z");
  const candidates: EdgeNodeCandidate[] = [
    {
      id: "00000000-0000-4000-8000-000000000001",
      status: "HEALTHY",
      regionId: "10000000-0000-4000-8000-000000000001",
      regionCode: "IN-SOUTH",
      priority: 100,
      weight: 70,
      lastHeartbeatAt: new Date(now.getTime() - 5_000),
      drainRequestedAt: null,
      decommissionedAt: null,
    },
    {
      id: "00000000-0000-4000-8000-000000000002",
      status: "DRAINING",
      regionId: "10000000-0000-4000-8000-000000000001",
      regionCode: "IN-SOUTH",
      priority: 100,
      weight: 30,
      lastHeartbeatAt: now,
      drainRequestedAt: now,
      decommissionedAt: null,
    },
  ];
  const selected = selectWeightedEdgeNode(candidates, now, 60_000, "regional-request-123");
  assert.equal(selected.selectedNodeId, candidates[0]!.id);
  assert.deepEqual(selected.excludedNodeIds, [candidates[1]!.id]);
  assert.equal(selected.reason, "selected");

  const stale = selectWeightedEdgeNode([
    { ...candidates[0]!, lastHeartbeatAt: new Date(now.getTime() - 61_000) },
  ], now, 60_000, "stale-request");
  assert.equal(stale.selectedNodeId, null);
  assert.equal(stale.reason, "no_healthy_node");
});

test("routing is bounded to explicit priority candidates", () => {
  const now = new Date("2026-12-08T12:00:00.000Z");
  const candidates: EdgeNodeCandidate[] = [
    {
      id: "00000000-0000-4000-8000-000000000001",
      status: "HEALTHY",
      regionId: "10000000-0000-4000-8000-000000000001",
      regionCode: "US-EAST",
      priority: 10,
      weight: 999,
      lastHeartbeatAt: now,
      drainRequestedAt: null,
      decommissionedAt: null,
    },
    {
      id: "00000000-0000-4000-8000-000000000002",
      status: "HEALTHY",
      regionId: "10000000-0000-4000-8000-000000000002",
      regionCode: "US-WEST",
      priority: 100,
      weight: 1,
      lastHeartbeatAt: now,
      drainRequestedAt: null,
      decommissionedAt: null,
    },
  ];
  const decision = selectWeightedEdgeNode(candidates, now, 60_000, "priority-test");
  assert.equal(decision.selectedNodeId, candidates[1]!.id);
  assert.equal(decision.excludedNodeIds.length, 0);
});
