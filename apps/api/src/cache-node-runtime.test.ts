import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { createEdgeCredential } from "./edge-network.js";
import { runCacheNodeAgent } from "./cache-node-runtime.js";

test("cache node agent requires a matching identity and verified remote HTTPS", async () => {
  const organizationId = randomUUID();
  const nodeId = randomUUID();
  const issued = createEdgeCredential(nodeId);
  const common = {
    organizationId,
    nodeId,
    credential: issued.credential,
    purgeCache: async () => ({ entriesRemoved: 0, bytesRemoved: 0 }),
    signal: AbortSignal.abort(),
  };
  await assert.rejects(
    runCacheNodeAgent({
      ...common,
      apiBaseUrl: "http://control.example.test",
    }),
    /verified HTTPS/,
  );
  await assert.rejects(
    runCacheNodeAgent({
      ...common,
      nodeId: randomUUID(),
      apiBaseUrl: "https://control.example.test",
    }),
    /does not match/,
  );
  await assert.doesNotReject(
    runCacheNodeAgent({
      ...common,
      apiBaseUrl: "https://control.example.test",
    }),
  );
});
