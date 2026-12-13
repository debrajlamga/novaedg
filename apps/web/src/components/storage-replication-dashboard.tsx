"use client";

import { useCallback, useEffect, useState } from "react";
import { apiJson, apiRequest } from "@/lib/api";

interface StorageNode {
  readonly id: string;
  readonly name: string;
  readonly endpoint: string;
  readonly status: string;
  readonly enabled: boolean;
  readonly lastSeenAt: string | null;
  readonly lastHealthyAt: string | null;
  readonly consecutiveFailures: number;
  readonly capacityBytes: string | null;
  readonly usedBytes: string | null;
  readonly objectCount: string | null;
  readonly capacityObservedAt: string | null;
}

interface RecoveryTask {
  readonly id: string;
  readonly organizationId: string;
  readonly objectId: string;
  readonly generation: number;
  readonly targetNodeId: string;
  readonly kind: string;
  readonly reason: string;
  readonly status: string;
  readonly attemptCount: number;
  readonly lastErrorCode: string | null;
  readonly verifiedAt: string | null;
  readonly createdAt: string;
}

interface HealthEvent {
  readonly id: string;
  readonly nodeId: string;
  readonly previousStatus: string;
  readonly newStatus: string;
  readonly consecutiveFailures: number;
  readonly probeStatus: string;
  readonly createdAt: string;
}

interface ReplicationTask {
  readonly id: string;
  readonly organizationId: string;
  readonly bucketId: string;
  readonly objectId: string;
  readonly operation: string;
  readonly generation: number;
  readonly targetNodeId: string;
  readonly status: string;
  readonly attemptCount: number;
  readonly lastErrorCode: string | null;
  readonly acknowledgedAt: string | null;
  readonly verifiedAt: string | null;
  readonly createdAt: string;
}

function formatDate(value: string | null): string {
  return value ? new Date(value).toLocaleString() : "—";
}

export function StorageReplicationDashboard() {
  const [nodes, setNodes] = useState<StorageNode[]>([]);
  const [tasks, setTasks] = useState<ReplicationTask[]>([]);
  const [recoveryTasks, setRecoveryTasks] = useState<RecoveryTask[]>([]);
  const [healthEvents, setHealthEvents] = useState<HealthEvent[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [nodeData, taskData, recoveryData] = await Promise.all([
        apiRequest<{ nodes: StorageNode[] }>("/platform/storage-replication/nodes"),
        apiRequest<{ tasks: ReplicationTask[] }>("/platform/storage-replication/tasks?limit=100"),
        apiRequest<{ tasks: RecoveryTask[] }>("/platform/storage-replication/recovery-tasks?limit=100"),
      ]);
      setNodes(nodeData.nodes);
      setTasks(taskData.tasks);
      setRecoveryTasks(recoveryData.tasks);
      // Health history for the first registered node (bounded).
      const first = nodeData.nodes[0];
      if (first) {
        const events = await apiRequest<{ events: HealthEvent[] }>(
          `/platform/storage-replication/nodes/${first.id}/health-events?limit=50`,
        );
        setHealthEvents(events.events);
      } else {
        setHealthEvents([]);
      }
    } catch {
      setError("Unable to load replication status. Staff administrator access is required.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const probe = async () => {
    await apiRequest("/platform/storage-replication/nodes/health", apiJson("POST", {}));
    await load();
  };

  const run = async () => {
    await apiRequest("/platform/storage-replication/run", apiJson("POST", { limit: 20 }));
    await load();
  };

  const runRecovery = async () => {
    await apiRequest("/platform/storage-replication/recovery/run", apiJson("POST", { limit: 20 }));
    await load();
  };

  const pending = tasks.filter((t) => ["PENDING", "IN_PROGRESS", "ACKNOWLEDGED"].includes(t.status));
  const verified = tasks.filter((t) => t.status === "VERIFIED");
  const dead = tasks.filter((t) => t.status === "DEAD_LETTER");
  const healthyNodes = nodes.filter((n) => n.status === "HEALTHY");
  const recoveryPending = recoveryTasks.filter((t) => ["PENDING", "IN_PROGRESS"].includes(t.status));
  const recoveryVerified = recoveryTasks.filter((t) => t.status === "VERIFIED");
  const recoveryDead = recoveryTasks.filter((t) => t.status === "DEAD_LETTER");

  return (
    <section>
      <h2>Storage replication</h2>
      <p>
        Registered storage nodes and durable replication tasks. A replica
        is shown as verified only after signed acknowledgement and
        independent read-back verification.
      </p>
      {error && <p className="form-alert" role="alert">{error}</p>}
      <div>
        <button type="button" onClick={() => void probe()} disabled={loading}>
          Probe nodes now
        </button>{" "}
        <button type="button" onClick={() => void run()} disabled={loading}>
          Run due tasks
        </button>{" "}
        <button type="button" onClick={() => void runRecovery()} disabled={loading}>
          Run due recovery
        </button>{" "}
        <button type="button" onClick={() => void load()} disabled={loading}>
          Refresh
        </button>
      </div>
      <dl>
        <div><dt>Registered nodes</dt><dd>{nodes.length}</dd></div>
        <div><dt>Healthy nodes</dt><dd>{healthyNodes.length}</dd></div>
        <div><dt>Pending tasks</dt><dd>{pending.length}</dd></div>
        <div><dt>Verified tasks</dt><dd>{verified.length}</dd></div>
        <div><dt>Dead-letter tasks</dt><dd>{dead.length}</dd></div>
        <div><dt>Pending recovery</dt><dd>{recoveryPending.length}</dd></div>
        <div><dt>Verified recovery</dt><dd>{recoveryVerified.length}</dd></div>
        <div><dt>Dead-letter recovery</dt><dd>{recoveryDead.length}</dd></div>
      </dl>
      <h3>Nodes</h3>
      {nodes.length === 0 ? (
        <p>No storage nodes registered. Customer replication is inactive (single-node).</p>
      ) : (
        <table>
          <thead>
            <tr><th>Name</th><th>Endpoint</th><th>Status</th><th>Enabled</th><th>Last seen</th><th>Last healthy</th><th>Failures</th><th>Capacity</th><th>Used</th><th>Objects</th></tr>
          </thead>
          <tbody>
            {nodes.map((node) => (
              <tr key={node.id}>
                <td>{node.name}</td>
                <td>{node.endpoint}</td>
                <td>{node.status}</td>
                <td>{node.enabled ? "Yes" : "No"}</td>
                <td>{formatDate(node.lastSeenAt)}</td>
                <td>{formatDate(node.lastHealthyAt)}</td>
                <td>{node.consecutiveFailures}</td>
                <td>{node.capacityBytes ?? "—"}</td>
                <td>{node.usedBytes ?? "—"}</td>
                <td>{node.objectCount ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h3>Node health history</h3>
      {healthEvents.length === 0 ? (
        <p>No health transitions recorded.</p>
      ) : (
        <table>
          <thead>
            <tr><th>Previous</th><th>New</th><th>Consecutive failures</th><th>Probe</th><th>At</th></tr>
          </thead>
          <tbody>
            {healthEvents.map((event) => (
              <tr key={event.id}>
                <td>{event.previousStatus}</td>
                <td>{event.newStatus}</td>
                <td>{event.consecutiveFailures}</td>
                <td>{event.probeStatus}</td>
                <td>{formatDate(event.createdAt)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h3>Recovery tasks</h3>
      {recoveryTasks.length === 0 ? (
        <p>No recovery tasks recorded.</p>
      ) : (
        <table>
          <thead>
            <tr><th>Kind</th><th>Reason</th><th>Generation</th><th>Status</th><th>Attempts</th><th>Last error</th><th>Verified</th><th>Created</th></tr>
          </thead>
          <tbody>
            {recoveryTasks.map((task) => (
              <tr key={task.id}>
                <td>{task.kind}</td>
                <td>{task.reason}</td>
                <td>{task.generation}</td>
                <td>{task.status}</td>
                <td>{task.attemptCount}</td>
                <td>{task.lastErrorCode ?? "—"}</td>
                <td>{formatDate(task.verifiedAt)}</td>
                <td>{formatDate(task.createdAt)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h3>Replication tasks</h3>
      {tasks.length === 0 ? (
        <p>No replication tasks recorded.</p>
      ) : (
        <table>
          <thead>
            <tr><th>Operation</th><th>Generation</th><th>Status</th><th>Attempts</th><th>Last error</th><th>Acknowledged</th><th>Verified</th><th>Created</th></tr>
          </thead>
          <tbody>
            {tasks.map((task) => (
              <tr key={task.id}>
                <td>{task.operation}</td>
                <td>{task.generation}</td>
                <td>{task.status}</td>
                <td>{task.attemptCount}</td>
                <td>{task.lastErrorCode ?? "—"}</td>
                <td>{formatDate(task.acknowledgedAt)}</td>
                <td>{formatDate(task.verifiedAt)}</td>
                <td>{formatDate(task.createdAt)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
