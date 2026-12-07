import assert from "node:assert/strict";
import { once } from "node:events";
import { AddressInfo } from "node:net";
import test from "node:test";
import { Gauge, Registry } from "@prometheus-io/client";
import {
  closeMetricsServer,
  startMetricsServer,
  type ServiceMetrics,
} from "./metrics.js";

test("metrics endpoint requires its bearer token and emits the registry", async () => {
  const registry = new Registry();
  registry.setDefaultLabels({ service: "test", instance_id: "instance-a" });
  const sample = new Gauge({
    name: "novaedge_test_value",
    help: "Test metric.",
    registers: [registry],
  });
  sample.set(3);
  const metrics: ServiceMetrics = {
    registry,
    observeHttpRequest() {},
  };
  const server = await startMetricsServer(metrics, {
    host: "127.0.0.1",
    port: 0,
    token: "t".repeat(32),
    service: "test",
    instanceId: "instance-a",
  });
  const address = server.address() as AddressInfo;
  const url = `http://127.0.0.1:${address.port}/metrics`;
  try {
    const unauthorized = await fetch(url);
    assert.equal(unauthorized.status, 401);

    const authorized = await fetch(url, {
      headers: { authorization: `Bearer ${"t".repeat(32)}` },
    });
    assert.equal(authorized.status, 200);
    assert.match(await authorized.text(), /novaedge_test_value\{service="test",instance_id="instance-a"\} 3/);

    const notFound = await fetch(`${url}/extra`, {
      headers: { authorization: `Bearer ${"t".repeat(32)}` },
    });
    assert.equal(notFound.status, 404);
  } finally {
    const closed = once(server, "close");
    await closeMetricsServer(server);
    await closed;
  }
});
