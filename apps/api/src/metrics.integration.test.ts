import assert from "node:assert/strict";
import { once } from "node:events";
import { AddressInfo } from "node:net";
import test from "node:test";
import { closeMetricsServer, createServiceMetrics, startMetricsServer } from "./metrics.js";
import { createPrismaClient } from "./database.js";
import { getTestDatabaseUrl, verifyTestDatabaseIdentity } from "./test-database-safety.js";

const metricsToken = "m".repeat(64);

test("Prometheus endpoint collects real database-backed metrics with bounded labels", async () => {
  const databaseUrl = getTestDatabaseUrl();
  const prisma = createPrismaClient(databaseUrl, { max: 2 });
  let server: Awaited<ReturnType<typeof startMetricsServer>> | undefined;

  try {
    await prisma.$connect();
    await verifyTestDatabaseIdentity(prisma, databaseUrl);
    const metrics = createServiceMetrics("api", "m21-metrics-test", prisma, {
      attachmentScannerReady: async () => false,
      authoritativeDnsStatus: () => null,
    });
    for (let index = 0; index < 1_000; index += 1) {
      metrics.observeHttpRequest(
        "UNREGISTERED",
        `/tenant/${index}/${"x".repeat(160)}`,
        600,
        0.001,
      );
    }
    server = await startMetricsServer(metrics, {
      host: "127.0.0.1",
      port: 0,
      token: metricsToken,
      service: "api",
      instanceId: "m21-metrics-test",
    });
    const address = server.address() as AddressInfo;
    const url = `http://127.0.0.1:${address.port}/metrics`;
    const request = () => fetch(url, {
      headers: { authorization: `Bearer ${metricsToken}` },
    });
    const firstScrape = await request();
    assert.equal(firstScrape.status, 200);
    await firstScrape.text();
    const response = await request();
    assert.equal(response.status, 200);
    const body = await response.text();

    assert.match(body, /novaedge_database_ready\{service="api",instance_id="m21-metrics-test"\} 1/);
    assert.match(body, /novaedge_attachment_scanner_ready\{service="api",instance_id="m21-metrics-test"\} 0/);
    assert.match(body, /novaedge_proxy_cache_shared_state\{[^}]*state="objects"[^}]*\} \d+/);
    assert.match(body, /novaedge_proxy_cache_shared_state\{[^}]*state="pending_cleanup"[^}]*\} \d+/);
    assert.match(
      body,
      /novaedge_http_requests_total\{[^}]*method="OTHER"[^}]*route="unmatched"[^}]*status_class="other"[^}]*\} 1000/,
    );
    assert.equal(
      body.split("\n").filter((line) => line.startsWith("novaedge_http_requests_total{")).length,
      1,
      "high-volume unknown request labels should collapse to one series",
    );
    assert.ok(
      body.split("\n").filter((line) => line.startsWith("novaedge_") && !line.startsWith("#")).length < 256,
      "metrics scrape should retain bounded series cardinality",
    );
    for (const collector of [
      "database_connections",
      "database_readiness",
      "queue_jobs",
      "queue_oldest_job",
      "queue_workers",
      "queue_attempts",
      "email_messages",
      "support_tickets",
      "support_sla_events",
      "email_delivery_attempts",
      "proxy_traffic",
      "proxy_origin_health",
      "proxy_cache_purges",
      "proxy_cache_shared",
      "security_events",
      "attachment_scanner",
    ]) {
      assert.match(
        body,
        new RegExp(`novaedge_metrics_collector_success\\{[^}]*collector="${collector}"[^}]*\\} 1`),
        `collector ${collector} should successfully read its real source`,
      );
    }
    assert.doesNotMatch(body, /organizationId|sourceIp|normalizedPath|mxHost/);
    assert.doesNotMatch(body, /novaedge_authoritative_dns_listening/);
  } finally {
    if (server) {
      const closed = once(server, "close");
      await closeMetricsServer(server);
      await closed;
    }
    await prisma.$disconnect();
  }
});
