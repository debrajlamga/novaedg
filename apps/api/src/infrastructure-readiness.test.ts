import assert from "node:assert/strict";
import test from "node:test";
import { readConfig } from "./config.js";
import { getInfrastructureReadiness } from "./infrastructure-readiness.js";

const databaseUrl =
  "postgresql://test:test@localhost:5432/novaedge_test";

test("local infrastructure readiness is honest and never reports external services ready", () => {
  const config = readConfig({
    DATABASE_URL: databaseUrl,
    JWT_SECRET: "test-only-secret-that-is-at-least-32-bytes",
  });
  const readiness = getInfrastructureReadiness(config);
  assert.equal(readiness.deploymentEnvironment, "local_development");
  assert.equal(readiness.remoteDeploymentEnabled, false);

  const statuses = new Map(
    readiness.requirements.map((requirement) => [
      requirement.name,
      requirement.status,
    ]),
  );
  assert.equal(statuses.get("vps_deployment"), "MISSING_CONFIGURATION");
  assert.equal(statuses.get("public_dns"), "MISSING_CONFIGURATION");
  assert.equal(statuses.get("domain_ownership"), "BLOCKED");
  assert.equal(statuses.get("tls"), "MISSING_CONFIGURATION");
  assert.equal(statuses.get("authoritative_dns"), "MISSING_CONFIGURATION");
  assert.equal(statuses.get("dnssec"), "BLOCKED");
  assert.equal(statuses.get("production_database"), "MISSING_CONFIGURATION");
  assert.equal(statuses.get("worker_deployment"), "CONFIGURED");
  assert.equal(statuses.get("monitoring"), "MISSING_CONFIGURATION");
  assert.equal(statuses.get("backups"), "MISSING_CONFIGURATION");
});

test("configured infrastructure values become CONFIGURED but never imply live readiness", () => {
  const config = readConfig({
    DATABASE_URL: "postgresql://test:test@db.internal:5432/novaedge",
    JWT_SECRET: "production-test-secret-that-is-at-least-32-bytes",
    NODE_ENV: "production",
    DEPLOYMENT_ENVIRONMENT: "production",
    DEPLOYMENT_ENABLED: "true",
    REMOTE_DEPLOYMENT_ENABLED: "false",
    VPS_HOST: "203.0.113.10",
    SERVER_PUBLIC_IPV4: "203.0.113.10",
    SSH_PORT: "22",
    DEPLOYMENT_USERNAME: "novaedge",
    DEPLOYMENT_DIRECTORY: "/opt/novaedge",
    PLATFORM_DOMAIN: "console.example.test",
    API_DOMAIN: "api.example.test",
    DASHBOARD_DOMAIN: "console.example.test",
    DNS_PROVIDER: "cloudflare",
    DNS_PROVIDER_CREDENTIAL_REF: "secret://dns/provider",
    AUTHORITATIVE_NAMESERVER_HOSTNAMES: "ns1.example.test,ns2.example.test",
    AUTHORITATIVE_NAMESERVER_IPV4: "203.0.113.53",
    TLS_ENABLED: "true",
    TLS_MODE: "acme",
    TLS_CERTIFICATE_EMAIL: "ops@example.test",
    CERTIFICATE_MASTER_KEY: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    GITHUB_REPOSITORY: "example/novaedge",
    PRODUCTION_DATABASE_ENABLED: "true",
    BACKUP_ENABLED: "true",
    BACKUP_PROVIDER: "encrypted-object-storage",
    BACKUP_RETENTION_DAYS: "30",
    MONITORING_ENABLED: "true",
    MONITORING_PROVIDER: "status-monitor",
    CORS_ORIGINS: "https://console.example.test",
    WEB_URL: "https://console.example.test",
    API_PUBLIC_URL: "https://api.example.test",
  });
  const readiness = getInfrastructureReadiness(config);
  const statuses = new Map(
    readiness.requirements.map((requirement) => [
      requirement.name,
      requirement.status,
    ]),
  );
  assert.equal(statuses.get("vps_deployment"), "CONFIGURED");
  assert.equal(statuses.get("public_dns"), "CONFIGURED");
  assert.equal(statuses.get("tls"), "CONFIGURED");
  assert.equal(statuses.get("authoritative_dns"), "CONFIGURED");
  assert.equal(statuses.get("production_database"), "CONFIGURED");
  assert.equal(statuses.get("worker_deployment"), "CONFIGURED");
  assert.equal(statuses.get("monitoring"), "CONFIGURED");
  assert.equal(statuses.get("backups"), "CONFIGURED");
  assert.equal(statuses.get("domain_ownership"), "BLOCKED");
  assert.equal(statuses.get("dnssec"), "BLOCKED");
});
