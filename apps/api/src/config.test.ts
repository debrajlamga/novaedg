import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { readConfig } from "./config.js";

const databaseUrl = "postgresql://test:test@localhost:5432/novaedge_test";
const jwtSecret = "test-only-secret-that-is-at-least-32-bytes";
const baseEnvironment = {
  DATABASE_URL: databaseUrl,
  JWT_SECRET: jwtSecret,
  INSTANCE_ID: "test-instance",
};

test("readConfig applies explicit local-only CORS defaults", () => {
  assert.deepEqual(readConfig(baseEnvironment), {
    host: "127.0.0.1",
    nodeEnv: "development",
    port: 3001,
    instanceId: "test-instance",
    databasePoolMax: 10,
    databasePoolIdleTimeoutMs: 30_000,
    databasePoolConnectionTimeoutMs: 5_000,
    serverDrainDelayMs: 3_000,
    metricsEnabled: false,
    metricsHost: "127.0.0.1",
    metricsPort: 9090,
    metricsToken: null,
    deploymentEnvironment: "local_development",
    deploymentEnabled: false,
    remoteDeploymentEnabled: false,
    vpsHost: null,
    serverPublicIpv4: null,
    serverPublicIpv6: null,
    sshPort: null,
    deploymentUsername: null,
    deploymentDirectory: null,
    platformDomain: null,
    apiDomain: null,
    dashboardDomain: null,
    dnsProvider: "none",
    dnsProviderCredentialRef: null,
    authoritativeNameserverHostnames: [],
    authoritativeNameserverIpv4: [],
    authoritativeNameserverIpv6: [],
    tlsEnabled: false,
    tlsMode: "disabled",
    tlsCertificateEmail: null,
    acmeDirectoryUrl: null,
    acmeStagingDirectoryUrl: null,
    tlsEncryptionKeyProvider: null,
    emailEncryptionKeyProvider: null,
    emailVerificationRequired: true,
    emailFromAddress: null,
    smtpSubmissionEnabled: false,
    smtpSubmissionHost: "127.0.0.1",
    smtpSubmissionPort: 1587,
    smtpTlsKeyPath: null,
    smtpTlsCertPath: null,
    smtpMaxMessageBytes: 10 * 1024 * 1024,
    smtpMaxClients: 50,
    smtpConnectionTimeoutMs: 30_000,
    clamAvHost: "127.0.0.1",
    clamAvPort: 3310,
    clamAvTimeoutMs: 10_000,
    supportBootstrapAdminEmails: [],
    githubRepository: null,
    githubDeploymentEnabled: false,
    productionDatabaseEnabled: false,
    backupEnabled: false,
    backupProvider: null,
    backupRetentionDays: null,
    monitoringEnabled: false,
    monitoringProvider: null,
    razorpayEnabled: false,
    razorpayKeyId: null,
    razorpayKeySecretFile: null,
    razorpayWebhookSecretFile: null,
    alertWebhookUrl: null,
    alertWebhookSecret: null,
    authoritativeDnsEnabled: false,
    authoritativeDnsHost: "127.0.0.1",
    authoritativeDnsPort: 15353,
    webUrl: null,
    apiPublicUrl: null,
    domainVerificationBaseUrl: null,
    domainVerificationDnsPort: 53,
    workerEnabled: true,
    workerConcurrency: 4,
    workerPollInterval: 30_000,
    workerMaxRetries: 8,
    queueWorkerConcurrency: 2,
    queuePollIntervalMs: 1_000,
    queueJobLeaseMs: 60_000,
    queueWorkerId: null,
    queueWorkerToken: null,
    proxySyncDirectory: null,
    storageDirectory: null,
    storageMaximumBytes: 1_099_511_627_776,
    storageMaximumObjectBytes: 67_108_864,
    storageMaximumMultipartParts: 1_000,
    storageSignedUrlMaximumTtlSeconds: 86_400,
    storageReplicationCredentials: {},
    storageReplicationSourceNodeId: null,
    storageReplicationTimeoutMs: 10_000,
    storageMultipartReplicationEnabled: true,
    storageIntegrityScanHourUtc: 4,
    storageNodeHealthIntervalMinutes: 5,
    analyticsHourlyRetentionDays: 90,
    analyticsDailyRetentionDays: 400,
    proxyLocalDevelopmentOriginAddresses: [],
    logLevel: "info",
    databaseUrl,
    jwtSecret,
    allowedOrigins: ["http://localhost:3000", "http://127.0.0.1:3000"],
    dnsResolvers: ["9.9.9.9", "149.112.112.112"],
    dnsLookupTimeoutMs: 2_000,
    domainVerificationResolvers: ["9.9.9.9", "1.1.1.1"],
    domainVerificationTtlHours: 24,
    domainVerificationTimeoutMs: 2_000,
    domainMonitorIntervalMs: 300_000,
    dnssecMasterKey: null,
  });
});

test("readConfig resolves database and JWT secrets from protected files", () => {
  const directory = mkdtempSync(join(tmpdir(), "novaedge-config-"));
  const databaseFile = join(directory, "database-url");
  const jwtFile = join(directory, "jwt-secret");
  const dnssecFile = join(directory, "dnssec-master-key");
  const fileDatabaseUrl = "postgresql://file-user:file-password@localhost:5432/novaedge_test";
  const fileJwtSecret = "file-backed-test-secret-that-is-at-least-32-bytes";
  const fileDnssecKey = "a".repeat(64);
  try {
    writeFileSync(databaseFile, `${fileDatabaseUrl}\n`, { mode: 0o600 });
    writeFileSync(jwtFile, `${fileJwtSecret}\n`, { mode: 0o600 });
    writeFileSync(dnssecFile, `${fileDnssecKey}\n`, { mode: 0o600 });
    chmodSync(databaseFile, 0o600);
    chmodSync(jwtFile, 0o600);
    chmodSync(dnssecFile, 0o600);

    const config = readConfig({
      DATABASE_URL_FILE: databaseFile,
      JWT_SECRET_FILE: jwtFile,
      DNSSEC_MASTER_KEY_FILE: dnssecFile,
    });
    assert.equal(config.databaseUrl, fileDatabaseUrl);
    assert.equal(config.jwtSecret, fileJwtSecret);
    assert.equal(config.dnssecMasterKey, fileDnssecKey);
    assert.throws(
      () => readConfig({
        ...baseEnvironment,
        DATABASE_URL_FILE: databaseFile,
      }),
      /Configure only one of DATABASE_URL and DATABASE_URL_FILE/,
    );
    writeFileSync(jwtFile, "short", { mode: 0o600 });
    assert.throws(
      () => readConfig({
        DATABASE_URL_FILE: databaseFile,
        JWT_SECRET_FILE: jwtFile,
      }),
      /Invalid environment configuration: JWT_SECRET/,
    );
    assert.throws(
      () => readConfig({
        DATABASE_URL: databaseUrl,
        JWT_SECRET_FILE: join(directory, "missing-secret"),
      }),
      /JWT_SECRET_FILE could not be read/,
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("readConfig rejects empty and malformed file-backed secrets without echoing values", () => {
  const directory = mkdtempSync(join(tmpdir(), "novaedge-config-invalid-secret-"));
  const databaseFile = join(directory, "database-url");
  const jwtFile = join(directory, "jwt-secret");
  const environment = { INSTANCE_ID: baseEnvironment.INSTANCE_ID };
  try {
    writeFileSync(databaseFile, "", { mode: 0o600 });
    writeFileSync(jwtFile, "synthetic-test-secret-that-is-long-enough", { mode: 0o600 });
    assert.throws(
      () => readConfig({
        ...environment,
        DATABASE_URL_FILE: databaseFile,
        JWT_SECRET_FILE: jwtFile,
      }),
      /DATABASE_URL_FILE must contain a value/,
    );

    writeFileSync(databaseFile, "synthetic-not-a-database-url", { mode: 0o600 });
    assert.throws(
      () => readConfig({
        ...environment,
        DATABASE_URL_FILE: databaseFile,
        JWT_SECRET_FILE: jwtFile,
      }),
      /Invalid environment configuration: DATABASE_URL/,
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("queue worker identity and token are required together and validated", () => {
  assert.throws(
    () => readConfig({ ...baseEnvironment, QUEUE_WORKER_ID: "00000000-0000-4000-8000-000000000001" }),
    /QUEUE_WORKER_ID and QUEUE_WORKER_TOKEN must be configured together/,
  );
  assert.throws(
    () => readConfig({
      ...baseEnvironment,
      QUEUE_WORKER_ID: "00000000-0000-4000-8000-000000000001",
      QUEUE_WORKER_TOKEN: "too-short",
    }),
    /Invalid environment configuration: QUEUE_WORKER_TOKEN/,
  );
  assert.equal(
    readConfig({
      ...baseEnvironment,
      QUEUE_WORKER_ID: "00000000-0000-4000-8000-000000000001",
      QUEUE_WORKER_TOKEN: "A".repeat(43),
    }).queueWorkerId,
    "00000000-0000-4000-8000-000000000001",
  );
});

test("readConfig accepts configured values and explicit production origins", () => {
  assert.deepEqual(
    readConfig({
      ...baseEnvironment,
      HOST: "0.0.0.0",
      NODE_ENV: "production",
      DEPLOYMENT_ENVIRONMENT: "production",
      PORT: "8080",
      CORS_ORIGINS: "https://console.example.com",
      WEB_URL: "https://console.example.com",
      API_PUBLIC_URL: "https://api.example.com",
      DNS_RESOLVERS: "1.1.1.1,2606:4700:4700::1111",
      DNS_LOOKUP_TIMEOUT_MS: "500",
      DOMAIN_VERIFICATION_RESOLVERS: "8.8.8.8,1.0.0.1",
      DOMAIN_MONITOR_INTERVAL_MS: "600000",
    }),
    {
      host: "0.0.0.0",
      nodeEnv: "production",
      port: 8080,
      instanceId: "test-instance",
      databasePoolMax: 10,
      databasePoolIdleTimeoutMs: 30_000,
      databasePoolConnectionTimeoutMs: 5_000,
      serverDrainDelayMs: 3_000,
      metricsEnabled: false,
      metricsHost: "127.0.0.1",
      metricsPort: 9090,
      metricsToken: null,
      deploymentEnvironment: "production",
      deploymentEnabled: false,
      remoteDeploymentEnabled: false,
      vpsHost: null,
      serverPublicIpv4: null,
      serverPublicIpv6: null,
      sshPort: null,
      deploymentUsername: null,
      deploymentDirectory: null,
      platformDomain: null,
      apiDomain: null,
      dashboardDomain: null,
      dnsProvider: "none",
      dnsProviderCredentialRef: null,
      authoritativeNameserverHostnames: [],
      authoritativeNameserverIpv4: [],
      authoritativeNameserverIpv6: [],
      tlsEnabled: false,
      tlsMode: "disabled",
      tlsCertificateEmail: null,
      acmeDirectoryUrl: null,
      acmeStagingDirectoryUrl: null,
      tlsEncryptionKeyProvider: null,
      emailEncryptionKeyProvider: null,
      emailVerificationRequired: true,
      emailFromAddress: null,
      smtpSubmissionEnabled: false,
      smtpSubmissionHost: "127.0.0.1",
      smtpSubmissionPort: 1587,
      smtpTlsKeyPath: null,
      smtpTlsCertPath: null,
      smtpMaxMessageBytes: 10 * 1024 * 1024,
      smtpMaxClients: 50,
      smtpConnectionTimeoutMs: 30_000,
      clamAvHost: "127.0.0.1",
      clamAvPort: 3310,
      clamAvTimeoutMs: 10_000,
      supportBootstrapAdminEmails: [],
      githubRepository: null,
      githubDeploymentEnabled: false,
      productionDatabaseEnabled: false,
      backupEnabled: false,
      backupProvider: null,
      backupRetentionDays: null,
      monitoringEnabled: false,
      monitoringProvider: null,
      razorpayEnabled: false,
      razorpayKeyId: null,
      razorpayKeySecretFile: null,
      razorpayWebhookSecretFile: null,
    alertWebhookUrl: null,
    alertWebhookSecret: null,
      authoritativeDnsEnabled: false,
      authoritativeDnsHost: "127.0.0.1",
      authoritativeDnsPort: 15353,
      webUrl: "https://console.example.com",
      apiPublicUrl: "https://api.example.com",
      domainVerificationBaseUrl: null,
    domainVerificationDnsPort: 53,
      workerEnabled: true,
      workerConcurrency: 4,
      workerPollInterval: 30_000,
      workerMaxRetries: 8,
      queueWorkerConcurrency: 2,
      queuePollIntervalMs: 1_000,
      queueJobLeaseMs: 60_000,
      queueWorkerId: null,
      queueWorkerToken: null,
      proxySyncDirectory: null,
      storageDirectory: null,
      storageMaximumBytes: 1_099_511_627_776,
      storageMaximumObjectBytes: 67_108_864,
      storageMaximumMultipartParts: 1_000,
      storageSignedUrlMaximumTtlSeconds: 86_400,
    storageReplicationCredentials: {},
    storageReplicationSourceNodeId: null,
    storageReplicationTimeoutMs: 10_000,
    storageMultipartReplicationEnabled: true,
    storageIntegrityScanHourUtc: 4,
    storageNodeHealthIntervalMinutes: 5,
    analyticsHourlyRetentionDays: 90,
    analyticsDailyRetentionDays: 400,
      proxyLocalDevelopmentOriginAddresses: [],
      logLevel: "info",
      databaseUrl,
      jwtSecret,
      allowedOrigins: ["https://console.example.com"],
      dnsResolvers: ["1.1.1.1", "2606:4700:4700::1111"],
      dnsLookupTimeoutMs: 500,
      domainVerificationResolvers: ["8.8.8.8", "1.0.0.1"],
      domainVerificationTtlHours: 24,
      domainVerificationTimeoutMs: 2_000,
      domainMonitorIntervalMs: 600_000,
      dnssecMasterKey: null,
    },
  );
});

test("instance identity is generated uniquely and metrics require authentication", () => {
  const withoutInstanceId = {
    DATABASE_URL: databaseUrl,
    JWT_SECRET: jwtSecret,
  };
  assert.notEqual(
    readConfig(withoutInstanceId).instanceId,
    readConfig(withoutInstanceId).instanceId,
  );
  assert.throws(
    () => readConfig({ ...baseEnvironment, METRICS_ENABLED: "true" }),
    /METRICS_TOKEN is required when METRICS_ENABLED=true/,
  );
  assert.equal(
    readConfig({
      ...baseEnvironment,
      METRICS_ENABLED: "true",
      METRICS_TOKEN: "x".repeat(32),
    }).metricsEnabled,
    true,
  );
  assert.throws(
    () => readConfig({ ...baseEnvironment, INSTANCE_ID: "not safe/name" }),
    /Invalid environment configuration: INSTANCE_ID/,
  );
  assert.throws(
    () => readConfig({ ...baseEnvironment, METRICS_TOKEN_FILE: "relative/token" }),
    /METRICS_TOKEN_FILE must be an absolute path/,
  );
});

test("proxy synchronization directory must be an absolute shared path", () => {
  assert.equal(
    readConfig({ ...baseEnvironment, PROXY_SYNC_DIR: "/tmp/novaedge-proxy-sync" })
      .proxySyncDirectory,
    "/tmp/novaedge-proxy-sync",
  );
  assert.throws(
    () => readConfig({ ...baseEnvironment, PROXY_SYNC_DIR: "relative/proxy-sync" }),
    /PROXY_SYNC_DIR/,
  );
});

test("local proxy origins require explicit exact IP allowlist and are unavailable in production", () => {
  assert.deepEqual(
    readConfig({
      ...baseEnvironment,
      PROXY_LOCAL_DEVELOPMENT_ORIGIN_ADDRESSES: "127.0.0.1,::1",
    }).proxyLocalDevelopmentOriginAddresses,
    ["127.0.0.1", "::1"],
  );
  assert.throws(
    () => readConfig({
      ...baseEnvironment,
      NODE_ENV: "production",
      DEPLOYMENT_ENVIRONMENT: "production",
      WEB_URL: "https://console.example.com",
      API_PUBLIC_URL: "https://api.example.com",
      CORS_ORIGINS: "https://console.example.com",
      PROXY_LOCAL_DEVELOPMENT_ORIGIN_ADDRESSES: "127.0.0.1",
    }),
    /disabled in production/,
  );
  for (const value of [
    "localhost",
    "127.0.0.1,127.0.0.1",
    "127.0.0.0/8",
    "192.168.1.1",
  ]) {
    assert.throws(
      () => readConfig({
        ...baseEnvironment,
        PROXY_LOCAL_DEVELOPMENT_ORIGIN_ADDRESSES: value,
      }),
      /must contain unique IP addresses/,
    );
  }
});

test("readConfig rejects hostnames and invalid timeouts for DNS resolvers", () => {
  for (const DNS_RESOLVERS of ["", "resolver.example", "1.1.1.1,1.1.1.1"]) {
    assert.throws(
      () => readConfig({ ...baseEnvironment, DNS_RESOLVERS }),
      /DNS_RESOLVERS must contain unique IP addresses/,
    );
  }
  for (const DNS_LOOKUP_TIMEOUT_MS of ["99", "10001", "1.5", "invalid"]) {
    assert.throws(
      () => readConfig({ ...baseEnvironment, DNS_LOOKUP_TIMEOUT_MS }),
      /Invalid environment configuration: DNS_LOOKUP_TIMEOUT_MS/,
    );
  }
  for (const DOMAIN_VERIFICATION_TTL_HOURS of ["0", "169", "1.5", "invalid"]) {
    assert.throws(
      () => readConfig({ ...baseEnvironment, DOMAIN_VERIFICATION_TTL_HOURS }),
      /Invalid environment configuration: DOMAIN_VERIFICATION_TTL_HOURS/,
    );
  }
  for (const DOMAIN_VERIFICATION_TIMEOUT_MS of ["99", "10001", "1.5", "invalid"]) {
    assert.throws(
      () => readConfig({ ...baseEnvironment, DOMAIN_VERIFICATION_TIMEOUT_MS }),
      /Invalid environment configuration: DOMAIN_VERIFICATION_TIMEOUT_MS/,
    );
  }
});

test("readConfig validates independent verification resolvers and monitoring intervals", () => {
  for (const DOMAIN_VERIFICATION_RESOLVERS of [
    "",
    "resolver.example",
    "1.1.1.1,1.1.1.1",
  ]) {
    assert.throws(
      () =>
        readConfig({
          ...baseEnvironment,
          DOMAIN_VERIFICATION_RESOLVERS,
        }),
      /DOMAIN_VERIFICATION_RESOLVERS/,
    );
  }
  for (const DOMAIN_MONITOR_INTERVAL_MS of ["59999", "86400001", "1.5"]) {
    assert.throws(
      () =>
        readConfig({
          ...baseEnvironment,
          DOMAIN_MONITOR_INTERVAL_MS,
        }),
      /Invalid environment configuration: DOMAIN_MONITOR_INTERVAL_MS/,
    );
  }
});

test("readConfig rejects missing secrets and invalid ports without echoing values", () => {
  assert.throws(() => readConfig({}), /DATABASE_URL, JWT_SECRET/);
  for (const port of ["0", "65536", "1.5", "not-a-port"]) {
    assert.throws(
      () => readConfig({ ...baseEnvironment, PORT: port }),
      /Invalid environment configuration: PORT/,
    );
  }
});

test("readConfig rejects invalid runtime environments and hosts", () => {
  assert.throws(
    () => readConfig({ ...baseEnvironment, NODE_ENV: "staging" }),
    /Invalid environment configuration: NODE_ENV/,
  );
  assert.throws(
    () => readConfig({ ...baseEnvironment, HOST: " " }),
    /Invalid environment configuration: HOST/,
  );
});

test("production CORS requires explicit HTTPS origins and rejects wildcards", () => {
  assert.throws(
    () => readConfig({
      ...baseEnvironment,
      NODE_ENV: "production",
      DEPLOYMENT_ENVIRONMENT: "production",
    }),
    /CORS_ORIGINS must be configured in production/,
  );
  assert.throws(
    () =>
      readConfig({
        ...baseEnvironment,
        NODE_ENV: "production",
        DEPLOYMENT_ENVIRONMENT: "production",
        CORS_ORIGINS: "*",
        WEB_URL: "https://console.example.com",
        API_PUBLIC_URL: "https://api.example.com",
      }),
    /CORS_ORIGINS must contain explicit origins/,
  );
  assert.throws(
    () =>
      readConfig({
        ...baseEnvironment,
        NODE_ENV: "production",
        DEPLOYMENT_ENVIRONMENT: "production",
        CORS_ORIGINS: "http://console.example.com",
        WEB_URL: "https://console.example.com",
        API_PUBLIC_URL: "https://api.example.com",
      }),
    /CORS_ORIGINS must contain explicit origins/,
  );
});
