import { isIP } from "node:net";
import { isAbsolute } from "node:path";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { z } from "zod";
import {
  createTlsEncryptionKeyProvider,
  type TlsEncryptionKeyProvider,
} from "./tls-crypto.js";

const environmentSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  DEPLOYMENT_ENVIRONMENT: z.enum(["local_development","test","staging","production"]).default("local_development"),
  DEPLOYMENT_ENABLED: z.enum(["true","false"]).default("false"),
  REMOTE_DEPLOYMENT_ENABLED: z.enum(["true","false"]).default("false"),
  VPS_HOST: z.string().trim().optional(),
  SERVER_PUBLIC_IPV4: z.string().trim().optional(),
  SERVER_PUBLIC_IPV6: z.string().trim().optional(),
  SSH_PORT: z.coerce.number().int().min(1).max(65535).optional(),
  DEPLOYMENT_USERNAME: z.string().trim().optional(),
  DEPLOYMENT_DIRECTORY: z.string().trim().optional(),
  PLATFORM_DOMAIN: z.string().trim().optional(),
  API_DOMAIN: z.string().trim().optional(),
  DASHBOARD_DOMAIN: z.string().trim().optional(),
  DNS_PROVIDER: z.enum(["none","cloudflare","route53","digitalocean","other"]).default("none"),
  DNS_PROVIDER_CREDENTIAL_REF: z.string().trim().optional(),
  AUTHORITATIVE_NAMESERVER_HOSTNAMES: z.string().trim().optional(),
  AUTHORITATIVE_NAMESERVER_IPV4: z.string().trim().optional(),
  AUTHORITATIVE_NAMESERVER_IPV6: z.string().trim().optional(),
  TLS_ENABLED: z.enum(["true","false"]).default("false"),
  TLS_MODE: z.enum(["disabled","acme","manual","provider"]).default("disabled"),
  TLS_CERTIFICATE_EMAIL: z.string().trim().optional(),
  ACME_DIRECTORY_URL: z.url().optional(),
  ACME_STAGING_DIRECTORY_URL: z.url().optional(),
  CERTIFICATE_MASTER_KEY: z.string().trim().optional(),
  CERTIFICATE_KEYRING_JSON: z.string().trim().optional(),
  CERTIFICATE_ACTIVE_KEY_VERSION: z.coerce.number().int().positive().default(1),
  EMAIL_ENCRYPTION_KEYRING_JSON: z.string().trim().optional(),
  EMAIL_ACTIVE_KEY_VERSION: z.coerce.number().int().positive().default(1),
  EMAIL_VERIFICATION_REQUIRED: z.enum(["true", "false"]).default("true"),
  EMAIL_FROM_ADDRESS: z.string().trim().email().optional(),
  SMTP_SUBMISSION_ENABLED: z.enum(["true", "false"]).default("false"),
  SMTP_SUBMISSION_HOST: z.string().trim().min(1).default("127.0.0.1"),
  SMTP_SUBMISSION_PORT: z.coerce.number().int().min(1).max(65535).default(1587),
  SMTP_TLS_KEY_PATH: z.preprocess(
    (value) => value === "" ? undefined : value,
    z.string().trim().refine(isAbsolute, "SMTP_TLS_KEY_PATH must be an absolute path").optional(),
  ),
  SMTP_TLS_CERT_PATH: z.preprocess(
    (value) => value === "" ? undefined : value,
    z.string().trim().refine(isAbsolute, "SMTP_TLS_CERT_PATH must be an absolute path").optional(),
  ),
  SMTP_MAX_MESSAGE_BYTES: z.coerce.number().int().min(1_024).max(25 * 1024 * 1024).default(10 * 1024 * 1024),
  SMTP_MAX_CLIENTS: z.coerce.number().int().min(1).max(500).default(50),
  SMTP_CONNECTION_TIMEOUT_MS: z.coerce.number().int().min(1_000).max(120_000).default(30_000),
  CLAMAV_HOST: z.string().trim().min(1).max(253).default("127.0.0.1"),
  CLAMAV_PORT: z.coerce.number().int().min(1).max(65535).default(3310),
  CLAMAV_TIMEOUT_MS: z.coerce.number().int().min(100).max(30_000).default(10_000),
  SUPPORT_BOOTSTRAP_ADMIN_EMAILS: z.string().trim().default(""),
  GITHUB_REPOSITORY: z.string().trim().optional(),
  GITHUB_DEPLOYMENT_ENABLED: z.enum(["true","false"]).default("false"),
  PRODUCTION_DATABASE_ENABLED: z.enum(["true","false"]).default("false"),
  BACKUP_ENABLED: z.enum(["true","false"]).default("false"),
  BACKUP_PROVIDER: z.string().trim().optional(),
  BACKUP_RETENTION_DAYS: z.coerce.number().int().min(1).max(3650).optional(),
  MONITORING_ENABLED: z.enum(["true","false"]).default("false"),
  MONITORING_PROVIDER: z.string().trim().optional(),
  RAZORPAY_ENABLED: z.enum(["true","false"]).default("false"),
  RAZORPAY_KEY_ID: z.string().trim().min(1).optional(),
  RAZORPAY_KEY_SECRET_FILE: z.preprocess(
    (value) => value === "" ? undefined : value,
    z.string().trim().refine(isAbsolute, "RAZORPAY_KEY_SECRET_FILE must be an absolute path").optional(),
  ),
  RAZORPAY_WEBHOOK_SECRET_FILE: z.preprocess(
    (value) => value === "" ? undefined : value,
    z.string().trim().refine(isAbsolute, "RAZORPAY_WEBHOOK_SECRET_FILE must be an absolute path").optional(),
  ),
  ALERT_WEBHOOK_URL: z.string().trim().max(2048).optional(),
  ALERT_WEBHOOK_SECRET: z.string().trim().min(32).max(512).optional(),
  AUTHORITATIVE_DNS_ENABLED: z.enum(["true","false"]).default("false"),
  AUTHORITATIVE_DNS_HOST: z.string().trim().min(1).default("127.0.0.1"),
  AUTHORITATIVE_DNS_PORT: z.coerce.number().int().min(1).max(65535).default(15353),
  HOST: z.string().trim().min(1).default("127.0.0.1"),
  PORT: z.coerce.number().int().min(1).max(65535).default(3001),
  API_HOST: z.string().trim().min(1).optional(),
  API_PORT: z.coerce.number().int().min(1).max(65535).optional(),
  INSTANCE_ID: z.string().trim().regex(/^[A-Za-z0-9._-]{1,128}$/).optional(),
  DATABASE_POOL_MAX: z.coerce.number().int().min(1).max(100).default(10),
  DATABASE_POOL_IDLE_TIMEOUT_MS: z.coerce.number().int().min(1_000).max(300_000).default(30_000),
  DATABASE_POOL_CONNECTION_TIMEOUT_MS: z.coerce.number().int().min(100).max(120_000).default(5_000),
  SERVER_DRAIN_DELAY_MS: z.coerce.number().int().min(0).max(60_000).default(3_000),
  METRICS_ENABLED: z.enum(["true", "false"]).default("false"),
  METRICS_HOST: z.string().trim().min(1).default("127.0.0.1"),
  METRICS_PORT: z.coerce.number().int().min(1).max(65535).default(9090),
  METRICS_TOKEN: z.string().regex(/^[A-Za-z0-9._~-]{32,256}$/).optional(),
  METRICS_TOKEN_FILE: z.string().trim().optional(),
  WEB_URL: z.url().optional(),
  API_PUBLIC_URL: z.url().optional(),
  DOMAIN_VERIFICATION_BASE_URL: z.url().optional(),
  WORKER_ENABLED: z.enum(["true", "false"]).default("true"),
  WORKER_CONCURRENCY: z.coerce.number().int().min(1).max(100).default(4),
  WORKER_POLL_INTERVAL: z.coerce.number().int().min(1_000).max(3600_000).default(30_000),
  WORKER_MAX_RETRIES: z.coerce.number().int().min(0).max(100).default(8),
  QUEUE_WORKER_CONCURRENCY: z.coerce.number().int().min(1).max(8).default(2),
  QUEUE_POLL_INTERVAL_MS: z.coerce.number().int().min(250).max(30_000).default(1_000),
  QUEUE_JOB_LEASE_MS: z.coerce.number().int().min(5_000).max(300_000).default(60_000),
  QUEUE_WORKER_ID: z.string().uuid().optional(),
  QUEUE_WORKER_TOKEN: z.string().regex(/^[A-Za-z0-9_-]{43}$/).optional(),
  PROXY_SYNC_DIR: z.preprocess(
    (value) => value === "" ? undefined : value,
    z.string().trim().min(1)
      .refine(isAbsolute, "PROXY_SYNC_DIR must be an absolute path")
      .optional(),
  ),
  STORAGE_DIRECTORY: z.preprocess(
    (value) => value === "" ? undefined : value,
    z.string().trim().min(1)
      .refine(isAbsolute, "STORAGE_DIRECTORY must be an absolute path")
      .optional(),
  ),
  STORAGE_MAXIMUM_BYTES: z.coerce.number().int().min(1_024).max(1_099_511_627_776).default(1_099_511_627_776),
  STORAGE_MAXIMUM_OBJECT_BYTES: z.coerce.number().int().min(1_024).max(67_108_864).default(67_108_864),
  STORAGE_MAXIMUM_MULTIPART_PARTS: z.coerce.number().int().min(1).max(10_000).default(1_000),
  STORAGE_SIGNED_URL_MAXIMUM_TTL_SECONDS: z.coerce.number().int().min(60).max(604_800).default(86_400),
  STORAGE_REPLICATION_SOURCE_NODE_ID: z.string().trim().uuid().optional(),
  STORAGE_REPLICATION_CREDENTIALS_JSON: z.string().trim().optional(),
  STORAGE_REPLICATION_TIMEOUT_MS: z.coerce.number().int().min(100).max(120_000).default(10_000),
  STORAGE_MULTIPART_REPLICATION_ENABLED: z.enum(["true", "false"]).default("true"),
  STORAGE_INTEGRITY_SCAN_HOUR_UTC: z.coerce.number().int().min(0).max(23).default(4),
  STORAGE_NODE_HEALTH_INTERVAL_MINUTES: z.coerce.number().int().min(1).max(60).default(5),
  ANALYTICS_HOURLY_RETENTION_DAYS: z.coerce.number().int().min(7).max(3650).default(90),
  ANALYTICS_DAILY_RETENTION_DAYS: z.coerce.number().int().min(30).max(3650).default(400),
  PROXY_LOCAL_DEVELOPMENT_ORIGIN_ADDRESSES: z.string().optional(),
  LOG_LEVEL: z.enum(["fatal","error","warn","info","debug","trace"]).default("info"),
  DATABASE_URL: z
    .url()
    .refine((value) => value.startsWith("postgresql://") || value.startsWith("postgres://")),
  JWT_SECRET: z.string().min(32),
  CORS_ORIGINS: z.string().optional(),
  DNS_RESOLVERS: z.string().optional(),
  DNS_LOOKUP_TIMEOUT_MS: z.coerce.number().int().min(100).max(10_000).default(2_000),
  DOMAIN_VERIFICATION_RESOLVERS: z.string().optional(),
  DOMAIN_VERIFICATION_DNS_PORT: z.coerce.number().int().min(1).max(65535).default(53),
  DOMAIN_VERIFICATION_TTL_HOURS: z.coerce.number().int().min(1).max(168).default(24),
  DOMAIN_VERIFICATION_TIMEOUT_MS: z.coerce.number().int().min(100).max(10_000).default(2_000),
  DOMAIN_MONITOR_INTERVAL_MS: z.coerce.number().int().min(60_000).max(86_400_000).default(300_000),
  DNSSEC_MASTER_KEY: z.string().optional(),
});

export interface AppConfig {
  readonly host: string;
  readonly nodeEnv: "development" | "test" | "production";
  readonly port: number;
  readonly instanceId: string;
  readonly databasePoolMax: number;
  readonly databasePoolIdleTimeoutMs: number;
  readonly databasePoolConnectionTimeoutMs: number;
  readonly serverDrainDelayMs: number;
  readonly metricsEnabled: boolean;
  readonly metricsHost: string;
  readonly metricsPort: number;
  readonly metricsToken: string | null;
  readonly deploymentEnvironment: "local_development"|"test"|"staging"|"production";
  readonly deploymentEnabled: boolean;
  readonly remoteDeploymentEnabled: boolean;
  readonly vpsHost: string | null;
  readonly serverPublicIpv4: string | null;
  readonly serverPublicIpv6: string | null;
  readonly sshPort: number | null;
  readonly deploymentUsername: string | null;
  readonly deploymentDirectory: string | null;
  readonly platformDomain: string | null;
  readonly apiDomain: string | null;
  readonly dashboardDomain: string | null;
  readonly dnsProvider: "none"|"cloudflare"|"route53"|"digitalocean"|"other";
  readonly dnsProviderCredentialRef: string | null;
  readonly authoritativeNameserverHostnames: readonly string[];
  readonly authoritativeNameserverIpv4: readonly string[];
  readonly authoritativeNameserverIpv6: readonly string[];
  readonly tlsEnabled: boolean;
  readonly tlsMode: "disabled"|"acme"|"manual"|"provider";
  readonly tlsCertificateEmail: string | null;
  readonly githubRepository: string | null;
  readonly githubDeploymentEnabled: boolean;
  readonly productionDatabaseEnabled: boolean;
  readonly backupEnabled: boolean;
  readonly backupProvider: string | null;
  readonly backupRetentionDays: number | null;
  readonly monitoringEnabled: boolean;
  readonly monitoringProvider: string | null;
  readonly razorpayEnabled: boolean;
  readonly razorpayKeyId: string | null;
  readonly razorpayKeySecretFile: string | null;
  readonly razorpayWebhookSecretFile: string | null;
  readonly alertWebhookUrl: string | null;
  readonly alertWebhookSecret: string | null;
  readonly authoritativeDnsEnabled: boolean;
  readonly authoritativeDnsHost: string;
  readonly authoritativeDnsPort: number;
  readonly webUrl: string | null;
  readonly apiPublicUrl: string | null;
  readonly domainVerificationBaseUrl: string | null;
  readonly workerEnabled: boolean;
  readonly workerConcurrency: number;
  readonly workerPollInterval: number;
  readonly workerMaxRetries: number;
  readonly queueWorkerConcurrency: number;
  readonly queuePollIntervalMs: number;
  readonly queueJobLeaseMs: number;
  readonly queueWorkerId: string | null;
  readonly queueWorkerToken: string | null;
  readonly proxySyncDirectory: string | null;
  readonly storageDirectory: string | null;
  readonly storageMaximumBytes: number;
  readonly storageMaximumObjectBytes: number;
  readonly storageMaximumMultipartParts: number;
  readonly storageSignedUrlMaximumTtlSeconds: number;
  readonly storageReplicationSourceNodeId: string | null;
  readonly storageReplicationCredentials: Readonly<Record<string, string>>;
  readonly storageReplicationTimeoutMs: number;
  readonly storageMultipartReplicationEnabled: boolean;
  readonly storageIntegrityScanHourUtc: number;
  readonly storageNodeHealthIntervalMinutes: number;
  readonly analyticsHourlyRetentionDays: number;
  readonly analyticsDailyRetentionDays: number;
  readonly proxyLocalDevelopmentOriginAddresses: readonly string[];
  readonly logLevel: "fatal"|"error"|"warn"|"info"|"debug"|"trace";
  readonly databaseUrl: string;
  readonly jwtSecret: string;
  readonly allowedOrigins: readonly string[];
  readonly dnsResolvers: readonly string[];
  readonly dnsLookupTimeoutMs: number;
  readonly domainVerificationResolvers: readonly string[];
  readonly domainVerificationDnsPort: number;
  readonly domainVerificationTtlHours: number;
  readonly domainVerificationTimeoutMs: number;
  readonly domainMonitorIntervalMs: number;
  readonly dnssecMasterKey: string | null;
  readonly acmeDirectoryUrl: string | null;
  readonly acmeStagingDirectoryUrl: string | null;
  readonly tlsEncryptionKeyProvider: TlsEncryptionKeyProvider | null;
  readonly emailEncryptionKeyProvider: TlsEncryptionKeyProvider | null;
  readonly emailVerificationRequired: boolean;
  readonly emailFromAddress: string | null;
  readonly smtpSubmissionEnabled: boolean;
  readonly smtpSubmissionHost: string;
  readonly smtpSubmissionPort: number;
  readonly smtpTlsKeyPath: string | null;
  readonly smtpTlsCertPath: string | null;
  readonly smtpMaxMessageBytes: number;
  readonly smtpMaxClients: number;
  readonly smtpConnectionTimeoutMs: number;
  readonly clamAvHost: string;
  readonly clamAvPort: number;
  readonly clamAvTimeoutMs: number;
  readonly supportBootstrapAdminEmails: readonly string[];
}

function readSecretValue(
  environment: NodeJS.ProcessEnv,
  name: string,
  optional = false,
): string | undefined {
  const directValue = environment[name]?.trim();
  const fileVariable = `${name}_FILE`;
  const filePath = environment[fileVariable]?.trim();
  if (directValue && filePath) {
    throw new Error(`Configure only one of ${name} and ${fileVariable}`);
  }
  if (!filePath) return directValue || undefined;
  if (!isAbsolute(filePath)) {
    throw new Error(`${fileVariable} must be an absolute path`);
  }
  let value: string;
  try {
    value = readFileSync(filePath, "utf8").trim();
  } catch {
    throw new Error(`${fileVariable} could not be read`);
  }
  if (!value) {
    if (optional) return undefined;
    throw new Error(`${fileVariable} must contain a value`);
  }
  return value;
}

function parseStorageReplicationCredentials(
  raw: string | undefined,
): Readonly<Record<string, string>> {
  if (!raw?.trim()) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    throw new Error("STORAGE_REPLICATION_CREDENTIALS_JSON must be valid JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("STORAGE_REPLICATION_CREDENTIALS_JSON must be an object");
  }
  const result: Record<string, string> = {};
  for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
    if (typeof value !== "string" || value.length < 32) {
      throw new Error("Storage replication credentials must be at least 32 characters");
    }
    result[key] = value;
  }
  return result;
}

export function readConfig(
  environment: NodeJS.ProcessEnv = process.env,
): AppConfig {
  const resolvedEnvironment = {
    ...environment,
    DATABASE_URL: readSecretValue(environment, "DATABASE_URL"),
    JWT_SECRET: readSecretValue(environment, "JWT_SECRET"),
    DNSSEC_MASTER_KEY: readSecretValue(environment, "DNSSEC_MASTER_KEY", true),
  };
  const parsed = environmentSchema.safeParse(resolvedEnvironment);
  if (!parsed.success) {
    const invalidFields = [
      ...new Set(parsed.error.issues.map((issue) => issue.path.join("."))),
    ];
    throw new Error(
      `Invalid environment configuration: ${invalidFields.join(", ")}`,
    );
  }

  const {
    NODE_ENV: nodeEnv,
    DATABASE_URL: databaseUrl,
    JWT_SECRET: jwtSecret,
  } = parsed.data;
  if (Boolean(parsed.data.QUEUE_WORKER_ID) !== Boolean(parsed.data.QUEUE_WORKER_TOKEN)) {
    throw new Error("QUEUE_WORKER_ID and QUEUE_WORKER_TOKEN must be configured together");
  }
  if (
    parsed.data.METRICS_TOKEN &&
    parsed.data.METRICS_TOKEN_FILE
  ) {
    throw new Error("Configure only one of METRICS_TOKEN and METRICS_TOKEN_FILE");
  }
  let metricsToken = parsed.data.METRICS_TOKEN ?? null;
  if (parsed.data.METRICS_TOKEN_FILE) {
    if (!isAbsolute(parsed.data.METRICS_TOKEN_FILE)) {
      throw new Error("METRICS_TOKEN_FILE must be an absolute path");
    }
    try {
      metricsToken = readFileSync(parsed.data.METRICS_TOKEN_FILE, "utf8").trim();
    } catch {
      throw new Error("METRICS_TOKEN_FILE could not be read");
    }
    if (!/^[A-Za-z0-9._~-]{32,256}$/.test(metricsToken)) {
      throw new Error("METRICS_TOKEN_FILE must contain a 32-256 character URL-safe token");
    }
  }
  if (parsed.data.METRICS_ENABLED === "true" && !metricsToken) {
    throw new Error("METRICS_TOKEN is required when METRICS_ENABLED=true");
  }
  if (
    parsed.data.RAZORPAY_ENABLED === "true" &&
    (!parsed.data.RAZORPAY_KEY_ID ||
      !parsed.data.RAZORPAY_KEY_SECRET_FILE ||
      !parsed.data.RAZORPAY_WEBHOOK_SECRET_FILE)
  ) {
    throw new Error(
      "RAZORPAY_KEY_ID and protected Razorpay key/webhook secret files are required when RAZORPAY_ENABLED=true",
    );
  }
  if (Boolean(parsed.data.ALERT_WEBHOOK_URL) !== Boolean(parsed.data.ALERT_WEBHOOK_SECRET)) {
    throw new Error("ALERT_WEBHOOK_URL and ALERT_WEBHOOK_SECRET must be configured together");
  }
  if (parsed.data.ALERT_WEBHOOK_URL) {
    let webhookUrl: URL;
    try {
      webhookUrl = new URL(parsed.data.ALERT_WEBHOOK_URL);
    } catch {
      throw new Error("ALERT_WEBHOOK_URL must be a valid URL");
    }
    const localWebhookAllowed = nodeEnv === "test";
    if (
      webhookUrl.username || webhookUrl.password ||
      (webhookUrl.protocol !== "https:" && !(localWebhookAllowed && webhookUrl.protocol === "http:"))
    ) {
      throw new Error("ALERT_WEBHOOK_URL must use HTTPS (HTTP only in test mode)");
    }
  }
  const host = parsed.data.API_HOST ?? parsed.data.HOST;
  const port = parsed.data.API_PORT ?? parsed.data.PORT;
  const rawOrigins =
    parsed.data.CORS_ORIGINS ??
    (nodeEnv === "production"
      ? ""
      : "http://localhost:3000,http://127.0.0.1:3000");

  if (nodeEnv === "production" && rawOrigins.trim().length === 0) {
    throw new Error("CORS_ORIGINS must be configured in production");
  }
  if (nodeEnv === "production" && parsed.data.DEPLOYMENT_ENVIRONMENT !== "production") {
    throw new Error(
      "DEPLOYMENT_ENVIRONMENT must be production when NODE_ENV=production",
    );
  }
  if (nodeEnv === "production" && jwtSecret.includes("replace-with")) {
    throw new Error("JWT_SECRET must be replaced in production");
  }
  if (nodeEnv === "production" && (!parsed.data.WEB_URL || !parsed.data.API_PUBLIC_URL)) {
    throw new Error("WEB_URL and API_PUBLIC_URL must be configured in production");
  }
  if (nodeEnv === "production" && parsed.data.API_PUBLIC_URL?.endsWith("/")) {
    throw new Error("API_PUBLIC_URL must not include a trailing slash");
  }
  if (
    nodeEnv === "production" &&
    parsed.data.DOMAIN_VERIFICATION_BASE_URL &&
    parsed.data.DOMAIN_VERIFICATION_BASE_URL.endsWith("/")
  ) {
    throw new Error("DOMAIN_VERIFICATION_BASE_URL must not include a trailing slash");
  }
  if (nodeEnv === "production") {
    for (const [name, value] of [
      ["WEB_URL", parsed.data.WEB_URL],
      ["API_PUBLIC_URL", parsed.data.API_PUBLIC_URL],
      ["DOMAIN_VERIFICATION_BASE_URL", parsed.data.DOMAIN_VERIFICATION_BASE_URL],
    ] as const) {
      if (value && new URL(value).protocol !== "https:") {
        throw new Error(`${name} must use HTTPS in production`);
      }
    }
    if (
      parsed.data.AUTHORITATIVE_DNS_ENABLED === "true" &&
      parsed.data.DEPLOYMENT_ENVIRONMENT !== "local_development" &&
      parsed.data.DEPLOYMENT_ENVIRONMENT !== "test"
    ) {
      throw new Error(
        "Authoritative DNS can only be enabled locally by default; production requires explicit deployment approval",
      );
    }
    if (
      parsed.data.DNSSEC_MASTER_KEY &&
      !/^(?:[a-f0-9]{64}|[A-Za-z0-9_-]{43})$/.test(parsed.data.DNSSEC_MASTER_KEY)
    ) {
      throw new Error(
        "DNSSEC_MASTER_KEY must be 32 random bytes encoded as 64 hex characters or 43-base64url characters",
      );
    }
    if (
      nodeEnv !== "production" &&
      (parsed.data.DEPLOYMENT_ENABLED === "true" ||
        parsed.data.REMOTE_DEPLOYMENT_ENABLED === "true")
    ) {
      throw new Error(
        "DEPLOYMENT_ENABLED and REMOTE_DEPLOYMENT_ENABLED require production configuration",
      );
    }
    if (
      parsed.data.DEPLOYMENT_ENVIRONMENT === "production" &&
      parsed.data.REMOTE_DEPLOYMENT_ENABLED === "true" &&
      parsed.data.DEPLOYMENT_ENABLED !== "true"
    ) {
      throw new Error("REMOTE_DEPLOYMENT_ENABLED requires DEPLOYMENT_ENABLED");
    }
    if (
      parsed.data.SERVER_PUBLIC_IPV4 &&
      isIP(parsed.data.SERVER_PUBLIC_IPV4) !== 4
    ) {
      throw new Error("SERVER_PUBLIC_IPV4 must be a valid IPv4 address");
    }
    if (
      parsed.data.SERVER_PUBLIC_IPV6 &&
      isIP(parsed.data.SERVER_PUBLIC_IPV6) !== 6
    ) {
      throw new Error("SERVER_PUBLIC_IPV6 must be a valid IPv6 address");
    }
    if (
      parsed.data.DEPLOYMENT_USERNAME &&
      !/^[a-z_][a-z0-9_-]{0,31}$/.test(parsed.data.DEPLOYMENT_USERNAME)
    ) {
      throw new Error("DEPLOYMENT_USERNAME is not valid");
    }
    if (
      parsed.data.DEPLOYMENT_DIRECTORY &&
      !/^\/(?:[^/\\\0]+\/)*[^/\\\0]*$/.test(parsed.data.DEPLOYMENT_DIRECTORY)
    ) {
      throw new Error("DEPLOYMENT_DIRECTORY must be an absolute POSIX path");
    }
  }

  const allowedOrigins = rawOrigins
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean);

  const dnsResolvers = (
    parsed.data.DNS_RESOLVERS ?? "9.9.9.9,149.112.112.112"
  )
    .split(",")
    .map((resolver) => resolver.trim())
    .filter(Boolean);
  if (
    dnsResolvers.length === 0 ||
    dnsResolvers.some((resolver) => isIP(resolver) === 0) ||
    new Set(dnsResolvers).size !== dnsResolvers.length
  ) {
    throw new Error("DNS_RESOLVERS must contain unique IP addresses");
  }
  const domainVerificationResolvers = (
    parsed.data.DOMAIN_VERIFICATION_RESOLVERS ?? "9.9.9.9,1.1.1.1"
  )
    .split(",")
    .map((resolver) => resolver.trim())
    .filter(Boolean);
  if (
    domainVerificationResolvers.length === 0 ||
    domainVerificationResolvers.some((resolver) => isIP(resolver) === 0) ||
    new Set(domainVerificationResolvers).size !== domainVerificationResolvers.length
  ) {
    throw new Error(
      "DOMAIN_VERIFICATION_RESOLVERS must contain unique IP addresses",
    );
  }

  for (const origin of allowedOrigins) {
    if (origin === "*") {
      throw new Error(
        "CORS_ORIGINS must contain explicit origins without paths or credentials",
      );
    }

    let url: URL;
    try {
      url = new URL(origin);
    } catch {
      throw new Error("CORS_ORIGINS must contain valid origins");
    }

    if (
      url.origin !== origin ||
      url.username ||
      url.password ||
      url.pathname !== "/" ||
      url.search ||
      url.hash ||
      (nodeEnv === "production" && url.protocol !== "https:")
    ) {
      throw new Error(
        "CORS_ORIGINS must contain explicit origins without paths or credentials",
      );
    }
  }

  const authoritativeNameserverHostnames = (
    parsed.data.AUTHORITATIVE_NAMESERVER_HOSTNAMES ?? ""
  )
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);
  const authoritativeNameserverIpv4 = (
    parsed.data.AUTHORITATIVE_NAMESERVER_IPV4 ?? ""
  )
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);
  const authoritativeNameserverIpv6 = (
    parsed.data.AUTHORITATIVE_NAMESERVER_IPV6 ?? ""
  )
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);
  if (
    authoritativeNameserverIpv4.some((value) => isIP(value) !== 4) ||
    authoritativeNameserverIpv6.some((value) => isIP(value) !== 6)
  ) {
    throw new Error("Authoritative nameserver IP addresses are invalid");
  }
  const proxyLocalDevelopmentOriginAddresses = (
    parsed.data.PROXY_LOCAL_DEVELOPMENT_ORIGIN_ADDRESSES ?? ""
  )
    .split(",")
    .map((address) => address.trim())
    .filter(Boolean);
  const isLoopbackAddress = (address: string): boolean =>
    address === "::1" ||
    (isIP(address) === 4 && address.startsWith("127."));
  if (
    (nodeEnv === "production" &&
      proxyLocalDevelopmentOriginAddresses.length > 0) ||
    proxyLocalDevelopmentOriginAddresses.some(
      (address) => !isLoopbackAddress(address),
    ) ||
    new Set(proxyLocalDevelopmentOriginAddresses).size !==
      proxyLocalDevelopmentOriginAddresses.length
  ) {
    throw new Error(
      "PROXY_LOCAL_DEVELOPMENT_ORIGIN_ADDRESSES must contain unique IP addresses and is disabled in production",
    );
  }
  const supportBootstrapAdminEmails = parsed.data.SUPPORT_BOOTSTRAP_ADMIN_EMAILS
    .split(",")
    .map((email) => email.trim().toLowerCase())
    .filter(Boolean);
  if (
    supportBootstrapAdminEmails.some((email) => !z.email().safeParse(email).success) ||
    new Set(supportBootstrapAdminEmails).size !== supportBootstrapAdminEmails.length
  ) {
    throw new Error("SUPPORT_BOOTSTRAP_ADMIN_EMAILS must contain unique valid email addresses");
  }
  if (
    parsed.data.TLS_ENABLED === "true" &&
    parsed.data.TLS_MODE === "disabled"
  ) {
    throw new Error("TLS_ENABLED requires a non-disabled TLS_MODE");
  }
  const tlsEncryptionKeyProvider = createTlsEncryptionKeyProvider({
    legacyMasterKey: parsed.data.CERTIFICATE_MASTER_KEY ?? null,
    keyringJson: parsed.data.CERTIFICATE_KEYRING_JSON ?? null,
    activeKeyVersion: parsed.data.CERTIFICATE_ACTIVE_KEY_VERSION,
  });
  const emailEncryptionKeyProvider = createTlsEncryptionKeyProvider({
    keyringJson: parsed.data.EMAIL_ENCRYPTION_KEYRING_JSON ?? null,
    activeKeyVersion: parsed.data.EMAIL_ACTIVE_KEY_VERSION,
  });
  if (
    parsed.data.SMTP_SUBMISSION_ENABLED === "true" &&
    (!parsed.data.SMTP_TLS_KEY_PATH || !parsed.data.SMTP_TLS_CERT_PATH)
  ) {
    throw new Error(
      "SMTP submission requires absolute SMTP_TLS_KEY_PATH and SMTP_TLS_CERT_PATH values",
    );
  }
  if (
    parsed.data.TLS_ENABLED === "true" &&
    parsed.data.TLS_MODE === "acme" &&
    !tlsEncryptionKeyProvider
  ) {
    throw new Error(
      "ACME TLS requires a configured certificate encryption key at startup",
    );
  }
  if (
    parsed.data.GITHUB_DEPLOYMENT_ENABLED === "true" &&
    parsed.data.REMOTE_DEPLOYMENT_ENABLED !== "true"
  ) {
    throw new Error(
      "GITHUB_DEPLOYMENT_ENABLED requires REMOTE_DEPLOYMENT_ENABLED",
    );
  }

  return {
    host,
    nodeEnv,
    port,
    instanceId: parsed.data.INSTANCE_ID ?? randomUUID(),
    databasePoolMax: parsed.data.DATABASE_POOL_MAX,
    databasePoolIdleTimeoutMs: parsed.data.DATABASE_POOL_IDLE_TIMEOUT_MS,
    databasePoolConnectionTimeoutMs: parsed.data.DATABASE_POOL_CONNECTION_TIMEOUT_MS,
    serverDrainDelayMs: parsed.data.SERVER_DRAIN_DELAY_MS,
    metricsEnabled: parsed.data.METRICS_ENABLED === "true",
    metricsHost: parsed.data.METRICS_HOST,
    metricsPort: parsed.data.METRICS_PORT,
    metricsToken,
    deploymentEnvironment: parsed.data.DEPLOYMENT_ENVIRONMENT,
    deploymentEnabled: parsed.data.DEPLOYMENT_ENABLED === "true",
    remoteDeploymentEnabled: parsed.data.REMOTE_DEPLOYMENT_ENABLED === "true",
    vpsHost: parsed.data.VPS_HOST ?? null,
    serverPublicIpv4: parsed.data.SERVER_PUBLIC_IPV4 ?? null,
    serverPublicIpv6: parsed.data.SERVER_PUBLIC_IPV6 ?? null,
    sshPort: parsed.data.SSH_PORT ?? null,
    deploymentUsername: parsed.data.DEPLOYMENT_USERNAME ?? null,
    deploymentDirectory: parsed.data.DEPLOYMENT_DIRECTORY ?? null,
    platformDomain: parsed.data.PLATFORM_DOMAIN ?? null,
    apiDomain: parsed.data.API_DOMAIN ?? null,
    dashboardDomain: parsed.data.DASHBOARD_DOMAIN ?? null,
    dnsProvider: parsed.data.DNS_PROVIDER,
    dnsProviderCredentialRef: parsed.data.DNS_PROVIDER_CREDENTIAL_REF ?? null,
    authoritativeNameserverHostnames,
    authoritativeNameserverIpv4,
    authoritativeNameserverIpv6,
    tlsEnabled: parsed.data.TLS_ENABLED === "true",
    tlsMode: parsed.data.TLS_MODE,
    tlsCertificateEmail: parsed.data.TLS_CERTIFICATE_EMAIL ?? null,
    acmeDirectoryUrl: parsed.data.ACME_DIRECTORY_URL ?? null,
    acmeStagingDirectoryUrl: parsed.data.ACME_STAGING_DIRECTORY_URL ?? null,
    tlsEncryptionKeyProvider,
    emailEncryptionKeyProvider,
    emailVerificationRequired: parsed.data.EMAIL_VERIFICATION_REQUIRED === "true",
    emailFromAddress: parsed.data.EMAIL_FROM_ADDRESS ?? null,
    smtpSubmissionEnabled: parsed.data.SMTP_SUBMISSION_ENABLED === "true",
    smtpSubmissionHost: parsed.data.SMTP_SUBMISSION_HOST,
    smtpSubmissionPort: parsed.data.SMTP_SUBMISSION_PORT,
    smtpTlsKeyPath: parsed.data.SMTP_TLS_KEY_PATH ?? null,
    smtpTlsCertPath: parsed.data.SMTP_TLS_CERT_PATH ?? null,
    smtpMaxMessageBytes: parsed.data.SMTP_MAX_MESSAGE_BYTES,
    smtpMaxClients: parsed.data.SMTP_MAX_CLIENTS,
    smtpConnectionTimeoutMs: parsed.data.SMTP_CONNECTION_TIMEOUT_MS,
    clamAvHost: parsed.data.CLAMAV_HOST,
    clamAvPort: parsed.data.CLAMAV_PORT,
    clamAvTimeoutMs: parsed.data.CLAMAV_TIMEOUT_MS,
    supportBootstrapAdminEmails,
    githubRepository: parsed.data.GITHUB_REPOSITORY ?? null,
    githubDeploymentEnabled: parsed.data.GITHUB_DEPLOYMENT_ENABLED === "true",
    productionDatabaseEnabled: parsed.data.PRODUCTION_DATABASE_ENABLED === "true",
    backupEnabled: parsed.data.BACKUP_ENABLED === "true",
    backupProvider: parsed.data.BACKUP_PROVIDER ?? null,
    backupRetentionDays: parsed.data.BACKUP_RETENTION_DAYS ?? null,
    monitoringEnabled: parsed.data.MONITORING_ENABLED === "true",
    monitoringProvider: parsed.data.MONITORING_PROVIDER ?? null,
    razorpayEnabled: parsed.data.RAZORPAY_ENABLED === "true",
    razorpayKeyId: parsed.data.RAZORPAY_KEY_ID ?? null,
    razorpayKeySecretFile: parsed.data.RAZORPAY_KEY_SECRET_FILE ?? null,
    razorpayWebhookSecretFile: parsed.data.RAZORPAY_WEBHOOK_SECRET_FILE ?? null,
    alertWebhookUrl: parsed.data.ALERT_WEBHOOK_URL ?? null,
    alertWebhookSecret: parsed.data.ALERT_WEBHOOK_SECRET ?? null,
    authoritativeDnsEnabled: parsed.data.AUTHORITATIVE_DNS_ENABLED === "true",
    authoritativeDnsHost: parsed.data.AUTHORITATIVE_DNS_HOST,
    authoritativeDnsPort: parsed.data.AUTHORITATIVE_DNS_PORT,
    webUrl: parsed.data.WEB_URL ?? null,
    apiPublicUrl: parsed.data.API_PUBLIC_URL ?? null,
    domainVerificationBaseUrl: parsed.data.DOMAIN_VERIFICATION_BASE_URL ?? null,
    workerEnabled: parsed.data.WORKER_ENABLED === "true",
    workerConcurrency: parsed.data.WORKER_CONCURRENCY,
    workerPollInterval: parsed.data.WORKER_POLL_INTERVAL,
    workerMaxRetries: parsed.data.WORKER_MAX_RETRIES,
    queueWorkerConcurrency: parsed.data.QUEUE_WORKER_CONCURRENCY,
    queuePollIntervalMs: parsed.data.QUEUE_POLL_INTERVAL_MS,
    queueJobLeaseMs: parsed.data.QUEUE_JOB_LEASE_MS,
    queueWorkerId: parsed.data.QUEUE_WORKER_ID ?? null,
    queueWorkerToken: parsed.data.QUEUE_WORKER_TOKEN ?? null,
    proxySyncDirectory: parsed.data.PROXY_SYNC_DIR ?? null,
    storageDirectory: parsed.data.STORAGE_DIRECTORY ?? null,
    storageMaximumBytes: parsed.data.STORAGE_MAXIMUM_BYTES,
    storageMaximumObjectBytes: parsed.data.STORAGE_MAXIMUM_OBJECT_BYTES,
    storageMaximumMultipartParts: parsed.data.STORAGE_MAXIMUM_MULTIPART_PARTS,
    storageSignedUrlMaximumTtlSeconds: parsed.data.STORAGE_SIGNED_URL_MAXIMUM_TTL_SECONDS,
    storageReplicationSourceNodeId: parsed.data.STORAGE_REPLICATION_SOURCE_NODE_ID ?? null,
    storageReplicationCredentials: parseStorageReplicationCredentials(
      parsed.data.STORAGE_REPLICATION_CREDENTIALS_JSON,
    ),
    storageReplicationTimeoutMs: parsed.data.STORAGE_REPLICATION_TIMEOUT_MS,
    storageMultipartReplicationEnabled: parsed.data.STORAGE_MULTIPART_REPLICATION_ENABLED === "true",
    storageIntegrityScanHourUtc: parsed.data.STORAGE_INTEGRITY_SCAN_HOUR_UTC,
    storageNodeHealthIntervalMinutes: parsed.data.STORAGE_NODE_HEALTH_INTERVAL_MINUTES,
    analyticsHourlyRetentionDays: parsed.data.ANALYTICS_HOURLY_RETENTION_DAYS,
    analyticsDailyRetentionDays: parsed.data.ANALYTICS_DAILY_RETENTION_DAYS,
    proxyLocalDevelopmentOriginAddresses,
    logLevel: parsed.data.LOG_LEVEL,
    databaseUrl,
    jwtSecret,
    allowedOrigins,
    dnsResolvers,
    dnsLookupTimeoutMs: parsed.data.DNS_LOOKUP_TIMEOUT_MS,
    domainVerificationResolvers,
    domainVerificationDnsPort: parsed.data.DOMAIN_VERIFICATION_DNS_PORT,
    domainVerificationTtlHours: parsed.data.DOMAIN_VERIFICATION_TTL_HOURS,
    domainVerificationTimeoutMs: parsed.data.DOMAIN_VERIFICATION_TIMEOUT_MS,
    domainMonitorIntervalMs: parsed.data.DOMAIN_MONITOR_INTERVAL_MS,
    dnssecMasterKey: parsed.data.DNSSEC_MASTER_KEY ?? null,
  };
}
