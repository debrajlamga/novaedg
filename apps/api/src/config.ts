import { isIP } from "node:net";
import { isAbsolute } from "node:path";
import { z } from "zod";
import {
  createTlsEncryptionKeyProvider,
  type TlsEncryptionKeyProvider,
} from "./m9-tls.js";

const environmentSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  DEPLOYMENT_ENVIRONMENT: z.enum(["local_development","local_docker","test","staging","production"]).default("local_development"),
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
  SMTP_HOST: z.string().trim().optional(),
  SMTP_PORT: z.coerce.number().int().min(1).max(65535).optional(),
  SMTP_SECURE: z.enum(["true", "false"]).default("false"),
  SMTP_USER: z.string().trim().optional(),
  SMTP_PASS: z.string().optional(),
  SMTP_FROM: z.string().trim().email().optional(),
  GITHUB_REPOSITORY: z.string().trim().optional(),
  GITHUB_DEPLOYMENT_ENABLED: z.enum(["true","false"]).default("false"),
  PRODUCTION_DATABASE_ENABLED: z.enum(["true","false"]).default("false"),
  BACKUP_ENABLED: z.enum(["true","false"]).default("false"),
  BACKUP_PROVIDER: z.string().trim().optional(),
  BACKUP_RETENTION_DAYS: z.coerce.number().int().min(1).max(3650).optional(),
  MONITORING_ENABLED: z.enum(["true","false"]).default("false"),
  MONITORING_PROVIDER: z.string().trim().optional(),
  AUTHORITATIVE_DNS_ENABLED: z.enum(["true","false"]).default("false"),
  AUTHORITATIVE_DNS_HOST: z.string().trim().min(1).default("127.0.0.1"),
  AUTHORITATIVE_DNS_PORT: z.coerce.number().int().min(1).max(65535).default(15353),
  HOST: z.string().trim().min(1).default("127.0.0.1"),
  PORT: z.coerce.number().int().min(1).max(65535).default(3001),
  API_HOST: z.string().trim().min(1).optional(),
  API_PORT: z.coerce.number().int().min(1).max(65535).optional(),
  WEB_URL: z.url().optional(),
  API_PUBLIC_URL: z.url().optional(),
  DOMAIN_VERIFICATION_BASE_URL: z.url().optional(),
  WORKER_ENABLED: z.enum(["true", "false"]).default("true"),
  WORKER_CONCURRENCY: z.coerce.number().int().min(1).max(100).default(4),
  WORKER_POLL_INTERVAL: z.coerce.number().int().min(1_000).max(3600_000).default(30_000),
  WORKER_MAX_RETRIES: z.coerce.number().int().min(0).max(100).default(8),
  PROXY_SYNC_DIR: z.preprocess(
    (value) => value === "" ? undefined : value,
    z.string().trim().min(1)
      .refine(isAbsolute, "PROXY_SYNC_DIR must be an absolute path")
      .optional(),
  ),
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
  DOMAIN_VERIFICATION_TTL_HOURS: z.coerce.number().int().min(1).max(168).default(24),
  DOMAIN_VERIFICATION_TIMEOUT_MS: z.coerce.number().int().min(100).max(10_000).default(2_000),
  DOMAIN_MONITOR_INTERVAL_MS: z.coerce.number().int().min(60_000).max(86_400_000).default(300_000),
  DNSSEC_MASTER_KEY: z.string().optional(),
});

export interface AppConfig {
  readonly host: string;
  readonly nodeEnv: "development" | "test" | "production";
  readonly port: number;
  readonly deploymentEnvironment: "local_development"|"local_docker"|"test"|"staging"|"production";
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
  readonly proxySyncDirectory: string | null;
  readonly proxyLocalDevelopmentOriginAddresses: readonly string[];
  readonly logLevel: "fatal"|"error"|"warn"|"info"|"debug"|"trace";
  readonly databaseUrl: string;
  readonly jwtSecret: string;
  readonly allowedOrigins: readonly string[];
  readonly dnsResolvers: readonly string[];
  readonly dnsLookupTimeoutMs: number;
  readonly domainVerificationResolvers: readonly string[];
  readonly domainVerificationTtlHours: number;
  readonly domainVerificationTimeoutMs: number;
  readonly domainMonitorIntervalMs: number;
  readonly dnssecMasterKey: string | null;
  readonly acmeDirectoryUrl: string | null;
  readonly acmeStagingDirectoryUrl: string | null;
  readonly tlsEncryptionKeyProvider: TlsEncryptionKeyProvider | null;
  readonly smtpHost: string | null;
  readonly smtpPort: number | null;
  readonly smtpSecure: boolean;
  readonly smtpUser: string | null;
  readonly smtpPass: string | null;
  readonly smtpFrom: string | null;
}

export function readConfig(
  environment: NodeJS.ProcessEnv = process.env,
): AppConfig {
  const parsed = environmentSchema.safeParse(environment);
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
      parsed.data.DEPLOYMENT_ENVIRONMENT !== "local_docker" &&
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
    smtpHost: parsed.data.SMTP_HOST || null,
    smtpPort: parsed.data.SMTP_PORT ?? (parsed.data.SMTP_HOST ? 587 : null),
    smtpSecure: parsed.data.SMTP_SECURE === "true",
    smtpUser: parsed.data.SMTP_USER || null,
    smtpPass: parsed.data.SMTP_PASS || null,
    smtpFrom: parsed.data.SMTP_FROM || null,
    githubRepository: parsed.data.GITHUB_REPOSITORY ?? null,
    githubDeploymentEnabled: parsed.data.GITHUB_DEPLOYMENT_ENABLED === "true",
    productionDatabaseEnabled: parsed.data.PRODUCTION_DATABASE_ENABLED === "true",
    backupEnabled: parsed.data.BACKUP_ENABLED === "true",
    backupProvider: parsed.data.BACKUP_PROVIDER ?? null,
    backupRetentionDays: parsed.data.BACKUP_RETENTION_DAYS ?? null,
    monitoringEnabled: parsed.data.MONITORING_ENABLED === "true",
    monitoringProvider: parsed.data.MONITORING_PROVIDER ?? null,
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
    proxySyncDirectory: parsed.data.PROXY_SYNC_DIR ?? null,
    proxyLocalDevelopmentOriginAddresses,
    logLevel: parsed.data.LOG_LEVEL,
    databaseUrl,
    jwtSecret,
    allowedOrigins,
    dnsResolvers,
    dnsLookupTimeoutMs: parsed.data.DNS_LOOKUP_TIMEOUT_MS,
    domainVerificationResolvers,
    domainVerificationTtlHours: parsed.data.DOMAIN_VERIFICATION_TTL_HOURS,
    domainVerificationTimeoutMs: parsed.data.DOMAIN_VERIFICATION_TIMEOUT_MS,
    domainMonitorIntervalMs: parsed.data.DOMAIN_MONITOR_INTERVAL_MS,
    dnssecMasterKey: parsed.data.DNSSEC_MASTER_KEY ?? null,
  };
}
