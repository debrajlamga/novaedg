import type { AppConfig } from "./config.js";

export type InfrastructureStatus =
  | "READY"
  | "CONFIGURED"
  | "MISSING_CONFIGURATION"
  | "BLOCKED"
  | "NOT_TESTED";

export interface InfrastructureRequirement {
  readonly name: string;
  readonly status: InfrastructureStatus;
  readonly reason: string;
}

export interface InfrastructureReadiness {
  readonly deploymentEnvironment: AppConfig["deploymentEnvironment"];
  readonly remoteDeploymentEnabled: boolean;
  readonly requirements: readonly InfrastructureRequirement[];
}

function configuredStatus(
  configured: boolean,
  missing: string,
  configuredMessage: string,
  blocked = false,
): InfrastructureRequirement {
  if (!configured) {
    return {
      name: missing,
      status: "MISSING_CONFIGURATION",
      reason: "Required environment configuration is missing.",
    };
  }
  if (blocked) {
    return {
      name: missing,
      status: "BLOCKED",
      reason: "Configuration exists, but external validation is blocked.",
    };
  }
  return {
    name: missing,
    status: "CONFIGURED",
    reason: configuredMessage,
  };
}

export function getInfrastructureReadiness(
  config: AppConfig,
): InfrastructureReadiness {
  const requirements: InfrastructureRequirement[] = [];

  requirements.push(configuredStatus(
    Boolean(
      config.vpsHost &&
      (config.serverPublicIpv4 || config.serverPublicIpv6) &&
      config.sshPort &&
      config.deploymentUsername &&
      config.deploymentDirectory,
    ),
    "vps_deployment",
    "Deployment target fields are configured.",
  ));

  requirements.push(configuredStatus(
    Boolean(
      config.platformDomain ||
      config.apiDomain ||
      config.dashboardDomain,
    ),
    "public_dns",
    "Domain configuration exists.",
  ));

  requirements.push({
    name: "domain_ownership",
    status: "BLOCKED",
    reason: "Domain ownership cannot be established without an authorized controlled domain.",
  });

  requirements.push(configuredStatus(
    config.tlsEnabled &&
      config.tlsMode !== "disabled",
    "tls",
    "TLS configuration exists.",
  ));

  requirements.push(configuredStatus(
    config.dnsProvider !== "none" &&
      Boolean(config.dnsProviderCredentialRef) &&
      config.authoritativeNameserverHostnames.length > 0,
    "authoritative_dns",
    "DNS provider and nameserver configuration exists.",
  ));

  requirements.push({
    name: "dnssec",
    status: "BLOCKED",
    reason: "DNSSEC requires an authorized authoritative DNS deployment and key management design.",
  });

  requirements.push(configuredStatus(
    config.productionDatabaseEnabled &&
      Boolean(config.databaseUrl) &&
      !config.databaseUrl.includes("replace-this"),
    "production_database",
    "Production database settings are configured.",
  ));

  requirements.push(configuredStatus(
    config.workerEnabled &&
      config.workerConcurrency > 0 &&
      config.workerPollInterval > 0,
    "worker_deployment",
    "Worker settings are configured.",
  ));

  requirements.push(configuredStatus(
    config.monitoringEnabled,
    "monitoring",
    "Monitoring settings are configured.",
  ));

  requirements.push(configuredStatus(
    config.backupEnabled &&
      Boolean(config.backupProvider) &&
      Boolean(config.backupRetentionDays),
    "backups",
    "Backup settings are configured.",
  ));

  return {
    deploymentEnvironment: config.deploymentEnvironment,
    remoteDeploymentEnabled: config.remoteDeploymentEnabled,
    requirements,
  };
}
