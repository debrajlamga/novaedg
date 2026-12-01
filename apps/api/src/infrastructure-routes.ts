import type { FastifyInstance } from "fastify";
import type { ZodTypeProvider } from "fastify-type-provider-zod";
import { requireSession } from "./auth.js";
import { getInfrastructureReadiness } from "./infrastructure-readiness.js";

export async function registerInfrastructureRoutes(
  server: FastifyInstance,
): Promise<void> {
  const app = server.withTypeProvider<ZodTypeProvider>();

  app.get(
    "/infrastructure/readiness",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Infrastructure"],
        summary: "Read infrastructure configuration readiness",
      },
    },
    async (request) => ({
      readiness: getInfrastructureReadiness(request.server.appConfig),
    }),
  );

  app.get(
    "/infrastructure/config",
    {
      preHandler: requireSession,
      schema: {
        tags: ["Infrastructure"],
        summary: "Read sanitized infrastructure configuration presence",
      },
    },
    async (request) => {
      const config = request.server.appConfig;
      return {
        configuration: {
          deploymentEnvironment: config.deploymentEnvironment,
          deploymentEnabled: config.deploymentEnabled,
          remoteDeploymentEnabled: config.remoteDeploymentEnabled,
          serverConfigured: Boolean(config.vpsHost),
          publicIpv4Configured: Boolean(config.serverPublicIpv4),
          publicIpv6Configured: Boolean(config.serverPublicIpv6),
          sshPort: config.sshPort,
          deploymentUsername: config.deploymentUsername,
          deploymentDirectory: config.deploymentDirectory,
          platformDomain: config.platformDomain,
          apiDomain: config.apiDomain,
          dashboardDomain: config.dashboardDomain,
          dnsProvider: config.dnsProvider,
          dnsProviderCredentialConfigured: Boolean(config.dnsProviderCredentialRef),
          authoritativeNameserverHostnameCount:
            config.authoritativeNameserverHostnames.length,
          authoritativeNameserverIpv4Count:
            config.authoritativeNameserverIpv4.length,
          authoritativeNameserverIpv6Count:
            config.authoritativeNameserverIpv6.length,
          tlsEnabled: config.tlsEnabled,
          tlsMode: config.tlsMode,
          githubRepositoryConfigured: Boolean(config.githubRepository),
          githubDeploymentEnabled: config.githubDeploymentEnabled,
          productionDatabaseEnabled: config.productionDatabaseEnabled,
          backupEnabled: config.backupEnabled,
          backupProvider: config.backupProvider,
          backupRetentionDays: config.backupRetentionDays,
          monitoringEnabled: config.monitoringEnabled,
          monitoringProvider: config.monitoringProvider,
        },
      };
    },
  );
}
