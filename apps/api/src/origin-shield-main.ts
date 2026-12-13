import { readFile } from "node:fs/promises";
import { isIP } from "node:net";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseProxyConfiguration } from "./proxy-config.js";
import { createPrismaClient } from "./database.js";
import { log } from "./logger.js";
import { createOriginShieldServer } from "./origin-shield-server.js";
import { PostgresShieldNonceStore } from "./shield-postgres-nonce-store.js";

function requiredEnv(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`${name} is required for the origin shield server`);
  return value;
}

async function runOriginShieldProcess(): Promise<void> {
  let prisma: ReturnType<typeof createPrismaClient> | undefined;
  let shield: ReturnType<typeof createOriginShieldServer> | undefined;
  try {
    const shieldNodeId = requiredEnv("SHIELD_NODE_ID");
    const shieldRegionId = requiredEnv("SHIELD_REGION_ID");
    const host = process.env.SHIELD_HOST?.trim() || "127.0.0.1";
    const portRaw = process.env.SHIELD_PORT?.trim();
    const port = portRaw ? Number(portRaw) : Number.NaN;
    if (!Number.isInteger(port) || port < 1 || port > 65_535) {
      throw new Error("SHIELD_PORT must be a valid TCP port");
    }
    const databaseUrl = requiredEnv("DATABASE_URL");
    const configPath = requiredEnv("PROXY_CONFIG_PATH");
    const configuration = parseProxyConfiguration(
      JSON.parse(await readFile(configPath, "utf8")) as unknown,
    );
    const tlsCertPath = process.env.SHIELD_TLS_CERT_PATH?.trim();
    const tlsKeyPath = process.env.SHIELD_TLS_KEY_PATH?.trim();
    if (Boolean(tlsCertPath) !== Boolean(tlsKeyPath)) {
      throw new Error("SHIELD_TLS_CERT_PATH and SHIELD_TLS_KEY_PATH must be configured together");
    }
    const isLoopback = host === "127.0.0.1" || host === "::1" || host === "localhost";
    if (!tlsCertPath && !isLoopback) {
      throw new Error("Origin shield requires TLS on non-loopback binds");
    }
    prisma = createPrismaClient(databaseUrl, {
      applicationName: "novaedge-origin-shield",
    });
    // Shared atomic replay protection: shield replicas (separate processes
    // or containers, possibly separate filesystems) must not each accept
    // the same captured request. The PostgreSQL primary-key claim is the
    // cross-process arbiter; a per-process file store would be unsound.
    const nonceStore = new PostgresShieldNonceStore(prisma);
    await nonceStore.initialize();
    shield = createOriginShieldServer(configuration, {
      shieldNodeId,
      shieldRegionId,
      shieldHostname: host,
      shieldPort: port,
      nonceStore,
      logger: {
        info: (message, fields) => log("info", message, fields),
        error: (message, fields) => log("error", message, fields),
      },
      resolveSenderCredential: async (nodeId) => {
        const credentials = await prisma!.edgeNodeCredential.findMany({
          where: {
            nodeId,
            revokedAt: null,
            expiresAt: { gt: new Date() },
          },
          orderBy: { createdAt: "desc" },
          select: {
            tokenHash: true,
            node: {
              select: {
                organizationId: true,
                status: true,
                credentialExpiresAt: true,
                credentialRevokedAt: true,
              },
            },
          },
        });
        const node = credentials[0]?.node;
        if (!node) return null;
        return {
          tokenHashes: credentials.map((credential) => credential.tokenHash),
          organizationId: node.organizationId,
          expiresAt: node.credentialExpiresAt,
          revokedAt: node.credentialRevokedAt,
          nodeStatus: node.status,
        };
      },
      ...(tlsCertPath && tlsKeyPath
        ? {
          tls: {
            certificatePem: await readFile(tlsCertPath),
            privateKeyPem: await readFile(tlsKeyPath),
          },
        }
        : {}),
    });
    await new Promise<void>((resolveListen, rejectListen) => {
      shield!.server.once("error", rejectListen);
      shield!.server.listen(port, host, () => resolveListen());
    });
    log("info", "Origin shield server listening", {
      shieldNodeId,
      shieldRegionId,
      host,
      port,
      tls: Boolean(tlsCertPath),
      loopbackIp: isIP(host) !== 0,
    });
  } catch (error) {
    log("error", "Origin shield server failed to start", {
      errorType: error instanceof Error ? error.name : "UnknownError",
      message: error instanceof Error ? error.message : "unknown",
    });
    await shield?.close().catch(() => undefined);
    await prisma?.$disconnect().catch(() => undefined);
    process.exitCode = 1;
    return;
  }

  let shuttingDown = false;
  const shutdown = (): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    void shield?.close()
      .then(() => prisma?.$disconnect())
      .then(
        () => log("info", "Origin shield server stopped", {}),
        () => {
          process.exitCode = 1;
        },
      );
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
}

const entryPath = process.argv[1];
if (
  entryPath &&
  import.meta.url === pathToFileURL(resolve(entryPath)).href
) {
  void runOriginShieldProcess();
}
