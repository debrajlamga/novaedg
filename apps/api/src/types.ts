import type { FastifyRequest } from "fastify";
import type { AppConfig } from "./config.js";
import type { PrismaClient } from "./generated/prisma/client.js";
import type {
  AuthoritativeDnsServer,
  AuthoritativeZoneManager,
} from "./authoritative-dns.js";
import type { CustomerStorageService } from "./customer-storage.js";
import type {
  ApiUsageWriter,
  DnsAnalyticsWriter,
  StorageTransferWriter,
} from "./analytics-telemetry.js";

export type AuthContext =
  | {
      readonly kind: "session";
      readonly userId: string;
      readonly familyId: string;
    }
  | {
      readonly kind: "api-key";
      readonly apiKeyId: string;
      readonly userId: string;
      readonly organizationId: string;
      readonly scopes: readonly string[];
    };

declare module "fastify" {
  interface FastifyInstance {
    appConfig: AppConfig;
    prisma: PrismaClient;
    authoritativeZoneManager: AuthoritativeZoneManager;
    authoritativeDnsServer: AuthoritativeDnsServer;
    customerStorage: CustomerStorageService | null;
    dnsAnalyticsWriter: DnsAnalyticsWriter;
    apiUsageWriter: ApiUsageWriter;
    storageTransferWriter: StorageTransferWriter;
  }

  interface FastifyRequest {
    auth: AuthContext | null;
    rawBody: string | null;
    analyticsOrganizationId: string | null;
  }
}

export function getSessionUserId(request: FastifyRequest): string | null {
  return request.auth?.kind === "session" ? request.auth.userId : null;
}
