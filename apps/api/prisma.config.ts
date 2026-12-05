import { defineConfig } from "prisma/config";
import { resolvePrismaDatasourceUrl } from "./scripts/database-safety.mjs";

const datasourceUrl = resolvePrismaDatasourceUrl(process.argv.slice(2), process.env);

export default defineConfig({
  schema: "prisma/schema.prisma",
  migrations: {
    path: "prisma/migrations",
  },
  datasource: {
    url: datasourceUrl,
    ...(process.env.SHADOW_DATABASE_URL?.trim()
      ? { shadowDatabaseUrl: process.env.SHADOW_DATABASE_URL }
      : {}),
  },
});
