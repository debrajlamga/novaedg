import { DashboardApiKeys } from "@/components/dashboard-api-keys";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/api-keys", {
  title: "API key management",
  description: "Manage organization-scoped NOVAEDGE development API keys.",
  robots: { index: false, follow: false },
});

export default function ApiKeysPage() {
  return <DashboardApiKeys />;
}
