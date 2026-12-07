import { ApiSecurityDashboard } from "@/components/api-security-dashboard";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/api-security", {
  title: "API security",
  description: "Observed API endpoints, OpenAPI schemas, abuse events, and runtime status.",
  robots: { index: false, follow: false },
});

export default function ApiSecurityPage() {
  return <ApiSecurityDashboard />;
}
