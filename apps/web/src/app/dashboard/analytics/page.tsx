import { ProxyAnalyticsDashboard } from "@/components/proxy-analytics-dashboard";
import { OrganizationAnalyticsDashboard } from "@/components/organization-analytics-dashboard";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/analytics", {
  title: "Traffic analytics",
  description: "Privacy-safe request analytics for NOVAEDGE proxy applications.",
  robots: { index: false, follow: false },
});

export default function ProxyAnalyticsPage() {
  return (
    <>
      <ProxyAnalyticsDashboard />
      <OrganizationAnalyticsDashboard />
    </>
  );
}
