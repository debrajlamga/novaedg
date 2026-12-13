import { HostMetricsDashboard } from "@/components/host-metrics-dashboard";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/host-metrics", {
  title: "Host resources",
  description: "Staff administrator host, container, and process resource telemetry.",
  robots: { index: false, follow: false },
});

export default function HostMetricsPage() {
  return <HostMetricsDashboard />;
}
