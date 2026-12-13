import { AlertingDashboard } from "@/components/alerting-dashboard";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/alerts", {
  title: "Alerts",
  description: "Organization alert rules, incidents, and notification history.",
  robots: { index: false, follow: false },
});

export default function AlertsPage() {
  return <AlertingDashboard />;
}
