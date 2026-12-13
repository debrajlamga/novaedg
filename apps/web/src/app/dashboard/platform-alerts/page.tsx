import { StaffAlertingDashboard } from "@/components/alerting-dashboard";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/platform-alerts", {
  title: "Platform alerts",
  description: "Staff administrator platform alert rules, incidents, and notifications.",
  robots: { index: false, follow: false },
});

export default function PlatformAlertsPage() {
  return <StaffAlertingDashboard />;
}
