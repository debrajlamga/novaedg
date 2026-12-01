import { DashboardSettings } from "@/components/dashboard-settings";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/settings", {
  title: "Account settings",
  description: "Review your NOVAEDGE development account and security availability.",
  robots: { index: false, follow: false },
});

export default function AccountSettingsPage() {
  return <DashboardSettings />;
}
