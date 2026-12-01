import { DashboardHome } from "@/components/dashboard-home";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard", {
  title: "Workspace overview",
  description: "Manage NOVAEDGE development organizations and projects.",
  robots: { index: false, follow: false },
});

export default function DashboardPage() {
  return <DashboardHome />;
}
