import { SupportDashboard } from "@/components/support-dashboard";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/support", {
  title: "Customer support",
  description: "Create and track NOVAEDGE customer support tickets.",
  robots: { index: false, follow: false },
});

export default function SupportPage() {
  return <SupportDashboard />;
}
