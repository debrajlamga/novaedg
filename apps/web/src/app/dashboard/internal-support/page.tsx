import { SupportDashboard } from "@/components/support-dashboard";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/internal-support", {
  title: "Internal support desk",
  description: "NOVAEDGE internal support staff ticket workspace.",
  robots: { index: false, follow: false },
});

export default function InternalSupportPage() {
  return <SupportDashboard internal />;
}
