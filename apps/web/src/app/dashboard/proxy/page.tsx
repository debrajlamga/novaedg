import { ProxyOverview } from "@/components/proxy-overview";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/proxy", {
  title: "Proxy applications",
  description: "Manage NOVAEDGE proxy applications and runtime synchronization.",
  robots: { index: false, follow: false },
});

export default function ProxyPage() {
  return <ProxyOverview />;
}
