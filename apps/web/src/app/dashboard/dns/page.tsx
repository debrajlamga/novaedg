import { DnsOverview } from "@/components/dns-overview";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/dns", {
  title: "DNS zones",
  description: "Manage DNS zone configuration in the NOVAEDGE control plane.",
  robots: { index: false, follow: false },
});

export default function DnsPage() {
  return <DnsOverview />;
}
