import { DnsZoneDetails } from "@/components/dns-zone-details";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/dns", {
  title: "DNS zone details",
  description: "Review and manage DNS records for a NOVAEDGE zone.",
  robots: { index: false, follow: false },
});

export default async function DnsZonePage({
  params,
}: {
  readonly params: Promise<{ zoneId: string }>;
}) {
  const { zoneId } = await params;
  return <DnsZoneDetails zoneId={zoneId} />;
}
