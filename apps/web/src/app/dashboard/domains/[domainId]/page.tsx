import { DomainDetails } from "@/components/domain-details";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/domains", {
  title: "Domain details",
  description: "Review domain ownership, nameservers and DNS integration.",
  robots: { index: false, follow: false },
});

export default async function DomainDetailsPage({
  params,
}: {
  readonly params: Promise<{ domainId: string }>;
}) {
  const { domainId } = await params;
  return <DomainDetails domainId={domainId} />;
}
