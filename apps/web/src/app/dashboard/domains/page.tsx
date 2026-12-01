import { DomainOverview } from "@/components/domain-overview";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/domains", {
  title: "Managed domains",
  description: "Manage domain ownership verification and DNS setup.",
  robots: { index: false, follow: false },
});

export default function DomainsPage() {
  return <DomainOverview />;
}
