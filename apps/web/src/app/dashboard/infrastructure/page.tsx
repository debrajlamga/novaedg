import { InfrastructureReadiness } from "@/components/infrastructure-readiness";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/infrastructure", {
  title: "Infrastructure readiness",
  description: "Review local infrastructure configuration readiness.",
  robots: { index: false, follow: false },
});

export default function InfrastructurePage() {
  return <InfrastructureReadiness />;
}
