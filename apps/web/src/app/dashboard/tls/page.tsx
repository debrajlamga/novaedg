import { TlsCertificateDashboard } from "@/components/tls-certificate-dashboard";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/tls", {
  title: "TLS / SSL certificates",
  description: "Real ACME certificate lifecycle and runtime activation status.",
  robots: { index: false, follow: false },
});

export default function TlsCertificatePage() {
  return <TlsCertificateDashboard />;
}
