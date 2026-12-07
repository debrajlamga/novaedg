import { EmailDashboard } from "@/components/email-dashboard";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/email", {
  title: "Email delivery",
  description: "Persisted email delivery and sender-domain DNS observations.",
  robots: { index: false, follow: false },
});

export default function EmailPage() {
  return <EmailDashboard />;
}
