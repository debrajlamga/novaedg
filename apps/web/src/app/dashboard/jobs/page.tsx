import { BackgroundJobsDashboard } from "@/components/background-jobs-dashboard";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/jobs", {
  title: "Background jobs",
  description: "Persistent job queue, worker health, and execution history.",
  robots: { index: false, follow: false },
});

export default function BackgroundJobsPage() {
  return <BackgroundJobsDashboard />;
}
