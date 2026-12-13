import { StorageHealthDashboard } from "@/components/storage-health-dashboard";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/storage-health", {
  title: "Storage health",
  description: "Staff administrator native storage health, integrity scans, and findings.",
  robots: { index: false, follow: false },
});

export default function StorageHealthPage() {
  return <StorageHealthDashboard />;
}
