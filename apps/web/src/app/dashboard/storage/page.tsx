import { StorageDashboard } from "@/components/storage-dashboard";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/storage", {
  title: "Object storage",
  description: "NOVAEDGE-operated customer object storage: buckets, objects, multipart uploads and signed URLs.",
  robots: { index: false, follow: false },
});

export default function StoragePage() {
  return <StorageDashboard />;
}
