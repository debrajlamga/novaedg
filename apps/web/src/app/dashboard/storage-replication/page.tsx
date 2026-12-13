import { StorageReplicationDashboard } from "@/components/storage-replication-dashboard";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/dashboard/storage-replication", {
  title: "Storage replication",
  description: "Staff administrator storage nodes and replication task status.",
  robots: { index: false, follow: false },
});

export default function StorageReplicationPage() {
  return <StorageReplicationDashboard />;
}
