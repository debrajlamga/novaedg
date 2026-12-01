import Link from "next/link";
import { PageIntro } from "@/components/marketing-sections";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/status", {
  title: "Development status",
  description: "Honest NOVAEDGE project development status. No live service uptime or infrastructure health is reported.",
});

export default function StatusPage() {
  return (
    <section className="section section--white">
      <div className="content-container">
        <PageIntro eyebrow="PROJECT STATUS" title="A development update, not an uptime dashboard." description="NOVAEDGE does not have a production network or customer-facing cloud service. This page reports that limitation instead of displaying invented service metrics." />
        <div className="status-panel">
          <div className="status-panel__head"><span className="status-indicator"><i aria-hidden="true" /> PROJECT IN DEVELOPMENT</span><span className="status-panel__date">Updated 27 November 2026</span></div>
          <div className="status-panel__body">
            <div><strong>Customer cloud services</strong><span>Not available</span></div>
            <div><strong>DNS / CDN / traffic proxy</strong><span>Not deployed</span></div>
            <div><strong>Security / Zero Trust</strong><span>Not active</span></div>
            <div><strong>Accounts / billing / support</strong><span>Not implemented</span></div>
          </div>
          <p className="status-panel__foot">No uptime percentage, incident feed, network health or service-level commitment is available.</p>
        </div>
        <div className="status-links"><Link href="/changelog">View project changelog →</Link><Link href="/trust">Review trust information →</Link></div>
      </div>
    </section>
  );
}
