import { InquiryForm } from "@/components/inquiry-form";
import { Notice, PageIntro } from "@/components/marketing-sections";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/sales", {
  title: "Sales inquiry",
  description: "NOVAEDGE has no sales program or inquiry backend yet. This page explains the current status without pretending to deliver a request.",
});

export default function SalesPage() {
  return (
    <section className="section section--white">
      <div className="content-container contact-layout">
        <div className="contact-layout__intro">
          <PageIntro eyebrow="SALES & PARTNERSHIPS" title="Let's understand the requirements first." description="NOVAEDGE has no sales team, partner program, commercial offer or inquiry delivery workflow configured." />
          <Notice title="This is not a quote request endpoint" tone="warning">The form is for local field validation only. It does not submit or store your information and should not be used to request a callback.</Notice>
          <div className="contact-context"><p className="eyebrow">NO COMMERCIAL COMMITMENT</p><h2>No live plans or service levels</h2><p>Pricing, capacity, support coverage, contract terms and service commitments are not finalized.</p></div>
        </div>
        <div className="contact-form-panel">
          <p className="eyebrow">NOT DELIVERED OR STORED</p>
          <h2>Requirements outline</h2>
          <InquiryForm kind="sales" />
        </div>
      </div>
    </section>
  );
}
