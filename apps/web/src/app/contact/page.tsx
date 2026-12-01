import { InquiryForm } from "@/components/inquiry-form";
import { Notice, PageIntro } from "@/components/marketing-sections";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/contact", {
  title: "Contact",
  description: "Contact options for the NOVAEDGE project. The inquiry form is local-only and does not transmit or store information.",
});

export default function ContactPage() {
  return (
    <section className="section section--white">
      <div className="content-container contact-layout">
        <div className="contact-layout__intro">
          <PageIntro eyebrow="CONTACT" title="Start a conversation—with the delivery limits clear." description="This project has no published contact email or form backend. The form below validates in your browser only and does not send or store your message." />
          <Notice title="No message delivery is configured" tone="warning">Submitting the form will display a clear notice that nothing was sent. Do not rely on it to reach the NOVAEDGE team.</Notice>
          <div className="contact-context"><p className="eyebrow">CURRENT STAGE</p><h2>Public-site development</h2><p>Product services, sales intake, support queue and response commitments are not available.</p></div>
        </div>
        <div className="contact-form-panel">
          <p className="eyebrow">LOCAL VALIDATION ONLY</p>
          <h2>Contact inquiry</h2>
          <InquiryForm kind="contact" />
        </div>
      </div>
    </section>
  );
}
