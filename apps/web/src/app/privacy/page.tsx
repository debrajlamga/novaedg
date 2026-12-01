import { PageIntro, Notice } from "@/components/marketing-sections";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/privacy", {
  title: "Privacy information",
  description: "Privacy notice placeholder for the NOVAEDGE development website. A reviewed formal privacy policy is not yet available.",
  robots: { index: false, follow: true },
});

export default function PrivacyPage() {
  return (
    <section className="section section--white">
      <div className="content-container legal-content">
        <PageIntro eyebrow="PRIVACY" title="A formal privacy notice is not ready." description="This page is a placeholder, not a complete privacy policy, DPA or legal representation." />
        <Notice title="Do not submit sensitive information" tone="warning">No customer account, contact-form delivery, analytics or advertising integration is implemented by the public-site application. Hosting, infrastructure and browser-level processing have not been independently reviewed or documented here.</Notice>
        <article className="legal-article">
          <h2>What this page can confirm</h2>
          <p>The contact and sales forms perform browser-side validation only. They do not intentionally send or store form contents through a NOVAEDGE application endpoint. Standard web hosting may process technical request data; the hosting configuration and retention terms have not been established in this project.</p>
          <h2>What remains to be documented</h2>
          <p>A complete notice must identify the legal entity and controller, data collected, purposes, lawful basis where applicable, processors, retention, rights, contact channel, security measures and jurisdiction-specific disclosures. These details have not been finalized.</p>
          <h2>Before launch</h2>
          <p>A qualified privacy professional must review actual data flows and applicable law before this placeholder is replaced with a production policy. This text is not legal advice and does not claim GDPR compliance or certification.</p>
        </article>
      </div>
    </section>
  );
}
