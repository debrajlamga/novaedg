import { Notice, PageIntro } from "@/components/marketing-sections";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/terms", {
  title: "Terms",
  description: "Terms placeholder for NOVAEDGE. No customer service terms, SLA or commercial offer is active.",
  robots: { index: false, follow: true },
});

export default function TermsPage() {
  return (
    <section className="section section--white">
      <div className="content-container legal-content">
        <PageIntro eyebrow="TERMS" title="Service terms are not published." description="This placeholder does not establish a customer agreement, acceptable-use policy, service level or commercial commitment." />
        <Notice title="No service is offered for signup" tone="warning">NOVAEDGE customer accounts, plans, APIs, cloud services and paid subscriptions are not available. Do not rely on this page as a contract.</Notice>
        <article className="legal-article">
          <h2>Current project</h2>
          <p>This public website describes an independent infrastructure project and its planned product direction. Product capability pages identify services as planned or early concepts.</p>
          <h2>Not yet established</h2>
          <p>Governing entity, eligibility, service scope, customer responsibilities, warranties, liability, dispute process, payment terms, support commitments and service levels have not been established.</p>
          <h2>Before a commercial launch</h2>
          <p>Complete terms and related notices require review by qualified legal counsel against the actual services, data flows and operating jurisdictions. No certification or legal compliance claim is made.</p>
        </article>
      </div>
    </section>
  );
}
