import { CtaPanel, FeatureCard, PageIntro, SectionHeading } from "@/components/marketing-sections";
import { developerPages } from "@/content/marketing";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/developers", {
  title: "Developers",
  description: "Developer documentation, API overview and implementation boundaries for the NOVAEDGE platform blueprint.",
});

export default function DevelopersPage() {
  return (
    <>
      <section className="section section--white">
        <div className="content-container">
          <PageIntro eyebrow="DEVELOPER HUB" title="Start with the contract—not the assumption." description="NOVAEDGE is in development. Read what the current API actually exposes, what remains planned and how developer tools will follow stable product behavior." />
          <div className="notice notice--warning">
            <span aria-hidden="true" className="notice__symbol">!</span>
            <div><h2>Current API: process health only</h2><p>The API currently exposes <code>GET /health/live</code> and <code>GET /health/ready</code>. No account, domain, DNS, product or customer API is available.</p></div>
          </div>
        </div>
      </section>
      <section className="section section--tint">
        <div className="content-container">
          <SectionHeading eyebrow="START HERE" title="Useful context for your next decision." description="Starter documentation is available; SDKs, CLI, product API and external integrations are not." />
          <div className="card-grid card-grid--three">
            {developerPages.map((page) => <FeatureCard description={page.summary} href={`/developers/${page.slug}`} key={page.slug} label="Starter guide" title={page.title} />)}
          </div>
        </div>
      </section>
      <section className="section section--white">
        <div className="content-container split-section">
          <div className="split-section__intro"><p className="eyebrow">DEVELOPMENT APPROACH</p><h2>Small contracts. Verifiable integrations.</h2><p>Provider access, versioned APIs, auth and SDKs follow implementation—not the other way around.</p></div>
          <ul className="check-list"><li><span aria-hidden="true">↗</span>Read API availability before wiring a dependency.</li><li><span aria-hidden="true">↗</span>Use provider sandboxes only when the integration exists.</li><li><span aria-hidden="true">↗</span>Expect a clear status when a capability is planned or unavailable.</li></ul>
        </div>
      </section>
      <section className="content-container section-cta">
        <CtaPanel title="Read the current API overview." description="There are no product endpoints yet; the starter guide lists the two health routes and their limits." href="/developers/api" label="Open API overview" />
      </section>
    </>
  );
}
