import { PricingSelector } from "@/components/pricing-selector";
import { CtaPanel, FaqList, PageIntro } from "@/components/marketing-sections";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/pricing", {
  title: "Planned pricing",
  description: "NOVAEDGE pricing is not finalized. Review planned plan concepts and service-limit considerations.",
});

const pricingFaq = [
  { question: "Can I subscribe to a plan?", answer: "No. These tiers are planning concepts, not purchasable plans. There is no payment integration." },
  { question: "Why are no prices shown?", answer: "No prices have been approved. We will not invent figures or take payment during this milestone." },
  { question: "Will plan limits guarantee capacity?", answer: "No. Any future limits and service commitments must reflect verified infrastructure and cost." },
  { question: "Is Enterprise available for quote?", answer: "No sales-request backend or commercial program is configured; the inquiry form does not deliver messages." },
];

export default function PricingPage() {
  return (
    <>
      <section className="section section--white">
        <div className="content-container">
          <PageIntro eyebrow="PLANS & PRICING" title="Clear tiers. No guesswork on price." description="NOVAEDGE plan concepts are taking shape. Pricing, quotas, entitlements and paid service are not approved or available yet." centered />
          <div className="pricing-disclaimer"><span aria-hidden="true">i</span><p><strong>Pricing coming soon.</strong> Free, Pro, Business and Enterprise are planned tier names. No price, commitment or checkout is offered.</p></div>
          <PricingSelector />
        </div>
      </section>
      <section className="section section--tint">
        <div className="content-container">
          <div className="section-heading"><div><p className="eyebrow">PLANNED PLAN COMPARISON</p><h2>Capabilities are ideas—not entitlements.</h2><p>Nothing in this table is currently provisioned, included in a live plan, or enforced by a billing system.</p></div></div>
          <div className="comparison-table-wrap" role="region" aria-label="Planned tier comparison" tabIndex={0}>
            <table className="comparison-table">
              <thead><tr><th scope="col">Planned capability</th><th scope="col">Free</th><th scope="col">Pro</th><th scope="col">Business</th><th scope="col">Enterprise</th></tr></thead>
              <tbody>
                <tr><th scope="row">Product availability</th><td>Concept only</td><td>Concept only</td><td>Concept only</td><td>Concept only</td></tr>
                <tr><th scope="row">DNS and domain workflows</th><td>Planned</td><td>Planned</td><td>Planned</td><td>Planned</td></tr>
                <tr><th scope="row">Security and delivery controls</th><td>Planned</td><td>Planned</td><td>Planned</td><td>Planned</td></tr>
                <tr><th scope="row">Team and support workflows</th><td>Not defined</td><td>Not defined</td><td>Not defined</td><td>Not defined</td></tr>
                <tr><th scope="row">Price and service limits</th><td>Not approved</td><td>Not approved</td><td>Not approved</td><td>Not approved</td></tr>
              </tbody>
            </table>
          </div>
          <p className="table-caption">Plan definitions, limits, currency, taxes and service levels have not been established. This table is informational only.</p>
        </div>
      </section>
      <section className="section section--white">
        <div className="content-container faq-layout">
          <div className="faq-layout__intro"><p className="eyebrow">PRICING FAQ</p><h2>What can I commit to?</h2></div>
          <FaqList items={pricingFaq} />
        </div>
      </section>
      <section className="content-container section-cta">
        <CtaPanel title="Explore the product blueprint first." description="Understand planned scope and current availability before evaluating a future plan." href="/products" label="Explore products" />
      </section>
    </>
  );
}
