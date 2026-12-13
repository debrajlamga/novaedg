import Link from "next/link";
import { CtaPanel, FaqList, FeatureCard, SectionHeading } from "@/components/marketing-sections";
import { EcosystemDiagram, HomepageVisual } from "@/components/homepage-visual";
import { products, solutions } from "@/content/marketing";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/");

const homepageFaq = [
  { question: "Is NOVAEDGE a live cloud or CDN provider?", answer: "No. NOVAEDGE is in development. There is no deployed edge network, authoritative DNS, traffic proxy or production cloud service." },
  { question: "Can I connect a domain or manage DNS?", answer: "Local domain and DNS management exist in development. No public domain onboarding or authoritative DNS service is offered." },
  { question: "Are the listed security controls active?", answer: "No. Product pages describe planned capabilities and clearly state when integrations are unavailable." },
  { question: "Does NOVAEDGE have published pricing?", answer: "No approved prices exist. Pricing tiers are concepts and are not purchasable." },
  { question: "Can I request a demo or contact the team?", answer: "The contact and sales forms validate in your browser only. They do not send or store a submission, and no contact inbox is configured." },
];

export default function HomePage() {
  const featuredProducts = ["dns", "cdn", "application-security", "workers", "object-storage", "ai-gateway"]
    .map((slug) => products.find((product) => product.slug === slug))
    .filter((product) => product !== undefined);

  return (
    <>
      <section className="home-hero">
        <div className="content-container home-hero__inner">
          <div className="home-hero__copy">
            <p className="hero-kicker"><span aria-hidden="true" /> INDEPENDENT INFRASTRUCTURE PROJECT</p>
            <h1>Make the edge<br />feel <span>within reach.</span></h1>
            <p className="home-hero__lead">A clearer way to think about the systems behind every modern application. Designed for performance, security and developer control—with honest boundaries at every step.</p>
            <div className="button-row">
              <Link className="button button--primary" href="/products">Explore the platform <span aria-hidden="true">→</span></Link>
              <Link className="button button--hero-quiet" href="/developers">For developers <span aria-hidden="true">↗</span></Link>
            </div>
            <p className="home-hero__availability"><span aria-hidden="true" /> Platform in development <span className="home-hero__separator">·</span> No customer traffic is served</p>
          </div>
          <HomepageVisual />
        </div>
        <div className="home-hero__bottom content-container">
          <span>ONE CONTROL PLANE</span><i aria-hidden="true" />
          <span>APPLICATION SERVICES</span><i aria-hidden="true" />
          <span>SECURITY &amp; TRUST</span><i aria-hidden="true" />
          <span>DEVELOPER PLATFORM</span>
        </div>
      </section>

      <section className="section section--white">
        <div className="content-container">
          <SectionHeading
            eyebrow="A CONNECTED BLUEPRINT"
            title="The pieces of infrastructure, considered together."
            description="A product direction for bringing domains, traffic, security and developer workflows into a more coherent operating model."
            action={{ label: "Explore every product", href: "/products" }}
          />
          <div className="card-grid card-grid--three">
            {featuredProducts.map((product) => (
              <FeatureCard
                description={product.summary}
                href={`/products/${product.slug}`}
                key={product.slug}
                label={product.status}
                title={product.title}
              />
            ))}
          </div>
        </div>
      </section>

      <section className="section section--tint">
        <div className="content-container value-grid">
          <div className="value-grid__intro">
            <p className="eyebrow">A PLATFORM, NOT A PATCHWORK</p>
            <h2>Performance and protection start with a clearer picture.</h2>
            <p>Good infrastructure is more than a collection of toggles. It connects configuration to the systems that apply it—and to evidence that proves what happened.</p>
            <Link className="text-link" href="/solutions/performance">Explore the performance blueprint <span aria-hidden="true">→</span></Link>
          </div>
          <div className="value-stack">
            <article className="value-card"><span className="value-card__index">01 / DELIVERY</span><h3>Understand the path.</h3><p>Plan DNS, cache and origin behavior together. No edge delivery or performance result is claimed before deployment and measurement.</p><Link href="/products/cdn">Explore delivery concepts ↗</Link></article>
            <article className="value-card"><span className="value-card__index">02 / SECURITY</span><h3>Make controls accountable.</h3><p>Connect each policy to a real enforcement point, a tested change process and a clear rollback plan.</p><Link href="/solutions/security">Explore the security blueprint ↗</Link></article>
            <article className="value-card"><span className="value-card__index">03 / DEVELOPER CONTROL</span><h3>Build with fewer unknowns.</h3><p>Start with precise API boundaries, documented behavior and integrations that can be verified.</p><Link href="/developers">Visit the developer hub ↗</Link></article>
          </div>
        </div>
      </section>

      <section className="section section--dark">
        <div className="content-container">
          <SectionHeading
            eyebrow="HOW THE IDEAS CONNECT"
            title="A system view, not a network claim."
            description="This illustration shows the intended relationship between platform areas. It does not represent live locations, routes, capacity or operating infrastructure."
          />
          <EcosystemDiagram />
        </div>
      </section>

      <section className="section section--white">
        <div className="content-container">
          <SectionHeading
            eyebrow="BUILT AROUND YOUR WORK"
            title="Different teams. Different starting points."
            description="Explore a blueprint grounded in each team's needs—without pretending the service is already deployed."
            action={{ label: "Browse all solutions", href: "/solutions" }}
          />
          <div className="card-grid card-grid--three">
            {solutions.slice(0, 3).map((solution) => (
              <FeatureCard description={solution.summary} href={`/solutions/${solution.slug}`} key={solution.slug} eyebrow={solution.audience} title={solution.title} />
            ))}
          </div>
        </div>
      </section>

      <section className="section section--tint">
        <div className="content-container split-section pricing-preview">
          <div className="split-section__intro">
            <p className="eyebrow">STRAIGHTFORWARD BY DESIGN</p>
            <h2>Plan options, without made-up numbers.</h2>
            <p>Free, Pro, Business and Enterprise are planned tier concepts. Pricing has not been approved and no plan is available to purchase.</p>
            <Link className="text-link" href="/pricing">See planned tiers <span aria-hidden="true">→</span></Link>
          </div>
          <div className="pricing-preview__tiers">
            {["Free", "Pro", "Business", "Enterprise"].map((tier, index) => (
              <div className="pricing-preview__row" key={tier}><span>0{index + 1}</span><strong>{tier}</strong><span>Planned · Pricing coming soon</span></div>
            ))}
          </div>
        </div>
      </section>

      <section className="section section--white">
        <div className="content-container faq-layout" id="faq">
          <div className="faq-layout__intro"><p className="eyebrow">NO SURPRISES</p><h2>What&apos;s real today?</h2><p>We think availability should be easy to understand.</p></div>
          <FaqList items={homepageFaq} />
        </div>
      </section>

      <section className="content-container section-cta">
        <CtaPanel
          eyebrow="EXPLORE NOVAEDGE"
          title="Start with the plan. Build with proof."
          description="See what is in the blueprint, what the current API actually does, and what remains ahead."
          href="/developers"
          label="Visit developer hub"
        />
      </section>
    </>
  );
}
