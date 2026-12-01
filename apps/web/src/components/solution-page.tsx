import Link from "next/link";
import { AvailabilityBadge } from "@/components/availability-badge";
import { Breadcrumbs, CtaPanel, FaqList, NumberedSteps, PageIntro, SectionHeading } from "@/components/marketing-sections";
import type { Solution } from "@/content/marketing";
import { getProduct } from "@/content/marketing";

export function SolutionPage({ solution }: { readonly solution: Solution }) {
  const selectedProducts = solution.productSlugs
    .map((slug) => getProduct(slug))
    .filter((product) => product !== undefined);

  return (
    <>
      <section className="solution-hero">
        <div className="content-container solution-hero__inner">
          <div>
            <Breadcrumbs items={[{ label: "Home", href: "/" }, { label: "Solutions", href: "/solutions" }, { label: solution.audience }]} />
            <p className="eyebrow">{solution.audience} <span aria-hidden="true">/</span> NOVAEDGE blueprint</p>
            <h1>{solution.title}<span className="heading-period">.</span></h1>
            <p className="solution-hero__summary">{solution.summary}</p>
            <div className="button-row">
              <Link className="button button--primary" href="/sales">Discuss requirements <span aria-hidden="true">→</span></Link>
              <Link className="button button--outline" href="/products">Explore products</Link>
            </div>
          </div>
          <aside className="solution-hero__aside">
            <span className="solution-hero__aside-label">NOVAEDGE AVAILABILITY</span>
            <AvailabilityBadge status="Planning stage" />
            <p>These workflows describe a design direction. No customer-facing infrastructure services are active.</p>
          </aside>
        </div>
      </section>
      <section className="section section--white">
        <div className="content-container">
          <SectionHeading eyebrow="WHAT TEAMS FACE" title="Start with the actual constraints." description={`For ${solution.audience.toLocaleLowerCase()}, the useful first step is understanding the work and the operational boundaries.`} />
          <div className="editorial-grid editorial-grid--three">
            {solution.problems.map((problem, index) => <article className="editorial-card" key={problem}><span className="editorial-card__number">0{index + 1}</span><h3>{problem}</h3><p>Problem framing · Validate against your environment.</p></article>)}
          </div>
        </div>
      </section>
      <section className="section section--tint">
        <div className="content-container solution-approach">
          <div><p className="eyebrow">THE NOVAEDGE APPROACH</p><h2>Practical infrastructure thinking, with the limits in view.</h2></div>
          <div><p>{solution.approach}</p><ul className="check-list">{solution.benefits.map((benefit) => <li key={benefit}><span aria-hidden="true">↗</span>{benefit}</li>)}</ul></div>
        </div>
      </section>
      <section className="section section--white">
        <div className="content-container">
          <SectionHeading eyebrow="POSSIBLE WORKFLOW" title="A sequence built for careful change." description="An illustrative workflow—not an available NOVAEDGE service." />
          <NumberedSteps items={solution.workflow} />
        </div>
      </section>
      <section className="section section--dark">
        <div className="content-container">
          <SectionHeading eyebrow="RELATED BLUEPRINTS" title="Product areas that may fit." description="These product concepts are not currently operational." />
          <div className="card-grid card-grid--three">
            {selectedProducts.map((product) => (
              <Link className="related-product-card" href={`/products/${product.slug}`} key={product.slug}>
                <AvailabilityBadge status={product.status} />
                <h3>{product.title}</h3>
                <p>{product.summary}</p>
                <span>View blueprint ↗</span>
              </Link>
            ))}
          </div>
        </div>
      </section>
      <section className="section section--tint">
        <div className="content-container faq-layout">
          <div className="faq-layout__intro"><p className="eyebrow">QUESTIONS</p><h2>Before you plan a rollout.</h2></div>
          <FaqList items={solution.faq} />
        </div>
      </section>
      <section className="content-container section-cta">
        <CtaPanel title="Tell us what your environment needs." description="The contact form validates locally only. It cannot deliver or store an inquiry yet." href="/contact" label="View contact options" />
      </section>
    </>
  );
}

export function SolutionIndex({ solutions }: { readonly solutions: readonly Solution[] }) {
  return (
    <section className="section section--white">
      <div className="content-container">
        <PageIntro eyebrow="SOLUTIONS" title="Start with the job to be done." description="Audience-specific infrastructure blueprints for teams evaluating traffic, security and developer platforms. These are planning resources, not service offers." />
        <div className="card-grid card-grid--two solution-index-grid">
          {solutions.map((solution) => (
            <Link className="solution-list-card" href={`/solutions/${solution.slug}`} key={solution.slug}>
              <p className="eyebrow">{solution.audience}</p>
              <h2>{solution.title}</h2>
              <p>{solution.summary}</p>
              <span className="feature-card__link">Explore solution <span aria-hidden="true">↗</span></span>
            </Link>
          ))}
        </div>
      </div>
    </section>
  );
}
