import Link from "next/link";
import { AvailabilityBadge } from "@/components/availability-badge";
import { Breadcrumbs, CtaPanel, FaqList, NumberedSteps, PageIntro, SectionHeading } from "@/components/marketing-sections";
import { products, type Product } from "@/content/marketing";

export function ProductPage({ product }: { readonly product: Product }) {
  const relatedProducts = products
    .filter((candidate) => candidate.slug !== product.slug && candidate.category === product.category)
    .slice(0, 3);

  return (
    <>
      <section className="product-hero content-container">
        <Breadcrumbs items={[{ label: "Home", href: "/" }, { label: "Products", href: "/products" }, { label: product.title }]} />
        <div className="product-hero__copy">
          <p className="eyebrow">{product.category} <span aria-hidden="true">/</span> NOVAEDGE product blueprint</p>
          <h1>{product.title}<span className="heading-period">.</span></h1>
          <p className="product-hero__summary">{product.summary}</p>
          <AvailabilityBadge status={product.status} />
          <div className="button-row">
            <Link className="button button--primary" href="/developers">Explore developer resources <span aria-hidden="true">→</span></Link>
            <Link className="button button--outline" href="/products">All product concepts</Link>
          </div>
        </div>
        <div className="product-hero__visual" aria-label={`${product.title} product concept`} role="img">
          <div className="product-orbit product-orbit--one" />
          <div className="product-orbit product-orbit--two" />
          <div className="product-visual-card">
            <span className="product-visual-card__index">N / {product.category.toLocaleUpperCase()}</span>
            <strong>{product.title}</strong>
            <span className="product-visual-card__status"><i aria-hidden="true" /> {product.status} · Not enabled</span>
            <ol aria-label={`Conceptual ${product.title} workflow`} className="product-visual-card__flow">
              {product.howItWorks.map((step, index) => (
                <li key={step}><span>{String(index + 1).padStart(2, "0")}</span><small>{step}</small></li>
              ))}
            </ol>
          </div>
          <span className="product-hero__visual-caption">Product concept · Not a live service</span>
        </div>
      </section>

      <section className="section section--white">
        <div className="content-container product-overview">
          <div>
            <p className="eyebrow">THE CHALLENGE</p>
            <h2>{product.problem}</h2>
          </div>
          <div className="product-overview__aside">
            <p>{product.integrations}</p>
            <AvailabilityBadge status={product.status} />
          </div>
        </div>
      </section>

      <section className="section section--tint">
        <div className="content-container">
          <SectionHeading eyebrow="DESIGNED FOR OPERATORS" title="Built around clarity, not claims." description={`The ${product.title.toLocaleLowerCase()} blueprint focuses on the decisions teams need to review before a service can be responsibly enabled.`} />
          <div className="editorial-grid editorial-grid--three">
            {product.benefits.map((benefit, index) => (
              <article className="editorial-card" key={benefit}>
                <span className="editorial-card__number">0{index + 1}</span>
                <h3>{benefit}</h3>
                <p>Planned design principle · Availability depends on a verified integration.</p>
              </article>
            ))}
          </div>
        </div>
      </section>

      <section className="section section--white">
        <div className="content-container split-section">
          <div className="split-section__intro">
            <p className="eyebrow">CAPABILITY MAP</p>
            <h2>What this product is being designed to do.</h2>
            <p>These are planned capabilities, not currently available controls.</p>
          </div>
          <ul className="check-list">
            {product.capabilities.map((capability) => <li key={capability}><span aria-hidden="true">↗</span>{capability}</li>)}
          </ul>
        </div>
      </section>

      <section className="section section--dark">
        <div className="content-container">
          <SectionHeading eyebrow="POSSIBLE WORKFLOWS" title="Where it could fit." description="Illustrative use cases. Product integration and operational availability are not yet established." />
          <div className="use-case-grid">
            {product.useCases.map((useCase, index) => <article className="use-case-card" key={useCase}><span>0{index + 1}</span><p>{useCase}</p></article>)}
          </div>
        </div>
      </section>

      <section className="section section--white">
        <div className="content-container">
          <SectionHeading eyebrow="A RESPONSIBLE PATH" title="How an available service would work." description="The steps below include integration and verification work that must happen before this product can operate." />
          <NumberedSteps items={product.howItWorks} />
        </div>
      </section>

      <section className="section section--tint">
        <div className="content-container faq-layout">
          <div className="faq-layout__intro"><p className="eyebrow">GOOD TO KNOW</p><h2>Questions, answered plainly.</h2></div>
          <FaqList items={product.faq} />
        </div>
      </section>

      <section className="section section--dark">
        <div className="content-container">
          <SectionHeading eyebrow="RELATED BLUEPRINTS" title={`Other ${product.category.toLocaleLowerCase()} concepts.`} description="Related product areas are concepts, not currently operational services." />
          <div className="card-grid card-grid--three">
            {relatedProducts.map((related) => (
              <Link className="related-product-card" href={`/products/${related.slug}`} key={related.slug}>
                <AvailabilityBadge status={related.status} />
                <h3>{related.title}</h3>
                <p>{related.summary}</p>
                <span>View blueprint ↗</span>
              </Link>
            ))}
          </div>
        </div>
      </section>
      <section className="content-container section-cta">
        <CtaPanel
          eyebrow="EXPLORE THE BLUEPRINT"
          title="Start with the capabilities that matter to your team."
          description="Review the developer overview and current API limits before planning a dependency."
          href="/developers"
          label="Visit developer hub"
        />
      </section>
    </>
  );
}

export function ProductIndex({ products }: { readonly products: readonly Product[] }) {
  return (
    <section className="section section--white">
      <div className="content-container">
        <PageIntro eyebrow="THE NOVAEDGE PLATFORM" title="Infrastructure, organized around real work." description="Explore the product blueprint across traffic, security, developer tools, data and Zero Trust. Every card states whether the capability is available." />
        <div className="notice notice--info product-index-note">
          <span aria-hidden="true" className="notice__symbol">i</span>
          <div><h2>Product availability</h2><p>All products on this page are planned or early concepts. No DNS, CDN, firewall, identity, compute, storage, media or AI service is currently available.</p></div>
        </div>
        {Array.from(new Set(products.map(({ category }) => category))).map((category) => (
          <section aria-labelledby={`group-${category.replaceAll(" ", "-")}`} className="product-category" key={category}>
            <div className="product-category__heading"><p className="eyebrow">PRODUCT AREA</p><h2 id={`group-${category.replaceAll(" ", "-")}`}>{category}</h2></div>
            <div className="card-grid card-grid--three">
              {products.filter((product) => product.category === category).map((product) => (
                <Link className="product-list-card" href={`/products/${product.slug}`} key={product.slug}>
                  <div className="product-list-card__top"><span className="feature-card__mark">{product.title.slice(0, 1)}</span><AvailabilityBadge status={product.status} /></div>
                  <h3>{product.title}</h3>
                  <p>{product.summary}</p>
                  <span className="product-list-card__link">Explore concept <span aria-hidden="true">↗</span></span>
                </Link>
              ))}
            </div>
          </section>
        ))}
      </div>
    </section>
  );
}
