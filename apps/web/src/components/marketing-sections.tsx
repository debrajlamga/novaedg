import Link from "next/link";
import type { ReactNode } from "react";

export function Eyebrow({ children }: { readonly children: ReactNode }) {
  return <p className="eyebrow">{children}</p>;
}

export function Breadcrumbs({ items }: {
  readonly items: readonly { readonly label: string; readonly href?: string }[];
}) {
  return (
    <nav aria-label="Breadcrumb" className="breadcrumbs">
      <ol>
        {items.map((item, index) => (
          <li aria-current={index === items.length - 1 ? "page" : undefined} key={`${item.label}-${index}`}>
            {item.href ? <Link href={item.href}>{item.label}</Link> : <span>{item.label}</span>}
          </li>
        ))}
      </ol>
    </nav>
  );
}

export function PageIntro({
  eyebrow,
  title,
  description,
  centered = false,
}: {
  readonly eyebrow: string;
  readonly title: string;
  readonly description: string;
  readonly centered?: boolean;
}) {
  return (
    <section className={`page-intro${centered ? " page-intro--centered" : ""}`}>
      <Eyebrow>{eyebrow}</Eyebrow>
      <h1>{title}</h1>
      <p>{description}</p>
    </section>
  );
}

export function SectionHeading({
  eyebrow,
  title,
  description,
  action,
}: {
  readonly eyebrow?: string;
  readonly title: string;
  readonly description?: string;
  readonly action?: { readonly label: string; readonly href: string };
}) {
  return (
    <div className="section-heading">
      <div>
        {eyebrow && <Eyebrow>{eyebrow}</Eyebrow>}
        <h2>{title}</h2>
        {description && <p>{description}</p>}
      </div>
      {action && <Link className="text-link section-heading__action" href={action.href}>{action.label} <span aria-hidden="true">→</span></Link>}
    </div>
  );
}

export function CardGrid({ children, columns = 3 }: { readonly children: ReactNode; readonly columns?: 2 | 3 | 4 }) {
  return <div className={`card-grid card-grid--${columns}`}>{children}</div>;
}

export function FeatureCard({
  eyebrow,
  title,
  description,
  href,
  label,
}: {
  readonly eyebrow?: string;
  readonly title: string;
  readonly description: string;
  readonly href?: string;
  readonly label?: string;
}) {
  const content = (
    <>
      <div className="feature-card__top">
        <span aria-hidden="true" className="feature-card__mark">{title.slice(0, 1)}</span>
        {label && <span className="badge badge--planned">{label}</span>}
      </div>
      {eyebrow && <p className="feature-card__eyebrow">{eyebrow}</p>}
      <h3>{title}</h3>
      <p>{description}</p>
      {href && <span className="feature-card__link">Explore <span aria-hidden="true">↗</span></span>}
    </>
  );

  return href
    ? <Link className="feature-card" href={href}>{content}</Link>
    : <article className="feature-card">{content}</article>;
}

export function FaqList({ items }: {
  readonly items: readonly { readonly question: string; readonly answer: string }[];
}) {
  return (
    <div className="faq-list">
      {items.map((item) => (
        <details className="faq-item" key={item.question}>
          <summary>{item.question}<span aria-hidden="true" /></summary>
          <p>{item.answer}</p>
        </details>
      ))}
    </div>
  );
}

export function CtaPanel({
  eyebrow = "BUILD WITH CLARITY",
  title,
  description,
  href = "/developers",
  label = "Explore developer resources",
  tone = "dark",
}: {
  readonly eyebrow?: string;
  readonly title: string;
  readonly description: string;
  readonly href?: string;
  readonly label?: string;
  readonly tone?: "dark" | "light";
}) {
  return (
    <section className={`cta-panel cta-panel--${tone}`}>
      <div className="cta-panel__copy">
        <Eyebrow>{eyebrow}</Eyebrow>
        <h2>{title}</h2>
        <p>{description}</p>
      </div>
      <Link className="button button--light" href={href}>{label} <span aria-hidden="true">→</span></Link>
    </section>
  );
}

export function Notice({
  title,
  children,
  tone = "info",
}: {
  readonly title: string;
  readonly children: ReactNode;
  readonly tone?: "info" | "warning";
}) {
  return (
    <aside className={`notice notice--${tone}`} role="note">
      <span aria-hidden="true" className="notice__symbol">{tone === "warning" ? "!" : "i"}</span>
      <div><h2>{title}</h2><div>{children}</div></div>
    </aside>
  );
}

export function NumberedSteps({ items }: { readonly items: readonly string[] }) {
  return (
    <ol className="numbered-steps">
      {items.map((item, index) => (
        <li key={item}><span aria-hidden="true">{String(index + 1).padStart(2, "0")}</span><p>{item}</p></li>
      ))}
    </ol>
  );
}

export function LinkList({ links }: { readonly links: readonly { readonly label: string; readonly href: string; readonly description?: string }[] }) {
  return (
    <div className="link-list">
      {links.map(({ label, href, description }) => (
        <Link className="link-list__item" href={href} key={href}>
          <span><strong>{label}</strong>{description && <small>{description}</small>}</span>
          <span aria-hidden="true">↗</span>
        </Link>
      ))}
    </div>
  );
}

export function InfoPage({
  eyebrow,
  title,
  description,
  sectionTitle,
  sectionDescription,
  cards,
  steps,
  notice,
  ctaTitle,
  ctaDescription,
}: {
  readonly eyebrow: string;
  readonly title: string;
  readonly description: string;
  readonly sectionTitle: string;
  readonly sectionDescription: string;
  readonly cards: readonly { readonly title: string; readonly description: string; readonly label?: string }[];
  readonly steps?: readonly string[];
  readonly notice?: { readonly title: string; readonly body: string };
  readonly ctaTitle: string;
  readonly ctaDescription: string;
}) {
  return (
    <>
      <section className="section section--white">
        <div className="content-container">
          <PageIntro eyebrow={eyebrow} title={title} description={description} />
          {notice && <Notice title={notice.title}>{notice.body}</Notice>}
        </div>
      </section>
      <section className="section section--tint">
        <div className="content-container">
          <SectionHeading eyebrow="A CLEAR STARTING POINT" title={sectionTitle} description={sectionDescription} />
          <div className={`editorial-grid editorial-grid--${cards.length > 3 ? "four" : "three"}`}>
            {cards.map((card, index) => (
              <article className="editorial-card" key={card.title}>
                <span className="editorial-card__number">0{index + 1}</span>
                <h3>{card.title}</h3>
                <p>{card.description}</p>
                {card.label && <span className="badge badge--planned">{card.label}</span>}
              </article>
            ))}
          </div>
        </div>
      </section>
      {steps && (
        <section className="section section--white">
          <div className="content-container">
            <SectionHeading eyebrow="NEXT STEPS" title="Move forward with evidence." description="A practical sequence, not a promise that an unbuilt service is available." />
            <NumberedSteps items={steps} />
          </div>
        </section>
      )}
      <section className="content-container section-cta">
        <CtaPanel title={ctaTitle} description={ctaDescription} href="/developers" label="Visit developer hub" />
      </section>
    </>
  );
}
