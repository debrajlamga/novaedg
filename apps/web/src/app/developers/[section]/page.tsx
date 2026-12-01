import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { Breadcrumbs, CtaPanel, Notice } from "@/components/marketing-sections";
import { developerPages } from "@/content/marketing";
import { pageMetadata } from "@/content/site-config";

export function generateStaticParams() {
  return developerPages.map(({ slug }) => ({ section: slug }));
}

export async function generateMetadata({ params }: {
  readonly params: Promise<{ readonly section: string }>;
}): Promise<Metadata> {
  const { section } = await params;
  const page = developerPages.find(({ slug }) => slug === section);
  return page
    ? pageMetadata(`/developers/${page.slug}`, { title: page.title, description: page.summary })
    : pageMetadata(`/developers/${section}`, { title: "Developer guide not found" });
}

export default async function DeveloperSection({ params }: {
  readonly params: Promise<{ readonly section: string }>;
}) {
  const { section } = await params;
  const page = developerPages.find(({ slug }) => slug === section);
  if (!page) notFound();

  return (
    <>
      <section className="section section--white">
        <div className="content-container developer-article">
          <Breadcrumbs items={[{ label: "Home", href: "/" }, { label: "Developers", href: "/developers" }, { label: page.title }]} />
          <p className="eyebrow">DEVELOPER STARTER GUIDE</p>
          <h1>{page.title}<span className="heading-period">.</span></h1>
          <p className="developer-article__lead">{page.summary}</p>
          <Notice title="Availability and stability">
            These notes describe current implementation boundaries. Product endpoints, authentication and service integrations are not available.
          </Notice>
          <article className="developer-article__body">
            <h2>Current status</h2>
            <p>{page.detail}</p>
            {section === "api" && (
              <>
                <h2>Health endpoints</h2>
                <div className="code-sample"><code>GET /health/live</code><span>Process liveness only</span></div>
                <div className="code-sample"><code>GET /health/ready</code><span>Process readiness only; no dependency checks</span></div>
                <p>These are not customer APIs and do not authenticate users or return product data.</p>
              </>
            )}
            {section === "getting-started" && (
              <>
                <h2>Before integrating</h2>
                <ol><li>Confirm that the product is explicitly marked available.</li><li>Check for a published API contract, auth method and support policy.</li><li>Keep test credentials and provider accounts isolated from production.</li></ol>
              </>
            )}
            {section === "tools" && (
              <>
                <h2>Current repository foundation</h2>
                <p>The project uses an npm workspace, strict TypeScript configuration, a native Node HTTP API health check and a Next.js public website.</p>
                <p>There is no deployment CLI, API playground, infrastructure-as-code provider or integration marketplace.</p>
              </>
            )}
            {section === "sdks" && (
              <>
                <h2>Why no client library yet?</h2>
                <p>A useful SDK needs a stable API surface, error model, authentication flow, compatibility policy and working integration tests. Those foundations are not available yet.</p>
              </>
            )}
            {section === "integrations" && (
              <>
                <h2>Provider setup</h2>
                <p>No DNS, email, payments, identity, storage, AI or observability provider is configured. Do not send provider credentials to this site.</p>
              </>
            )}
          </article>
          <div className="developer-article__nav"><Link className="text-link" href="/developers">← Developer hub</Link><Link className="text-link" href="/docs">Documentation home →</Link></div>
        </div>
      </section>
      <section className="content-container section-cta"><CtaPanel title="Explore the platform blueprint." description="Every product page states its current availability and integration limits." href="/products" label="Browse products" /></section>
    </>
  );
}
