import Link from "next/link";
import { PageIntro } from "@/components/marketing-sections";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/blog", {
  title: "Blog",
  description: "NOVAEDGE editorial updates will appear here when published. No articles are currently published.",
  robots: { index: false, follow: true },
});

export default function BlogPage() {
  return (
    <section className="section section--white">
      <div className="content-container">
        <PageIntro eyebrow="NOVAEDGE JOURNAL" title="No stories published yet." description="We will publish product and engineering notes when there is useful, verifiable work to share. No sample articles or attributed authors are invented." />
        <div className="empty-state empty-state--article">
          <span aria-hidden="true" className="empty-state__symbol">N</span>
          <p className="eyebrow">EDITORIAL STATUS</p>
          <h2>The journal is in preparation.</h2>
          <p>In the meantime, follow implementation through the project changelog and explore the product blueprint.</p>
          <div className="button-row"><Link className="button button--primary" href="/changelog">Read project changelog</Link><Link className="button button--outline" href="/products">Browse products</Link></div>
        </div>
      </div>
    </section>
  );
}
