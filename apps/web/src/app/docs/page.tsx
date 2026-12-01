import { FeatureCard, PageIntro, SectionHeading } from "@/components/marketing-sections";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/docs", {
  title: "Documentation",
  description: "Starter documentation for the NOVAEDGE project, current API and planned product capabilities.",
});

const guides = [
  { title: "Getting started", description: "Understand project status and what to verify before planning an integration.", href: "/developers/getting-started" },
  { title: "API overview", description: "The current API has two process-health endpoints and no customer product endpoints.", href: "/developers/api" },
  { title: "Integrations", description: "Review provider dependencies and learn which integrations are not configured.", href: "/developers/integrations" },
  { title: "Product availability", description: "Browse the product blueprint with explicit planned/unavailable status.", href: "/products" },
  { title: "Trust and security", description: "Review the current operational boundaries without unsupported certification claims.", href: "/trust" },
  { title: "Changelog", description: "Follow documented project milestone progress and changes.", href: "/changelog" },
] as const;

export default function DocsPage() {
  return (
    <section className="section section--white">
      <div className="content-container">
        <PageIntro eyebrow="DOCUMENTATION" title="Useful context for what exists today." description="NOVAEDGE documentation is being written alongside the platform. These starter guides explain current behavior and clearly identify incomplete areas." />
        <div className="docs-callout"><span className="docs-callout__icon">N</span><div><p className="eyebrow">DOCUMENTATION STATUS</p><h2>Starter guides · Product APIs unavailable</h2><p>Do not treat roadmap concepts as production instructions or a service commitment.</p></div></div>
        <SectionHeading eyebrow="POPULAR STARTING POINTS" title="Find the right guide." />
        <div className="card-grid card-grid--three">
          {guides.map((guide) => <FeatureCard description={guide.description} href={guide.href} key={guide.href} title={guide.title} />)}
        </div>
      </div>
    </section>
  );
}
