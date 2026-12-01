import { FeatureCard, PageIntro, SectionHeading } from "@/components/marketing-sections";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/resources", {
  title: "Resources",
  description: "NOVAEDGE starter guides, product blueprints, developer notes and project updates.",
});

const items = [
  { title: "Platform blueprint", description: "Review planned infrastructure capabilities and honest availability notes.", href: "/products" },
  { title: "Developer starter guides", description: "Read about the existing health API and planned developer tooling.", href: "/developers" },
  { title: "Trust and security overview", description: "Understand current security boundaries and unverified areas.", href: "/trust" },
  { title: "Project updates", description: "Read the actual implementation changelog, not fabricated publication history.", href: "/changelog" },
  { title: "FAQ", description: "Common questions on infrastructure status, pricing and contact options.", href: "/#faq" },
  { title: "Documentation", description: "Start with available guides and current implementation details.", href: "/docs" },
] as const;

export default function ResourcesPage() {
  return (
    <section className="section section--white">
      <div className="content-container">
        <PageIntro eyebrow="RESOURCES" title="A useful library, built as the product grows." description="Guides and reference material are being published with implementation. We do not invent customer stories, benchmarks or articles to fill a content calendar." />
        <SectionHeading eyebrow="START EXPLORING" title="A few honest starting points." />
        <div className="card-grid card-grid--three">
          {items.map((item) => <FeatureCard description={item.description} href={item.href} key={item.href} title={item.title} />)}
        </div>
      </div>
    </section>
  );
}
