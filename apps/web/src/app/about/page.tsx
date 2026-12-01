import { InfoPage } from "@/components/marketing-sections";
import { pageMetadata } from "@/content/site-config";

export const metadata = pageMetadata("/about", {
  title: "About NOVAEDGE",
  description: "Learn about NOVAEDGE's independent cloud infrastructure vision and current development stage.",
});

export default function AboutPage() {
  return (
    <InfoPage
      eyebrow="ABOUT NOVAEDGE"
      title="Infrastructure should be ambitious—and precise."
      description="NOVAEDGE is an independent project exploring how cloud and network services could feel more understandable, connected and accountable."
      sectionTitle="An original direction, built one milestone at a time."
      sectionDescription="The product vision is broad. The implementation is early. We are building a foundation before claiming network reach or provider capabilities."
      cards={[
        { title: "Clarity over theater", description: "Separate a concept, an integration and a verified service. Do not dress a roadmap up as live infrastructure." },
        { title: "Useful by design", description: "Focus on the workflows that operators and developers need to understand and control." },
        { title: "Capacity with evidence", description: "Treat network reach, security and uptime as operational commitments that require proof." },
      ]}
      steps={["Build the public foundation and explain the product direction.", "Implement identity, integrations and service controls in reviewable milestones.", "Only publish availability claims when the software and infrastructure are verified."]}
      notice={{ title: "Independent project", body: "NOVAEDGE is an original brand and project. It is not affiliated with Cloudflare or any other cloud provider." }}
      ctaTitle="See what is planned today."
      ctaDescription="The product directory distinguishes planned concepts from running services."
    />
  );
}
